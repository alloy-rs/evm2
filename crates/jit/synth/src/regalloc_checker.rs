//! Symbolic Register Allocation Checker (inspired by Chris Fallin's `regalloc2::checker`).
//!
//! Translation-validates an allocated `MachFunc` by verifying structural and dataflow
//! invariants:
//! - No virtual registers remain in the allocated program.
//! - Every `Spill` / `Reload` references a valid spill slot in `0..num_spill_slots`.
//! - No reserved registers (`rsp`, `rbp`) are clobbered by allocated operands.
//! - Every callee-saved register written in the function is listed in `used_callee_saved`.
//! - Every `Jmp` / `Jcc` targets an existing block ID.

use crate::{
    mach::{ArgLoc, MAX_FRAME_SIZE, MachFunc, MachInst, PReg, Reg, RegRole},
    regalloc::Loc,
};
use std::collections::{HashMap, HashSet};

/// Split at each Jcc, since definitions on the fallthrough path cannot
/// initialize a register or slot on the taken path.
#[derive(Default)]
struct Segment {
    preds: Vec<usize>,
    succs: Vec<usize>,
    written: u16,
    killed: u16,
}

impl Segment {
    fn write(&mut self, p: PReg) {
        let bit = 1 << p.hw_enc();
        self.written |= bit;
        self.killed &= !bit;
    }

    fn kill(&mut self, p: PReg) {
        let bit = 1 << p.hw_enc();
        self.killed |= bit;
        self.written &= !bit;
    }
}

#[derive(Default)]
struct Flow {
    segments: Vec<Segment>,
    stores: HashSet<(usize, u32)>,
    inputs: HashMap<Loc, Vec<usize>>,
    budget: usize,
}

impl Flow {
    fn edge(&mut self, from: usize, to: usize) {
        self.segments[from].succs.push(to);
        self.segments[to].preds.push(from);
        self.budget += 1;
    }

    fn defined(&self, i: usize, loc: Loc) -> Result<bool, String> {
        match loc {
            Loc::Slot(s) => Ok(self.stores.contains(&(i, s))),
            Loc::Reg(p) => {
                let bit = 1 << p.hw_enc();
                if self.segments[i].killed & bit != 0 {
                    return Err(format!("use of clobbered {p}"));
                }
                Ok(self.segments[i].written & bit != 0)
            }
        }
    }

    fn read(&mut self, i: usize, loc: Loc) -> Result<(), String> {
        if !self.defined(i, loc)? {
            self.inputs.entry(loc).or_default().push(i);
        }
        Ok(())
    }

    // For each upward-exposed read, every path back to entry must meet a
    // definition before reaching entry or a clobber. One visit per (segment,
    // location); a hard work bound also limits pathological fan-in.
    fn verify(mut self, entry_regs: u16) -> Result<(), String> {
        let mut reachable = vec![false; self.segments.len()];
        let mut stack = vec![0];
        while let Some(i) = stack.pop() {
            if !std::mem::replace(&mut reachable[i], true) {
                stack.extend_from_slice(&self.segments[i].succs);
            }
        }
        let mut seen = vec![None; self.segments.len()];
        let mut budget = self.budget.saturating_mul(64).max(65536);
        for (loc, mut work) in std::mem::take(&mut self.inputs) {
            while let Some(i) = work.pop() {
                if !reachable[i] || seen[i] == Some(loc) {
                    continue;
                }
                seen[i] = Some(loc);
                if i == 0 && !matches!(loc, Loc::Reg(p) if entry_regs & (1 << p.hw_enc()) != 0) {
                    return Err(format!("uninitialized {loc:?} on path from entry"));
                }
                let preds = &self.segments[i].preds;
                budget =
                    budget.checked_sub(preds.len()).ok_or("allocation dataflow budget exceeded")?;
                for &pred in preds {
                    if reachable[pred] && seen[pred] != Some(loc) && !self.defined(pred, loc)? {
                        work.push(pred);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Verifies structural integrity and definite initialization on every reachable path.
pub fn verify_allocation(func: &MachFunc) -> Result<(), String> {
    let frame = func.frame_size()?;
    if frame > MAX_FRAME_SIZE || !frame.is_multiple_of(16) {
        return Err(format!("invalid SysV frame size {frame}"));
    }
    let mut saved = HashSet::new();
    for &p in &func.used_callee_saved {
        if !PReg::CALLEE_SAVED.contains(&p) || !saved.insert(p) {
            return Err(format!("invalid callee save {p}"));
        }
    }
    let mut entry_regs = (1 << PReg::Rsp.hw_enc()) | (1 << PReg::Rbp.hw_enc());
    for param in &func.params {
        if let ArgLoc::Reg(p) = param.loc {
            if !PReg::SYSV_ARGS.contains(&p) {
                return Err(format!("invalid parameter register {p}"));
            }
            entry_regs |= 1 << p.hw_enc();
        }
    }
    let blocks: HashMap<_, _> = func.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    if blocks.is_empty() || blocks.len() != func.blocks.len() {
        return Err("missing or duplicate machine block".into());
    }
    let target =
        |bb| blocks.get(&bb).copied().ok_or_else(|| format!("unknown branch target {bb:?}"));
    let mut flow = Flow::default();
    let mut table_seen = vec![usize::MAX; blocks.len()];
    flow.segments.resize_with(blocks.len(), Segment::default);
    for (pos, b) in func.blocks.iter().enumerate() {
        let mut seg = pos;
        let mut terminated = false;
        for &to in &b.succs {
            target(to)?;
        }
        if !b.edge_moves.is_empty() {
            return Err("unresolved edge copies".into());
        }
        for (i, inst) in b.insts.iter().enumerate() {
            if terminated {
                return Err(format!("instruction after terminator in block {}", b.id.0));
            }
            flow.budget += 1;
            let mut error = None;
            let mut writes = 0u16;
            inst.visit_regs(|r, role| {
                let Reg::Phys(p) = r else {
                    error = Some(format!("unallocated {r}"));
                    return;
                };
                if (matches!(p, PReg::Rsp | PReg::Rbp)
                    && (role != RegRole::Use || matches!(inst, MachInst::Spill { .. })))
                    || (PReg::CALLEE_SAVED.contains(&p) && !saved.contains(&p))
                {
                    error = Some(format!("reserved or unsaved register {p}"));
                }
                if role != RegRole::Def
                    && let Err(e) = flow.read(seg, Loc::Reg(p))
                {
                    error = Some(e);
                }
                if role != RegRole::Use {
                    writes |= 1 << p.hw_enc();
                }
            });
            if let Some(e) = error {
                return Err(format!("{e} in block {} inst {i}", b.id.0));
            }
            match inst {
                MachInst::Reload { slot, .. } | MachInst::Spill { slot, .. } => {
                    if *slot >= func.num_spill_slots {
                        return Err(format!("out-of-bounds spill slot {slot}"));
                    }
                    if matches!(inst, MachInst::Spill { .. }) {
                        flow.stores.insert((seg, *slot));
                    } else {
                        flow.read(seg, Loc::Slot(*slot))?;
                    }
                }
                MachInst::StackSlotAddr { slot, .. }
                    if slot.0 as usize >= func.stack_slot_offsets.len() =>
                {
                    return Err("unknown stack slot".into());
                }
                MachInst::CallAbs { args, ret, ret_bits, .. } => {
                    if args.iter().any(|a| {
                        !matches!(a.loc, ArgLoc::Reg(p)
                        if PReg::SYSV_ARGS.contains(&p) && a.reg == Reg::Phys(p))
                    }) || (!ret.is_empty() && ret.len() != ret_bits.div_ceil(64) as usize)
                        || !valid_results(ret)
                    {
                        return Err("invalid allocated SysV call operands".into());
                    }
                    for p in PReg::CALLER_SAVED {
                        flow.segments[seg].kill(p);
                    }
                }
                MachInst::Jmp { target: to } => {
                    flow.edge(seg, target(*to)?);
                    terminated = true;
                }
                MachInst::Jcc { target: to, .. } => {
                    flow.edge(seg, target(*to)?);
                    let next = flow.segments.len();
                    flow.segments.push(Segment::default());
                    flow.edge(seg, next);
                    seg = next;
                }
                MachInst::JumpTable { idx, default_bb, targets } => {
                    if matches!(idx, Reg::Phys(PReg::R11 | PReg::Rsp | PReg::Rbp)) {
                        return Err("invalid jump table index register".into());
                    }
                    // The RIP-relative dispatch clobbers the table base
                    // and one temporary. Neither can carry a value across it.
                    flow.segments[seg].kill(PReg::R11);
                    flow.segments[seg].kill(if *idx == Reg::Phys(PReg::Rax) {
                        PReg::Rcx
                    } else {
                        PReg::Rax
                    });
                    for &to in std::iter::once(default_bb).chain(targets) {
                        let dest = target(to)?;
                        if std::mem::replace(&mut table_seen[dest], pos) != pos {
                            flow.edge(seg, dest);
                        }
                    }
                    terminated = true;
                }
                MachInst::Ret { vals } if !valid_results(vals) => {
                    return Err("invalid allocated SysV return operands".into());
                }
                MachInst::Ud2 | MachInst::Ret { .. } => terminated = true,
                _ => {}
            }
            while writes != 0 {
                flow.segments[seg].write(PReg::from_hw(writes.trailing_zeros() as u8));
                writes &= writes - 1;
            }
        }
        if !terminated {
            return Err(format!("unterminated block {}", b.id.0));
        }
    }
    flow.verify(entry_regs)
}

fn valid_results(vals: &[Reg]) -> bool {
    matches!(vals, [] | [Reg::Phys(PReg::Rax)] | [Reg::Phys(PReg::Rax), Reg::Phys(PReg::Rdx)])
}

/// Symbolically translation-validates a lowered parallel-copy sequence.
///
/// Assigns a distinct symbolic token to every initial location, executes `insts`, and verifies
/// that every `(dst, src)` in `copies` ends up holding `src`'s initial token.
pub(crate) fn verify_parallel_copies(
    copies: &[(Loc, Loc)],
    insts: &[MachInst],
) -> Result<(), String> {
    if let [(dst, src)] = copies {
        let valid = match (*dst, *src, insts) {
            (d, s, []) => d == s,
            (Loc::Reg(d), Loc::Reg(s), [MachInst::MovRR { dst, src }]) => {
                *dst == Reg::Phys(d) && *src == Reg::Phys(s)
            }
            (Loc::Reg(d), Loc::Slot(s), [MachInst::Reload { dst, slot }]) => {
                *dst == d && *slot == s
            }
            (Loc::Slot(d), Loc::Reg(s), [MachInst::Spill { src, slot }]) => *src == s && *slot == d,
            _ => false,
        };
        if valid {
            return Ok(());
        }
    }
    // Use a location's own identity for its initial token. No pre-pass
    // over the copies or separate initial-state table is required.
    let mut state = HashMap::with_capacity(copies.len());
    for inst in insts {
        let (dst, src) = match *inst {
            MachInst::MovRR { dst: Reg::Phys(d), src: Reg::Phys(s) } => (Loc::Reg(d), Loc::Reg(s)),
            MachInst::Reload { dst, slot } => (Loc::Reg(dst), Loc::Slot(slot)),
            MachInst::Spill { src, slot } => (Loc::Slot(slot), Loc::Reg(src)),
            _ => return Err(format!("unexpected inst in parallel copy: {inst:?}")),
        };
        state.insert(dst, state.get(&src).copied().unwrap_or(src));
    }
    for &(dst, src) in copies {
        let got = state.get(&dst).copied().unwrap_or(dst);
        if got != src {
            return Err(format!("parallel copy mismatch for {dst:?} <- {src:?}: got {got:?}"));
        }
    }
    Ok(())
}
