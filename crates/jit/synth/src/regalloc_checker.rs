//! Symbolic Register Allocation Checker (inspired by Chris Fallin's `regalloc2::checker`).
//!
//! Translation-validates an allocated `MachFunc` by verifying structural and dataflow
//! invariants:
//! - No virtual registers remain in the allocated program.
//! - Every `Spill` / `Reload` references a valid spill slot in `0..num_spill_slots`.
//! - No reserved registers (`rsp`, `rbp`) are clobbered by allocated operands.
//! - Every callee-saved register written in the function is listed in `used_callee_saved`.
//! - Every `Jmp` / `Jcc` targets an existing block ID.

use crate::mach::{MachFunc, MachInst, PReg, Reg, RegRole};
use std::collections::HashSet;

/// Verifies an allocated `MachFunc` for soundness.
pub fn verify_allocation(func: &MachFunc) -> Result<(), String> {
    let valid_blocks: HashSet<_> = func.blocks.iter().map(|b| b.id).collect();
    let saved: HashSet<_> = func.used_callee_saved.iter().copied().collect();

    for b in &func.blocks {
        for (i, inst) in b.insts.iter().enumerate() {
            // 1. Check no virtual registers remain and no reserved/unsaved registers are written.
            let mut err: Option<String> = None;
            inst.visit_regs(|r, role| match r {
                Reg::Virt(v) => {
                    err = Some(format!(
                        "unallocated vreg r{} in block {} inst {i}: {inst:?}",
                        v.0, b.id.0
                    ));
                }
                Reg::Phys(p) => {
                    if matches!(role, RegRole::Def | RegRole::UseDef) {
                        if matches!(p, PReg::Rsp | PReg::Rbp) {
                            err = Some(format!(
                                "clobbered reserved reg {p} in block {} inst {i}: {inst:?}",
                                b.id.0
                            ));
                        }
                        if PReg::CALLEE_SAVED.contains(&p) && !saved.contains(&p) {
                            err = Some(format!(
                                "clobbered unsaved callee-saved reg {p} in block {} inst {i}",
                                b.id.0
                            ));
                        }
                    }
                }
            });
            if let Some(e) = err {
                return Err(e);
            }

            // 2. Check spill slot bounds and branch targets.
            match *inst {
                MachInst::Spill { slot, .. } | MachInst::Reload { slot, .. } => {
                    if slot >= func.num_spill_slots {
                        return Err(format!(
                            "out-of-bounds spill slot {slot} >= {} in block {} inst {i}",
                            func.num_spill_slots, b.id.0
                        ));
                    }
                }
                MachInst::Jmp { target } | MachInst::Jcc { target, .. }
                    if !valid_blocks.contains(&target) =>
                {
                    return Err(format!(
                        "branch to unknown block {} in block {} inst {i}",
                        target.0, b.id.0
                    ));
                }
                MachInst::JumpTable { default_bb, ref targets, .. } => {
                    if !valid_blocks.contains(&default_bb) {
                        return Err(format!(
                            "jump table default to unknown block {} in block {} inst {i}",
                            default_bb.0, b.id.0
                        ));
                    }
                    for &t in targets {
                        if !valid_blocks.contains(&t) {
                            return Err(format!(
                                "jump table target to unknown block {} in block {} inst {i}",
                                t.0, b.id.0
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Check stack alignment invariant: frame_size + (used_callee_saved.len() * 8) must be
    //    16-byte aligned.
    let total = func.frame_size() as usize + func.used_callee_saved.len() * 8;
    if !total.is_multiple_of(16) {
        return Err(format!(
            "SysV stack alignment violated: frame_size={} + {} callee-saved regs = {total}",
            func.frame_size(),
            func.used_callee_saved.len()
        ));
    }

    Ok(())
}

/// Symbolically translation-validates a lowered parallel-copy sequence.
///
/// Assigns a distinct symbolic token to every initial location, executes `insts`, and verifies
/// that every `(dst, src)` in `copies` ends up holding `src`'s initial token.
pub(crate) fn verify_parallel_copies(
    copies: &[(crate::regalloc::Loc, crate::regalloc::Loc)],
    insts: &[MachInst],
) -> Result<(), String> {
    use crate::regalloc::Loc;
    use std::collections::HashMap;

    let mut state: HashMap<Loc, usize> = HashMap::new();
    let mut init: HashMap<Loc, usize> = HashMap::new();
    let mut next_tok = 1usize;
    for &(d, s) in copies {
        for loc in [d, s] {
            init.entry(loc).or_insert_with(|| {
                let t = next_tok;
                next_tok += 1;
                state.insert(loc, t);
                t
            });
        }
    }
    for inst in insts {
        match *inst {
            MachInst::MovRR { dst: Reg::Phys(d), src: Reg::Phys(s) } => {
                let v = state.get(&Loc::Reg(s)).copied().unwrap_or(0);
                state.insert(Loc::Reg(d), v);
            }
            MachInst::Reload { dst, slot } => {
                let v = state.get(&Loc::Slot(slot)).copied().unwrap_or(0);
                state.insert(Loc::Reg(dst), v);
            }
            MachInst::Spill { src, slot } => {
                let v = state.get(&Loc::Reg(src)).copied().unwrap_or(0);
                state.insert(Loc::Slot(slot), v);
            }
            _ => return Err(format!("unexpected inst in parallel copy: {inst:?}")),
        }
    }
    for &(d, s) in copies {
        let expected = init[&s];
        let got = state.get(&d).copied().unwrap_or(0);
        if got != expected {
            return Err(format!(
                "parallel copy mismatch for {d:?} <- {s:?}: expected token {expected}, got {got}"
            ));
        }
    }
    Ok(())
}
