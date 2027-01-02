//! Linear-time `regalloc2::fastalloc`-inspired register allocator with callee-saved pinning,
//! dead-last-use register reclamation, and zero-instruction move coalescing.

use crate::{
    ir::BlockId,
    isle::emit_mask,
    mach::{
        ArgLoc, EdgeMove, MachBlock, MachFunc, MachInst, MemWidth, PReg, ParamLoc, Reg, RegRole,
        VReg,
    },
};
use std::collections::{HashMap, HashSet};

/// Home location for a virtual register across blocks/calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// Pinned in a callee-saved physical register for the entire function.
    CalleeSaved(PReg),
    /// Assigned to a lifetime-colored 8-byte spill slot `[rbp - spill_offset(slot)]`.
    Slot(u32),
    /// Purely intra-block temporary not yet assigned a spill slot.
    Unassigned,
}

/// Allocation metadata returned alongside the allocated `MachFunc` for symbolic verification.
#[derive(Clone, Debug)]
pub struct AllocInfo {
    /// Home location of each `VReg`.
    pub homes: Vec<Home>,
}

/// Closed intervals in layout order. Include edge copies in the predecessor
/// as well as phi definitions at the successor, so a copy's inputs and outputs
/// can never accidentally share a home.
#[derive(Clone, Copy)]
struct Range {
    first: usize,
    last: usize,
}

impl Range {
    fn include(&mut self, pos: usize) {
        self.first = self.first.min(pos);
        self.last = self.last.max(pos);
    }
}

struct Plan {
    homes: Vec<Home>,
    cross: Vec<bool>,
    saved: Vec<PReg>,
    slots: u32,
}

fn plan_homes(func: &MachFunc) -> Result<Plan, String> {
    let n = func.num_vregs as usize;
    let count = func.blocks.len();
    if count == 0 {
        return Err("empty machine function".into());
    }
    let positions: HashMap<_, _> = func.blocks.iter().enumerate().map(|(i, b)| (b.id, i)).collect();
    if positions.len() != count {
        return Err("duplicate block id".into());
    }
    let mut preds = vec![Vec::new(); count];
    let mut delta = vec![0i64; count + 1];
    for (pos, b) in func.blocks.iter().enumerate() {
        for target in &b.succs {
            let &to = positions.get(target).ok_or("unknown successor")?;
            preds[to].push(pos);
            if to <= pos {
                delta[to] += 16;
                delta[pos + 1] -= 16;
            }
        }
    }

    let mut ranges = vec![Range { first: usize::MAX, last: 0 }; n];
    let mut scores = vec![0u32; n];
    let mut cross = vec![false; n];
    let mut phi = vec![false; n];
    let mut defs = HashSet::new();
    for param in &func.params {
        let v = param.reg.as_virt().ok_or("non-virtual parameter")?;
        let i = v.0 as usize;
        ranges.get_mut(i).ok_or("invalid parameter")?.include(0);
        cross[i] = true;
        scores[i] = 1;
        defs.insert((0, v));
    }
    let mut weight = 1i64;
    for (pos, b) in func.blocks.iter().enumerate() {
        weight += delta[pos];
        let w = weight.min(i64::from(u32::MAX)) as u32;
        for inst in &b.insts {
            let mut invalid = false;
            inst.visit_regs(|r, _| {
                if let Reg::Virt(v) = r {
                    let i = v.0 as usize;
                    if let Some(range) = ranges.get_mut(i) {
                        range.include(pos);
                        scores[i] = scores[i].saturating_add(w);
                    } else {
                        invalid = true;
                    }
                }
            });
            if invalid {
                return Err("out-of-range virtual register".into());
            }
        }
        for (target, moves) in &b.edge_moves {
            let &to = positions.get(target).ok_or("invalid phi target")?;
            for m in moves {
                for v in [m.src, m.dst] {
                    let i = v.0 as usize;
                    ranges.get_mut(i).ok_or("invalid phi register")?.include(pos);
                    cross[i] = true;
                    scores[i] = scores[i].saturating_add(1);
                }
                ranges[m.dst.0 as usize].include(to);
                phi[m.dst.0 as usize] = true;
                defs.insert((to, m.dst));
            }
        }
    }

    // Streaming top five with stable VReg tie-breaking.
    let mut top = Vec::<usize>::with_capacity(PReg::CALLEE_SAVED.len() + 1);
    for i in 0..n {
        cross[i] |= ranges[i].first < ranges[i].last;
        if cross[i] && !phi[i] && scores[i] >= 3 {
            let j = top.partition_point(|&other| scores[other] >= scores[i]);
            if j < PReg::CALLEE_SAVED.len() {
                top.insert(j, i);
                top.truncate(PReg::CALLEE_SAVED.len());
            }
        }
    }
    let mut homes = vec![Home::Unassigned; n];
    let saved = PReg::CALLEE_SAVED[..top.len()].to_vec();
    for (i, &p) in top.into_iter().zip(&saved) {
        homes[i] = Home::CalleeSaved(p);
    }

    // A textual first/last use alone misses values live through backedges
    // and out-of-order blocks. Seed upward-exposed uses, then walk predecessors
    // to the defining blocks. A UseDef reads the incoming value first.
    let mut live = HashMap::<VReg, Vec<usize>>::new();
    let mut budget = 0usize;
    for (pos, b) in func.blocks.iter().enumerate() {
        budget = budget.saturating_add(b.insts.len() + b.succs.len() + 1);
        let mut record = |v: VReg, role: RegRole| {
            let i = v.0 as usize;
            if !cross[i] || homes[i] != Home::Unassigned {
                return;
            }
            if role != RegRole::Def && !defs.contains(&(pos, v)) {
                live.entry(v).or_default().push(pos);
            }
            if role != RegRole::Use {
                defs.insert((pos, v));
            }
        };
        for inst in &b.insts {
            inst.visit_regs(|r, role| {
                if let Reg::Virt(v) = r {
                    record(v, role);
                }
            });
        }
        for (_, moves) in &b.edge_moves {
            budget = budget.saturating_add(moves.len());
            for m in moves {
                record(m.src, RegRole::Use);
            }
        }
    }
    // Bound adversarial live-through expansion, including high fan-in CFGs.
    budget = budget.saturating_mul(64).max(65536);
    let mut seen = vec![None; count];
    for (v, mut work) in live {
        while let Some(pos) = work.pop() {
            if seen[pos] == Some(v) {
                continue;
            }
            seen[pos] = Some(v);
            budget = budget.checked_sub(preds[pos].len()).ok_or("CFG liveness budget exceeded")?;
            for &pred in &preds[pos] {
                ranges[v.0 as usize].include(pred);
                if !defs.contains(&(pred, v)) && seen[pred] != Some(v) {
                    work.push(pred);
                }
            }
        }
    }

    // Bucket by block position; expire only *after* assigning the last
    // block's new homes. No interval sorting or active-set search.
    let mut starts = vec![Vec::new(); count];
    let mut ends = vec![Vec::new(); count];
    for (i, range) in ranges.iter().enumerate() {
        if cross[i] && homes[i] == Home::Unassigned {
            starts[range.first].push(i);
        }
    }
    let mut free = Vec::new();
    let mut slots = 0;
    for (pos, group) in starts.into_iter().enumerate() {
        for i in group {
            let slot = free.pop().unwrap_or_else(|| {
                slots += 1;
                slots - 1
            });
            homes[i] = Home::Slot(slot);
            ends[ranges[i].last].push(slot);
        }
        free.append(&mut ends[pos]);
    }
    Ok(Plan { homes, cross, saved, slots })
}

const RETURNS: [PReg; 2] = [PReg::Rax, PReg::Rdx];

fn emit_entry(params: &[ParamLoc], homes: &[Home], out: &mut Vec<MachInst>) -> Result<(), String> {
    // Homes are callee-saved registers or slots, disjoint from all incoming
    // argument registers. Normalize the low scalar before it reaches a home.
    for param in params {
        let v = param.reg.as_virt().ok_or("invalid parameter")?;
        let dst = home_to_loc(homes[v.0 as usize]);
        let src = match param.loc {
            ArgLoc::Reg(p) => p,
            ArgLoc::Stack(off) => {
                let p = match dst {
                    Loc::Reg(p) => p,
                    Loc::Slot(_) => PReg::SCRATCH,
                };
                out.push(MachInst::Load {
                    dst: Reg::Phys(p),
                    base: Reg::Phys(PReg::Rbp),
                    disp: off.checked_add(16).ok_or("parameter displacement overflow")?,
                    width: MemWidth::B8,
                });
                p
            }
        };
        emit_mask(param.bit_width.min(64), Reg::Phys(src), out);
        emit_single_copy(dst, Loc::Reg(src), out);
    }
    Ok(())
}

/// Runs register allocation on `func` in place, replacing every `Reg::Virt` with `Reg::Phys`.
pub fn allocate_registers(func: &mut MachFunc) -> Result<AllocInfo, String> {
    func.frame_size()?;
    let Plan { mut homes, cross: cross_block, saved, slots: mut next_spill } = plan_homes(func)?;
    func.num_spill_slots = next_spill;
    func.used_callee_saved = saved;
    func.frame_size()?;
    let mut scratch_slot: Option<u32> = None;
    let cross_block_spills = next_spill + 1; // reserve slot `next_spill` if cycle-breaking needs it
    let mut max_spill = next_spill;
    let mut next_trampoline_id = func.blocks.iter().map(|b| b.id.0).max().unwrap_or(0);
    let mut extra_blocks = Vec::new();

    for b_idx in 0..func.blocks.len() {
        let mut block_spill = cross_block_spills;
        let is_entry = b_idx == 0;
        let block = &mut func.blocks[b_idx];
        let mut orig = std::mem::take(&mut block.insts);
        let mut edge_map: HashMap<_, _> =
            std::mem::take(&mut block.edge_moves).into_iter().collect();
        // Split critical edges once per destination. Rewrite both branch
        // operands and the CFG; a final unconditional jump may inline its copies.
        if !edge_map.is_empty() {
            let mut split = HashMap::new();
            let mut resolve = |target: &mut BlockId| -> Result<(), String> {
                if let Some(&id) = split.get(target) {
                    *target = id;
                } else if let Some(moves) = edge_map.remove(target)
                    && !moves.is_empty()
                {
                    next_trampoline_id =
                        next_trampoline_id.checked_add(1).ok_or("block id overflow")?;
                    let id = BlockId(next_trampoline_id);
                    let mut insts = Vec::new();
                    emit_edge_moves(
                        &moves,
                        &homes,
                        &mut next_spill,
                        &mut scratch_slot,
                        &mut insts,
                    )?;
                    insts.push(MachInst::Jmp { target: *target });
                    extra_blocks.push(MachBlock {
                        id,
                        name: format!("tramp_{}_{}", block.id.0, target.0),
                        insts,
                        succs: vec![*target],
                        edge_moves: Vec::new(),
                    });
                    split.insert(*target, id);
                    *target = id;
                }
                Ok(())
            };
            for inst in &mut orig {
                match inst {
                    MachInst::Jcc { target, .. } => resolve(target)?,
                    MachInst::JumpTable { default_bb, targets, .. } => {
                        resolve(default_bb)?;
                        for t in targets {
                            resolve(t)?;
                        }
                    }
                    _ => {}
                }
            }
            for target in &mut block.succs {
                if let Some(&id) = split.get(target) {
                    *target = id;
                }
            }
            if let Some(MachInst::Jmp { target }) = orig.last_mut()
                && let Some(&id) = split.get(target)
            {
                *target = id;
            }
        }

        // Scan backward so unused implicit definitions (e.g. the other
        // result of DIV) cannot leave a temporary pinned indefinitely.
        let mut last_use = HashMap::with_capacity(orig.len());
        let mut fixed = vec![0u16; orig.len()];
        let mut live = 0u16;
        for (i, inst) in orig.iter().enumerate().rev() {
            let mut uses = 0u16;
            let mut defs = 0u16;
            inst.visit_regs(|r, role| match r {
                Reg::Virt(v) if !cross_block[v.0 as usize] => {
                    last_use.entry(v).or_insert(i);
                }
                Reg::Phys(p) => {
                    let bit = 1 << p.hw_enc();
                    if role != RegRole::Def {
                        uses |= bit;
                    }
                    if role != RegRole::Use {
                        defs |= bit;
                    }
                }
                _ => {}
            });
            if inst.is_call() {
                live = 0;
            }
            live = (live & !defs) | uses;
            fixed[i] = live | defs;
        }

        let mut out = Vec::with_capacity(orig.len() * 2);

        if is_entry {
            emit_entry(&func.params, &homes, &mut out)?;
        }

        let mut cache = BlockCache::new(&mut homes, &mut block_spill, &cross_block, &last_use);
        let mut expired = Vec::new();
        for (inst_idx, inst) in orig.into_iter().enumerate() {
            cache.cur_inst = inst_idx;
            inst.visit_regs(|r, _| {
                if let Reg::Virt(v) = r
                    && last_use.get(&v) == Some(&inst_idx)
                {
                    expired.push(v);
                }
            });
            match inst {
                MachInst::CallAbs { addr, name, args, ret, ret_bits, variadic } => {
                    cache.flush_live_after_cur(&mut out);
                    let mut copies = Vec::new();
                    let mut physical = Vec::new();
                    // Store stack arguments before shuffling any argument registers.
                    for mut arg in args {
                        let src = cache.location(arg.reg)?;
                        match arg.loc {
                            ArgLoc::Reg(p) => {
                                copies.push((Loc::Reg(p), src));
                                arg.reg = Reg::Phys(p);
                                physical.push(arg);
                            }
                            ArgLoc::Stack(disp) => {
                                if disp < 0 || disp as u32 + 8 > func.outgoing_bytes {
                                    return Err("out-of-frame stack argument".into());
                                }
                                let p = match src {
                                    Loc::Reg(p) => p,
                                    Loc::Slot(slot) => {
                                        out.push(MachInst::Reload { dst: PReg::SCRATCH, slot });
                                        PReg::SCRATCH
                                    }
                                };
                                out.push(MachInst::Store {
                                    src: Reg::Phys(p),
                                    base: Reg::Phys(PReg::Rsp),
                                    disp,
                                    width: MemWidth::B8,
                                });
                            }
                        }
                    }
                    emit_parallel_copies(&copies, &mut next_spill, &mut scratch_slot, &mut out)?;
                    if ret.len() > RETURNS.len() {
                        return Err("unsupported call return".into());
                    }
                    let results = RETURNS[..ret.len()].iter().copied().map(Reg::Phys).collect();
                    out.push(MachInst::CallAbs {
                        addr,
                        name,
                        args: physical,
                        ret: results,
                        ret_bits,
                        variadic,
                    });
                    cache.invalidate_all();
                    for (r, p) in ret.into_iter().zip(RETURNS) {
                        let rv = r.as_virt().ok_or("invalid call result")?;
                        emit_mask(ret_bits.min(64), Reg::Phys(p), &mut out);
                        match cache.homes[rv.0 as usize] {
                            Home::CalleeSaved(d) => {
                                emit_single_copy(Loc::Reg(d), Loc::Reg(p), &mut out)
                            }
                            Home::Slot(_) | Home::Unassigned => cache.bind_dirty(p, rv),
                        }
                    }
                }
                MachInst::Ret { vals } => {
                    if vals.len() > RETURNS.len() {
                        return Err("unsupported return".into());
                    }
                    let mut copies = Vec::with_capacity(vals.len());
                    for (&v, p) in vals.iter().zip(RETURNS) {
                        copies.push((Loc::Reg(p), cache.location(v)?));
                    }
                    emit_parallel_copies(&copies, &mut next_spill, &mut scratch_slot, &mut out)?;
                    let vals = RETURNS[..vals.len()].iter().copied().map(Reg::Phys).collect();
                    out.push(MachInst::Ret { vals });
                    cache.invalidate_all();
                }
                MachInst::Jmp { target } => {
                    cache.flush_cross_block(&mut out);
                    if let Some(moves) = edge_map.get(&target) {
                        emit_edge_moves(
                            moves,
                            cache.homes,
                            &mut next_spill,
                            &mut scratch_slot,
                            &mut out,
                        )?;
                    }
                    out.push(MachInst::Jmp { target });
                    cache.invalidate_all();
                }
                MachInst::Jcc { cond, target } => {
                    cache.flush_cross_block(&mut out);
                    out.push(MachInst::Jcc { cond, target });
                }
                MachInst::JumpTable { idx, default_bb, targets } => {
                    let p = cache.ensure_in_reg(idx, 0, &mut out)?;
                    cache.flush_cross_block(&mut out);
                    out.push(MachInst::JumpTable { idx: Reg::Phys(p), default_bb, targets });
                    cache.invalidate_all();
                }
                MachInst::Ud2 => {
                    out.push(MachInst::Ud2);
                    cache.invalidate_all();
                }
                other => {
                    allocate_ordinary_inst(other, fixed[inst_idx], &mut cache, &mut out)?;
                }
            }
            for v in expired.drain(..) {
                if let Home::Slot(s) =
                    std::mem::replace(&mut cache.homes[v.0 as usize], Home::Unassigned)
                {
                    cache.free.push(s);
                }
                if let Some(p) = cache.find_temp(v) {
                    let i = p.hw_enc() as usize;
                    cache.reg_vreg[i] = None;
                    cache.dirty[i] = false;
                }
            }
        }

        if block_spill > cross_block_spills {
            max_spill = max_spill.max(block_spill);
        }
        block.insts = out;
    }

    func.num_spill_slots = max_spill.max(next_spill);
    func.frame_size()?;
    func.blocks.extend(extra_blocks);

    Ok(AllocInfo { homes })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Loc {
    Reg(PReg),
    Slot(u32),
}

#[inline]
const fn home_to_loc(h: Home) -> Loc {
    match h {
        Home::CalleeSaved(p) => Loc::Reg(p),
        Home::Slot(s) => Loc::Slot(s),
        Home::Unassigned => panic!("unassigned home in parallel copy"),
    }
}

fn emit_edge_moves(
    moves: &[EdgeMove],
    homes: &[Home],
    next_spill: &mut u32,
    scratch_slot: &mut Option<u32>,
    out: &mut Vec<MachInst>,
) -> Result<(), String> {
    let copies: Vec<(Loc, Loc)> = moves
        .iter()
        .map(|m| (home_to_loc(homes[m.dst.0 as usize]), home_to_loc(homes[m.src.0 as usize])))
        .collect();
    emit_parallel_copies(&copies, next_spill, scratch_slot, out)
}

pub(crate) fn emit_parallel_copies(
    copies: &[(Loc, Loc)],
    next_spill: &mut u32,
    scratch_slot: &mut Option<u32>,
    out: &mut Vec<MachInst>,
) -> Result<(), String> {
    let start = out.len();
    if let [(dst, src)] = copies {
        emit_single_copy(*dst, *src, out);
        return crate::regalloc_checker::verify_parallel_copies(copies, &out[start..]);
    }
    let mut pending = HashMap::with_capacity(copies.len());
    let mut refs = HashMap::<Loc, usize>::with_capacity(copies.len());
    for &(dst, src) in copies {
        if dst == src {
            continue;
        }
        if pending.insert(dst, src).is_some() {
            return Err("duplicate parallel copy destination".into());
        }
        *refs.entry(src).or_default() += 1;
    }
    let mut ready = Vec::new();
    for &(dst, src) in copies {
        if dst != src && !refs.contains_key(&dst) {
            ready.push(dst);
        }
    }
    // After draining sinks, the residual graph consists of disjoint cycles:
    // every pending destination has exactly one reader. Save one source and
    // release that reader; no scan or rewrite of the other copies is needed.
    let mut cursor = copies.iter();
    while !pending.is_empty() {
        if ready.is_empty() {
            let &(dst, _) =
                cursor.find(|(d, _)| pending.contains_key(d)).ok_or("missing copy cycle")?;
            let slot = if let Some(s) = *scratch_slot {
                s
            } else {
                let s = *next_spill;
                *next_spill = s.checked_add(1).ok_or("scratch slot overflow")?;
                *scratch_slot = Some(s);
                s
            };
            let tmp = Loc::Slot(slot);
            if pending.contains_key(&tmp) || refs.contains_key(&tmp) {
                return Err("parallel copy scratch alias".into());
            }
            let src = pending.insert(dst, tmp).ok_or("missing cycle destination")?;
            emit_single_copy(tmp, src, out);
            refs.remove(&src);
            refs.insert(tmp, 1);
            ready.push(src);
        }
        while let Some(dst) = ready.pop() {
            let src = pending.remove(&dst).ok_or("invalid parallel copy graph")?;
            emit_single_copy(dst, src, out);
            let count = refs.get_mut(&src).ok_or("missing copy source")?;
            *count -= 1;
            if *count == 0 {
                refs.remove(&src);
                if pending.contains_key(&src) {
                    ready.push(src);
                }
            }
        }
    }
    crate::regalloc_checker::verify_parallel_copies(copies, &out[start..])
}

fn emit_single_copy(dst: Loc, src: Loc, out: &mut Vec<MachInst>) {
    if dst == src {
        return;
    }
    match (dst, src) {
        (Loc::Reg(d), Loc::Reg(s)) => {
            out.push(MachInst::MovRR { dst: Reg::Phys(d), src: Reg::Phys(s) });
        }
        (Loc::Reg(d), Loc::Slot(s)) => {
            out.push(MachInst::Reload { dst: d, slot: s });
        }
        (Loc::Slot(d), Loc::Reg(s)) => {
            out.push(MachInst::Spill { src: s, slot: d });
        }
        (Loc::Slot(d), Loc::Slot(s)) => {
            out.push(MachInst::Reload { dst: PReg::SCRATCH, slot: s });
            out.push(MachInst::Spill { src: PReg::SCRATCH, slot: d });
        }
    }
}

struct BlockCache<'a> {
    homes: &'a mut [Home],
    next_spill: &'a mut u32,
    free: Vec<u32>,
    cross_block: &'a [bool],
    last_use: &'a HashMap<VReg, usize>,
    cur_inst: usize,
    reg_vreg: [Option<VReg>; 16],
    dirty: [bool; 16],
    lru: [usize; 16],
    tick: usize,
}

impl<'a> BlockCache<'a> {
    const fn new(
        homes: &'a mut [Home],
        next_spill: &'a mut u32,
        cross_block: &'a [bool],
        last_use: &'a HashMap<VReg, usize>,
    ) -> Self {
        Self {
            homes,
            next_spill,
            free: Vec::new(),
            cross_block,
            last_use,
            cur_inst: 0,
            reg_vreg: [None; 16],
            dirty: [false; 16],
            lru: [0; 16],
            tick: 0,
        }
    }

    #[inline]
    fn is_live_at_or_after(&self, v: VReg, idx: usize) -> bool {
        self.cross_block[v.0 as usize] || self.last_use.get(&v).is_some_and(|&lu| lu >= idx)
    }

    #[inline]
    fn is_live_after(&self, v: VReg, idx: usize) -> bool {
        self.cross_block[v.0 as usize] || self.last_use.get(&v).is_some_and(|&lu| lu > idx)
    }

    fn ensure_slot(&mut self, v: VReg) -> u32 {
        match self.homes[v.0 as usize] {
            Home::Slot(s) => s,
            Home::Unassigned => {
                let s = self.free.pop().unwrap_or_else(|| {
                    let s = *self.next_spill;
                    *self.next_spill += 1;
                    s
                });
                self.homes[v.0 as usize] = Home::Slot(s);
                s
            }
            Home::CalleeSaved(_) => panic!("cannot allocate spill slot for callee-saved vreg"),
        }
    }

    fn location(&self, r: Reg) -> Result<Loc, String> {
        let Reg::Virt(v) = r else {
            return Ok(Loc::Reg(r.as_phys()));
        };
        if let Some(p) = self.find_temp(v) {
            return Ok(Loc::Reg(p));
        }
        match self.homes[v.0 as usize] {
            Home::Unassigned => Err(format!("uninitialized register r{}", v.0)),
            home => Ok(home_to_loc(home)),
        }
    }

    fn find_temp(&self, v: VReg) -> Option<PReg> {
        PReg::ALLOCATABLE_TEMP.into_iter().find(|&p| self.reg_vreg[p.hw_enc() as usize] == Some(v))
    }

    const fn touch(&mut self, p: PReg) {
        self.tick += 1;
        self.lru[p.hw_enc() as usize] = self.tick;
    }

    fn spill_reg(&mut self, p: PReg, out: &mut Vec<MachInst>) {
        let idx = p.hw_enc() as usize;
        if self.dirty[idx]
            && let Some(v) = self.reg_vreg[idx]
            && !matches!(self.homes[v.0 as usize], Home::CalleeSaved(_))
        {
            let slot = self.ensure_slot(v);
            out.push(MachInst::Spill { src: p, slot });
        }
        self.dirty[idx] = false;
    }

    fn evict_reg(&mut self, p: PReg, out: &mut Vec<MachInst>) {
        let idx = p.hw_enc() as usize;
        if let Some(v) = self.reg_vreg[idx]
            && self.dirty[idx]
            && self.is_live_at_or_after(v, self.cur_inst)
        {
            self.spill_reg(p, out);
        } else {
            self.dirty[idx] = false;
        }
        self.reg_vreg[idx] = None;
    }

    fn flush_live_after_cur(&mut self, out: &mut Vec<MachInst>) {
        for p in PReg::ALLOCATABLE_TEMP {
            let idx = p.hw_enc() as usize;
            if self.dirty[idx]
                && let Some(v) = self.reg_vreg[idx]
                && self.is_live_after(v, self.cur_inst)
            {
                self.spill_reg(p, out);
            } else {
                self.dirty[idx] = false;
            }
        }
    }

    fn flush_cross_block(&mut self, out: &mut Vec<MachInst>) {
        for p in PReg::ALLOCATABLE_TEMP {
            let idx = p.hw_enc() as usize;
            if self.dirty[idx]
                && let Some(v) = self.reg_vreg[idx]
                && self.cross_block[v.0 as usize]
            {
                self.spill_reg(p, out);
            }
        }
    }

    fn invalidate_all(&mut self) {
        for p in PReg::ALLOCATABLE_TEMP {
            let idx = p.hw_enc() as usize;
            self.reg_vreg[idx] = None;
            self.dirty[idx] = false;
        }
    }

    fn pick_temp(&mut self, pinned: u16, out: &mut Vec<MachInst>) -> Result<PReg, String> {
        // Dead temporaries have already been released. Prefer an empty
        // register, then the least-recently-used clean one, then a dirty one.
        let mut victim = None;
        for p in PReg::ALLOCATABLE_TEMP {
            if pinned & (1 << p.hw_enc()) != 0 {
                continue;
            }
            let i = p.hw_enc() as usize;
            if self.reg_vreg[i].is_none() {
                self.touch(p);
                return Ok(p);
            }
            let cost = (self.dirty[i], self.lru[i]);
            if victim.is_none_or(|(best, _)| cost < best) {
                victim = Some((cost, p));
            }
        }
        let (_, p) = victim.ok_or("no allocatable temp register available")?;
        self.evict_reg(p, out);
        self.touch(p);
        Ok(p)
    }

    fn ensure_in_reg(
        &mut self,
        r: Reg,
        pinned: u16,
        out: &mut Vec<MachInst>,
    ) -> Result<PReg, String> {
        Ok(match r {
            Reg::Phys(p) => p,
            Reg::Virt(v) => match self.homes[v.0 as usize] {
                Home::CalleeSaved(p) => p,
                Home::Slot(slot) => {
                    if let Some(p) = self.find_temp(v) {
                        self.touch(p);
                        return Ok(p);
                    }
                    let p = self.pick_temp(pinned, out)?;
                    out.push(MachInst::Reload { dst: p, slot });
                    self.reg_vreg[p.hw_enc() as usize] = Some(v);
                    self.dirty[p.hw_enc() as usize] = false;
                    p
                }
                Home::Unassigned => {
                    if let Some(p) = self.find_temp(v) {
                        self.touch(p);
                        return Ok(p);
                    }
                    return Err(format!("uninitialized register r{}", v.0));
                }
            },
        })
    }

    fn alloc_def(&mut self, r: Reg, pinned: u16, out: &mut Vec<MachInst>) -> Result<PReg, String> {
        Ok(match r {
            Reg::Phys(p) => {
                if PReg::ALLOCATABLE_TEMP.contains(&p) {
                    self.evict_reg(p, out);
                }
                p
            }
            Reg::Virt(v) => match self.homes[v.0 as usize] {
                Home::CalleeSaved(p) => p,
                Home::Slot(_) | Home::Unassigned => {
                    if let Some(p) = self.find_temp(v) {
                        if pinned & (1 << p.hw_enc()) == 0 {
                            self.touch(p);
                            self.dirty[p.hw_enc() as usize] = true;
                            return Ok(p);
                        }
                        self.reg_vreg[p.hw_enc() as usize] = None;
                        self.dirty[p.hw_enc() as usize] = false;
                    }
                    let p = self.pick_temp(pinned, out)?;
                    self.reg_vreg[p.hw_enc() as usize] = Some(v);
                    self.dirty[p.hw_enc() as usize] = true;
                    p
                }
            },
        })
    }

    const fn bind_dirty(&mut self, p: PReg, v: VReg) {
        self.touch(p);
        self.reg_vreg[p.hw_enc() as usize] = Some(v);
        self.dirty[p.hw_enc() as usize] = true;
    }
}

fn allocate_ordinary_inst(
    mut inst: MachInst,
    mut pinned: u16,
    cache: &mut BlockCache<'_>,
    out: &mut Vec<MachInst>,
) -> Result<(), String> {
    // Fast-path move coalescing: transfer ownership of dead temp `src`'s physical register
    // directly to `dst` with ZERO instructions!
    if let MachInst::MovRR { dst: Reg::Virt(d), src: Reg::Virt(s) } = inst
        && !matches!(cache.homes[d.0 as usize], Home::CalleeSaved(_))
        && !matches!(cache.homes[s.0 as usize], Home::CalleeSaved(_))
        && !cache.is_live_after(s, cache.cur_inst)
        && let Some(p) = cache.find_temp(s)
        && pinned & (1 << p.hw_enc()) == 0
    {
        if let Some(old_d) = cache.find_temp(d)
            && old_d != p
        {
            cache.reg_vreg[old_d.hw_enc() as usize] = None;
            cache.dirty[old_d.hw_enc() as usize] = false;
        }
        cache.reg_vreg[p.hw_enc() as usize] = Some(d);
        cache.dirty[p.hw_enc() as usize] = true;
        cache.touch(p);
        return Ok(());
    }

    // At most two distinct virtual operands. Merge roles before allocating
    // either: movzx v, v writes even when the first visit saw a clean reload.
    let mut operands = [(VReg(0), RegRole::Use, PReg::SCRATCH); 2];
    let mut len = 0;
    inst.visit_regs(|r, role| match r {
        Reg::Phys(p) => {
            if role != RegRole::Use && PReg::ALLOCATABLE_TEMP.contains(&p) {
                cache.evict_reg(p, out);
            }
        }
        Reg::Virt(v) => {
            if let Some((_, old, _)) = operands[..len].iter_mut().find(|(other, _, _)| *other == v)
            {
                if *old != role {
                    *old = RegRole::UseDef;
                }
            } else {
                operands[len] = (v, role, PReg::SCRATCH);
                len += 1;
            }
        }
    });
    let operands = &mut operands[..len];
    for (v, role, reg) in &mut *operands {
        if *role != RegRole::Def {
            *reg = cache.ensure_in_reg(Reg::Virt(*v), pinned, out)?;
            if *role == RegRole::UseDef && PReg::ALLOCATABLE_TEMP.contains(reg) {
                cache.dirty[reg.hw_enc() as usize] = true;
            }
            pinned |= 1 << reg.hw_enc();
        }
    }
    for (v, role, reg) in &mut *operands {
        if *role == RegRole::Def {
            *reg = cache.alloc_def(Reg::Virt(*v), pinned, out)?;
            pinned |= 1 << reg.hw_enc();
        }
    }
    rewrite_inst_regs(&mut inst, |r| match r {
        Reg::Phys(_) => r,
        Reg::Virt(v) => Reg::Phys(operands.iter().find(|&&(mv, _, _)| mv == v).unwrap().2),
    });
    if !matches!(inst, MachInst::MovRR { dst, src } if dst == src) {
        out.push(inst);
    }
    Ok(())
}

fn rewrite_inst_regs(inst: &mut MachInst, mut f: impl FnMut(Reg) -> Reg) {
    match inst {
        MachInst::Nop
        | MachInst::Reload { .. }
        | MachInst::Spill { .. }
        | MachInst::Cqo
        | MachInst::RepMovsb
        | MachInst::Jmp { .. }
        | MachInst::Jcc { .. }
        | MachInst::Ud2 => {}
        MachInst::JumpTable { idx, .. } => *idx = f(*idx),
        MachInst::MovImm64 { dst, .. }
        | MachInst::StackSlotAddr { dst, .. }
        | MachInst::DataAddr { dst, .. }
        | MachInst::Setcc { dst, .. }
        | MachInst::AddRI { dst, .. }
        | MachInst::AdcRI { dst, .. }
        | MachInst::SubRI { dst, .. }
        | MachInst::SbbRI { dst, .. }
        | MachInst::AndRI { dst, .. }
        | MachInst::OrRI { dst, .. }
        | MachInst::XorRI { dst, .. }
        | MachInst::NotR { dst }
        | MachInst::NegR { dst }
        | MachInst::ShlRI { dst, .. }
        | MachInst::ShrRI { dst, .. }
        | MachInst::SarRI { dst, .. }
        | MachInst::ShlCl { dst }
        | MachInst::ShrCl { dst }
        | MachInst::SarCl { dst }
        | MachInst::Bswap64 { dst }
        | MachInst::Bswap32 { dst } => *dst = f(*dst),
        MachInst::MovRR { dst, src }
        | MachInst::Popcnt64 { dst, src }
        | MachInst::Bsr64 { dst, src }
        | MachInst::Movzx8 { dst, src }
        | MachInst::Movzx16 { dst, src }
        | MachInst::Movzx32 { dst, src }
        | MachInst::Movsx8 { dst, src }
        | MachInst::Movsx16 { dst, src }
        | MachInst::Movsx32 { dst, src }
        | MachInst::AddRR { dst, src }
        | MachInst::AdcRR { dst, src }
        | MachInst::SubRR { dst, src }
        | MachInst::SbbRR { dst, src }
        | MachInst::ImulRR { dst, src }
        | MachInst::AndRR { dst, src }
        | MachInst::OrRR { dst, src }
        | MachInst::XorRR { dst, src }
        | MachInst::ShldRI { dst, src, .. }
        | MachInst::ShrdRI { dst, src, .. }
        | MachInst::ShldCl { dst, src }
        | MachInst::ShrdCl { dst, src }
        | MachInst::Cmovcc { dst, src, .. } => {
            *src = f(*src);
            *dst = f(*dst);
        }
        MachInst::Load { dst, base, .. } | MachInst::Lea { dst, base, .. } => {
            *base = f(*base);
            *dst = f(*dst);
        }
        MachInst::Store { src, base, .. } => {
            *src = f(*src);
            *base = f(*base);
        }
        MachInst::MulR { src } | MachInst::DivR { src } | MachInst::IdivR { src } => {
            *src = f(*src);
        }
        MachInst::CmpRR { lhs, rhs } | MachInst::TestRR { lhs, rhs } => {
            *lhs = f(*lhs);
            *rhs = f(*rhs);
        }
        MachInst::CmpRI { lhs, .. } => {
            *lhs = f(*lhs);
        }
        MachInst::CallAbs { args, ret, .. } => {
            for a in args {
                a.reg = f(a.reg);
            }
            for r in ret {
                *r = f(*r);
            }
        }
        MachInst::Ret { vals } => {
            for v in vals {
                *v = f(*v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{mach::Cond, regalloc_checker::verify_allocation};

    fn block(id: u32, insts: Vec<MachInst>, succs: Vec<BlockId>) -> MachBlock {
        MachBlock { id: BlockId(id), name: String::new(), insts, succs, edge_moves: vec![] }
    }

    fn machine(num_vregs: u32, blocks: Vec<MachBlock>) -> MachFunc {
        MachFunc {
            name: String::new(),
            params: vec![],
            outgoing_bytes: 0,
            num_vregs,
            stack_slot_offsets: vec![],
            ir_stack_bytes: 0,
            num_spill_slots: 0,
            used_callee_saved: vec![],
            blocks,
        }
    }

    #[test]
    fn disjoint_intervals_and_local_pressure_recycle_slots() {
        let mut mf = machine(10000, vec![]);
        let v = |n| Reg::Virt(VReg(n));
        for i in 0..10000 {
            let def = if i == 0 {
                MachInst::MovImm64 { dst: v(i), imm: 42 }
            } else {
                MachInst::MovRR { dst: v(i), src: v(i - 1) }
            };
            let target = BlockId(i + 1);
            mf.blocks.push(block(i, vec![def, MachInst::Jmp { target }], vec![target]));
        }
        mf.blocks.push(block(10000, vec![MachInst::Ret { vals: vec![v(9999)] }], vec![]));
        allocate_registers(&mut mf).unwrap();
        verify_allocation(&mf).unwrap();
        assert_eq!(mf.num_spill_slots, 2);
        assert_eq!(mf.frame_size().unwrap(), 16);

        let mut insts = vec![];
        for base in (0..20000).step_by(20) {
            for i in base..base + 20 {
                insts.push(MachInst::MovImm64 { dst: v(i), imm: u64::from(i) });
            }
            for i in base + 1..base + 20 {
                insts.push(MachInst::AddRR { dst: v(base), src: v(i) });
            }
        }
        insts.push(MachInst::Ret { vals: vec![v(19980)] });
        let mut mf = machine(20000, vec![block(0, insts, vec![])]);
        allocate_registers(&mut mf).unwrap();
        verify_allocation(&mf).unwrap();
        assert!(mf.num_spill_slots <= 21);
    }

    #[test]
    fn loop_carried_home_survives_a_textually_later_interval() {
        let v = |n| Reg::Virt(VReg(n));
        // v0 is not mentioned after the header but is live on the backedge.
        let mut mf = machine(
            2,
            vec![
                block(
                    0,
                    vec![
                        MachInst::MovImm64 { dst: v(0), imm: 7 },
                        MachInst::Jmp { target: BlockId(1) },
                    ],
                    vec![BlockId(1)],
                ),
                block(
                    1,
                    vec![
                        MachInst::CmpRI { lhs: v(0), imm: 0 },
                        MachInst::Jmp { target: BlockId(2) },
                    ],
                    vec![BlockId(2)],
                ),
                block(
                    2,
                    vec![
                        MachInst::MovImm64 { dst: v(1), imm: 9 },
                        MachInst::Jmp { target: BlockId(3) },
                    ],
                    vec![BlockId(3)],
                ),
                block(
                    3,
                    vec![
                        MachInst::CmpRI { lhs: v(1), imm: 1 },
                        MachInst::Jmp { target: BlockId(1) },
                    ],
                    vec![BlockId(1)],
                ),
            ],
        );
        // Exclude pinning so this test exercises the slot coloring itself.
        for i in 0..5 {
            let r = v(i + 2);
            mf.blocks[0].insts.insert(0, MachInst::MovImm64 { dst: r, imm: 0 });
            for _ in 0..4 {
                mf.blocks[3].insts.insert(0, MachInst::CmpRI { lhs: r, imm: 0 });
            }
        }
        mf.num_vregs += 5;
        let plan = plan_homes(&mf).unwrap();
        assert!(matches!(plan.homes[0], Home::Slot(_)));
        assert!(matches!(plan.homes[1], Home::Slot(_)));
        assert_ne!(plan.homes[0], plan.homes[1]);
    }

    #[test]
    fn same_operand_reload_becomes_dirty() {
        let mut homes = [Home::Slot(0)];
        let mut next = 1;
        let last = HashMap::new();
        let mut cache = BlockCache::new(&mut homes, &mut next, &[true], &last);
        let v = Reg::Virt(VReg(0));
        let mut out = vec![];
        allocate_ordinary_inst(MachInst::Movzx8 { dst: v, src: v }, 0, &mut cache, &mut out)
            .unwrap();
        cache.flush_cross_block(&mut out);
        assert!(matches!(
            out.as_slice(),
            [
                MachInst::Reload { slot: 0, .. },
                MachInst::Movzx8 { .. },
                MachInst::Spill { slot: 0, .. }
            ]
        ));
    }

    #[test]
    fn copies_fanout_cycles_and_invalid_graphs() {
        let mut copies: Vec<_> = (0..4096).map(|i| (Loc::Slot(i), Loc::Slot(i ^ 1))).collect();
        copies.push((Loc::Reg(PReg::Rax), Loc::Slot(19)));
        let mut next = 4096;
        let mut scratch = None;
        let mut out = vec![];
        emit_parallel_copies(&copies, &mut next, &mut scratch, &mut out).unwrap();
        assert_eq!(next, 4097);
        assert!(out.len() <= 3 * copies.len());
        copies.push((Loc::Slot(0), Loc::Slot(35)));
        assert!(emit_parallel_copies(&copies, &mut next, &mut scratch, &mut out).is_err());
    }

    #[test]
    fn reject_uninitialized_taken_path_and_invalid_frame_or_registers() {
        let mut mf = machine(
            0,
            vec![
                block(
                    0,
                    vec![
                        MachInst::MovImm64 { dst: Reg::Phys(PReg::Rax), imm: 1 },
                        MachInst::Jcc { cond: Cond::E, target: BlockId(1) },
                        MachInst::Spill { src: PReg::Rax, slot: 0 },
                        MachInst::Jmp { target: BlockId(1) },
                    ],
                    vec![BlockId(1)],
                ),
                block(
                    1,
                    vec![
                        MachInst::Reload { dst: PReg::Rax, slot: 0 },
                        MachInst::Ret { vals: vec![] },
                    ],
                    vec![],
                ),
            ],
        );
        mf.num_spill_slots = 1;
        assert!(verify_allocation(&mf).is_err());
        mf.blocks[0].insts.swap(1, 2);
        verify_allocation(&mf).unwrap();
        for p in [PReg::Rsp, PReg::Rbp, PReg::R12] {
            mf.blocks[1].insts[0] = MachInst::Reload { dst: p, slot: 0 };
            assert!(verify_allocation(&mf).is_err());
            mf.blocks[1].insts[0] = MachInst::Spill { src: p, slot: 0 };
            assert!(verify_allocation(&mf).is_err());
        }
        mf.num_spill_slots = u32::MAX;
        assert!(mf.frame_size().is_err());
        assert!(mf.spill_offset(u32::MAX - 1).is_err());
        mf.num_spill_slots = 8193;
        assert!(allocate_registers(&mut mf).is_err());
    }
}
