//! Linear-time `regalloc2::fastalloc`-inspired register allocator with callee-saved pinning,
//! dead-last-use register reclamation, and zero-instruction move coalescing.

use crate::{
    ir::BlockId,
    mach::{EdgeMove, MachBlock, MachFunc, MachInst, PReg, Reg, RegRole, VReg},
};
use std::collections::HashMap;

/// Home location for a virtual register across blocks/calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Home {
    /// Pinned in a callee-saved physical register for the entire function.
    CalleeSaved(PReg),
    /// Assigned to a dedicated 8-byte spill slot `[rbp - spill_offset(slot)]`.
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

/// Runs register allocation on `func` in place, replacing every `Reg::Virt` with `Reg::Phys`.
pub fn allocate_registers(func: &mut MachFunc) -> AllocInfo {
    let num_vregs = func.num_vregs as usize;

    let mut use_counts = vec![0u32; num_vregs];
    let mut def_block: Vec<Option<BlockId>> = vec![None; num_vregs];
    let mut cross_block = vec![false; num_vregs];
    let mut is_phi_vreg = vec![false; num_vregs];

    // Detect loop blocks via back-edges in block layout order so hot loop values
    // get priority for the 5 callee-saved registers over cold entry/exit values.
    let mut block_pos: HashMap<BlockId, usize> = HashMap::with_capacity(func.blocks.len());
    for (pos, b) in func.blocks.iter().enumerate() {
        block_pos.insert(b.id, pos);
    }
    let mut block_weight = vec![1u32; func.blocks.len()];
    for (pos, b) in func.blocks.iter().enumerate() {
        for &s in &b.succs {
            if let Some(&spos) = block_pos.get(&s)
                && spos <= pos
            {
                for w in &mut block_weight[spos..=pos] {
                    *w = (*w).saturating_add(16);
                }
            }
        }
    }

    for &pv in &func.param_vregs {
        if let Some(entry) = func.blocks.first() {
            def_block[pv.0 as usize] = Some(entry.id);
        }
        use_counts[pv.0 as usize] += 1;
    }

    for (b_pos, b) in func.blocks.iter().enumerate() {
        let w = block_weight[b_pos];
        for inst in &b.insts {
            inst.visit_regs(|r, role| {
                if let Reg::Virt(v) = r {
                    let idx = v.0 as usize;
                    use_counts[idx] = use_counts[idx].saturating_add(w);
                    match role {
                        RegRole::Def => {
                            if def_block[idx].is_none() {
                                def_block[idx] = Some(b.id);
                            } else if def_block[idx] != Some(b.id) {
                                cross_block[idx] = true;
                            }
                        }
                        RegRole::Use | RegRole::UseDef => {
                            if def_block[idx] != Some(b.id) {
                                cross_block[idx] = true;
                            }
                        }
                    }
                }
            });
        }
        for (_, moves) in &b.edge_moves {
            for m in moves {
                cross_block[m.dst.0 as usize] = true;
                cross_block[m.src.0 as usize] = true;
                is_phi_vreg[m.dst.0 as usize] = true;
                use_counts[m.dst.0 as usize] = use_counts[m.dst.0 as usize].saturating_add(1);
                use_counts[m.src.0 as usize] = use_counts[m.src.0 as usize].saturating_add(1);
            }
        }
    }

    let mut candidates: Vec<(u32, usize)> = (0..num_vregs)
        .filter(|&i| cross_block[i] && !is_phi_vreg[i] && use_counts[i] >= 3)
        .map(|i| (use_counts[i], i))
        .collect();
    candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut homes = vec![Home::Unassigned; num_vregs];
    let mut used_callee_saved = Vec::new();
    for (slot_i, &(_, vidx)) in candidates.iter().take(PReg::CALLEE_SAVED.len()).enumerate() {
        let preg = PReg::CALLEE_SAVED[slot_i];
        homes[vidx] = Home::CalleeSaved(preg);
        used_callee_saved.push(preg);
    }

    let mut next_spill = 0u32;
    for &pv in &func.param_vregs {
        if homes[pv.0 as usize] == Home::Unassigned {
            homes[pv.0 as usize] = Home::Slot(next_spill);
            next_spill += 1;
        }
    }
    for i in 0..num_vregs {
        if cross_block[i] && homes[i] == Home::Unassigned {
            homes[i] = Home::Slot(next_spill);
            next_spill += 1;
        }
    }

    // Reserve permanent spill slots for cross-block values (plus 1 optional scratch slot
    // for parallel-copy cycle breaking); intra-block temps reuse slots starting above them.
    let mut scratch_slot: Option<u32> = None;
    let cross_block_spills = next_spill + 1; // reserve slot `next_spill` if cycle-breaking needs it
    let mut max_spill = next_spill;
    let mut next_trampoline_id = func.blocks.iter().map(|b| b.id.0).max().map_or(0, |m| m + 1);
    let mut extra_blocks: Vec<MachBlock> = Vec::new();

    for b_idx in 0..func.blocks.len() {
        let mut block_spill = cross_block_spills;
        let is_entry = b_idx == 0;
        let orig = std::mem::take(&mut func.blocks[b_idx].insts);
        let edge_moves = std::mem::take(&mut func.blocks[b_idx].edge_moves);
        let edge_map: HashMap<BlockId, Vec<EdgeMove>> = edge_moves.into_iter().collect();

        let mut last_use: HashMap<VReg, usize> = HashMap::with_capacity(orig.len());
        for (i, inst) in orig.iter().enumerate() {
            inst.visit_regs(|r, role| {
                if let Reg::Virt(v) = r
                    && matches!(role, RegRole::Use | RegRole::UseDef)
                {
                    last_use.insert(v, i);
                }
            });
        }

        let mut out = Vec::with_capacity(orig.len() * 2);

        if is_entry {
            let mut param_copies: Vec<(Loc, Loc)> = Vec::new();
            for (i, &pv) in func.param_vregs.iter().enumerate() {
                if i < PReg::SYSV_ARGS.len() {
                    let dst = home_to_loc(homes[pv.0 as usize]);
                    let src = Loc::Reg(PReg::SYSV_ARGS[i]);
                    param_copies.push((dst, src));
                }
            }
            emit_parallel_copies(&param_copies, &mut next_spill, &mut scratch_slot, &mut out);
            // SysV AMD64 stack-passed arguments (7th+): [rbp + 16 + (i - 6) * 8].
            for (i, &pv) in func.param_vregs.iter().enumerate().skip(PReg::SYSV_ARGS.len()) {
                let disp = 16 + ((i - PReg::SYSV_ARGS.len()) as i32) * 8;
                let dst = home_to_loc(homes[pv.0 as usize]);
                match dst {
                    Loc::Reg(p) => {
                        out.push(MachInst::Load {
                            dst: Reg::Phys(p),
                            base: Reg::Phys(PReg::Rbp),
                            disp,
                            width: crate::mach::MemWidth::B8,
                        });
                    }
                    Loc::Slot(s) => {
                        out.push(MachInst::Load {
                            dst: Reg::Phys(PReg::SCRATCH),
                            base: Reg::Phys(PReg::Rbp),
                            disp,
                            width: crate::mach::MemWidth::B8,
                        });
                        out.push(MachInst::Spill { src: PReg::SCRATCH, slot: s });
                    }
                }
            }
        }

        let mut cache = BlockCache::new(&mut homes, &mut block_spill, &cross_block, &last_use);

        for (inst_idx, inst) in orig.into_iter().enumerate() {
            cache.cur_inst = inst_idx;
            match inst {
                MachInst::CallAbs { addr, name, args, ret } => {
                    cache.flush_live_after_cur(&mut out);

                    let mut arg_copies: Vec<(Loc, Loc)> = Vec::with_capacity(args.len());
                    for (i, arg) in args.iter().enumerate() {
                        assert!(i < PReg::SYSV_ARGS.len(), "more than 6 call args not supported");
                        let src = match *arg {
                            Reg::Phys(p) => Loc::Reg(p),
                            Reg::Virt(v) => cache.current_loc(v),
                        };
                        arg_copies.push((Loc::Reg(PReg::SYSV_ARGS[i]), src));
                    }
                    emit_parallel_copies(&arg_copies, &mut next_spill, &mut scratch_slot, &mut out);

                    out.push(MachInst::CallAbs { addr, name, args: Vec::new(), ret: None });

                    cache.invalidate_all();

                    if let Some(Reg::Virt(rv)) = ret {
                        match cache.homes[rv.0 as usize] {
                            Home::CalleeSaved(p) => {
                                out.push(MachInst::MovRR {
                                    dst: Reg::Phys(p),
                                    src: Reg::Phys(PReg::Rax),
                                });
                            }
                            Home::Slot(_) | Home::Unassigned => {
                                cache.bind_dirty(PReg::Rax, rv);
                            }
                        }
                    }
                }
                MachInst::Ret { val } => {
                    if let Some(v) = val {
                        let p = cache.ensure_in_reg(v, &[], &mut out);
                        if p != PReg::Rax {
                            out.push(MachInst::MovRR {
                                dst: Reg::Phys(PReg::Rax),
                                src: Reg::Phys(p),
                            });
                        }
                    }
                    out.push(MachInst::Ret { val: None });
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
                        );
                    }
                    out.push(MachInst::Jmp { target });
                    cache.invalidate_all();
                }
                MachInst::Jcc { cond, target } => {
                    cache.flush_cross_block(&mut out);
                    if let Some(moves) = edge_map.get(&target)
                        && !moves.is_empty()
                    {
                        let tramp_id = BlockId(next_trampoline_id);
                        next_trampoline_id += 1;
                        let mut tramp_insts = Vec::new();
                        emit_edge_moves(
                            moves,
                            cache.homes,
                            &mut next_spill,
                            &mut scratch_slot,
                            &mut tramp_insts,
                        );
                        tramp_insts.push(MachInst::Jmp { target });
                        extra_blocks.push(MachBlock {
                            id: tramp_id,
                            name: format!("tramp_{}_{}", func.blocks[b_idx].id.0, target.0),
                            insts: tramp_insts,
                            succs: vec![target],
                            edge_moves: Vec::new(),
                        });
                        out.push(MachInst::Jcc { cond, target: tramp_id });
                    } else {
                        out.push(MachInst::Jcc { cond, target });
                    }
                }
                MachInst::JumpTable { idx, default_bb, targets } => {
                    let p_idx = cache.ensure_in_reg(idx, &[], &mut out);
                    cache.flush_cross_block(&mut out);
                    let mut tramp_cache: HashMap<BlockId, BlockId> = HashMap::new();
                    let mut resolve_target = |t: BlockId| -> BlockId {
                        if let Some(&tr) = tramp_cache.get(&t) {
                            return tr;
                        }
                        if let Some(moves) = edge_map.get(&t)
                            && !moves.is_empty()
                        {
                            let tramp_id = BlockId(next_trampoline_id);
                            next_trampoline_id += 1;
                            let mut tramp_insts = Vec::new();
                            emit_edge_moves(
                                moves,
                                cache.homes,
                                &mut next_spill,
                                &mut scratch_slot,
                                &mut tramp_insts,
                            );
                            tramp_insts.push(MachInst::Jmp { target: t });
                            extra_blocks.push(MachBlock {
                                id: tramp_id,
                                name: format!("tramp_{}_{}", func.blocks[b_idx].id.0, t.0),
                                insts: tramp_insts,
                                succs: vec![t],
                                edge_moves: Vec::new(),
                            });
                            tramp_cache.insert(t, tramp_id);
                            tramp_id
                        } else {
                            t
                        }
                    };
                    let new_default = resolve_target(default_bb);
                    let new_targets: Vec<BlockId> =
                        targets.into_iter().map(resolve_target).collect();
                    out.push(MachInst::JumpTable {
                        idx: Reg::Phys(p_idx),
                        default_bb: new_default,
                        targets: new_targets,
                    });
                    cache.invalidate_all();
                }
                MachInst::Ud2 => {
                    out.push(MachInst::Ud2);
                    cache.invalidate_all();
                }
                other => {
                    allocate_ordinary_inst(other, &mut cache, &mut out);
                }
            }
        }

        if block_spill > cross_block_spills {
            max_spill = max_spill.max(block_spill);
        }
        func.blocks[b_idx].insts = out;
    }

    func.num_spill_slots = max_spill.max(next_spill);
    func.used_callee_saved = used_callee_saved;
    func.blocks.extend(extra_blocks);

    AllocInfo { homes }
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
) {
    let copies: Vec<(Loc, Loc)> = moves
        .iter()
        .map(|m| (home_to_loc(homes[m.dst.0 as usize]), home_to_loc(homes[m.src.0 as usize])))
        .collect();
    emit_parallel_copies(&copies, next_spill, scratch_slot, out);
}

pub(crate) fn emit_parallel_copies(
    copies: &[(Loc, Loc)],
    next_spill: &mut u32,
    scratch_slot: &mut Option<u32>,
    out: &mut Vec<MachInst>,
) {
    let start_len = out.len();
    let mut pending: Vec<(Loc, Loc)> = copies.iter().copied().filter(|(d, s)| d != s).collect();

    while !pending.is_empty() {
        if let Some(pos) = pending.iter().position(|(d, _)| !pending.iter().any(|(_, s)| s == d)) {
            let (dst, src) = pending.swap_remove(pos);
            emit_single_copy(dst, src, out);
        } else {
            let (_dst, src) = pending[0];
            // If any remaining copy is Slot->Slot (which uses PReg::SCRATCH as a temp),
            // break the cycle using a dedicated scratch spill slot so r11 is never clobbered.
            let has_slot_to_slot =
                pending.iter().any(|(d, s)| matches!((d, s), (Loc::Slot(_), Loc::Slot(_))));
            let tmp = if has_slot_to_slot {
                let s = *scratch_slot.get_or_insert_with(|| {
                    let id = *next_spill;
                    *next_spill += 1;
                    id
                });
                Loc::Slot(s)
            } else {
                Loc::Reg(PReg::SCRATCH)
            };
            emit_single_copy(tmp, src, out);
            for (_, s) in &mut pending {
                if *s == src {
                    *s = tmp;
                }
            }
        }
    }
    debug_assert!(
        crate::regalloc_checker::verify_parallel_copies(copies, &out[start_len..]).is_ok(),
        "parallel copy translation validation failed"
    );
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
    cross_block: &'a [bool],
    last_use: &'a HashMap<VReg, usize>,
    cur_inst: usize,
    reg_vreg: [Option<VReg>; 16],
    dirty: [bool; 16],
    phys_live: [bool; 16],
    lru: [u32; 16],
    tick: u32,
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
            cross_block,
            last_use,
            cur_inst: 0,
            reg_vreg: [None; 16],
            dirty: [false; 16],
            phys_live: [false; 16],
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
                let s = *self.next_spill;
                *self.next_spill += 1;
                self.homes[v.0 as usize] = Home::Slot(s);
                s
            }
            Home::CalleeSaved(_) => panic!("cannot allocate spill slot for callee-saved vreg"),
        }
    }

    fn current_loc(&self, v: VReg) -> Loc {
        match self.homes[v.0 as usize] {
            Home::CalleeSaved(p) => Loc::Reg(p),
            Home::Slot(s) => {
                for p in PReg::ALLOCATABLE_TEMP {
                    if self.reg_vreg[p.hw_enc() as usize] == Some(v) {
                        return Loc::Reg(p);
                    }
                }
                Loc::Slot(s)
            }
            Home::Unassigned => {
                for p in PReg::ALLOCATABLE_TEMP {
                    if self.reg_vreg[p.hw_enc() as usize] == Some(v) {
                        return Loc::Reg(p);
                    }
                }
                panic!("unassigned vreg r{} not in any temp register", v.0)
            }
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
            self.phys_live[idx] = false;
        }
    }

    fn pick_temp(&mut self, pinned: &[PReg], out: &mut Vec<MachInst>) -> PReg {
        for p in PReg::ALLOCATABLE_TEMP {
            let idx = p.hw_enc() as usize;
            if !pinned.contains(&p) && !self.phys_live[idx] && self.reg_vreg[idx].is_none() {
                self.touch(p);
                return p;
            }
        }
        for p in PReg::ALLOCATABLE_TEMP {
            let idx = p.hw_enc() as usize;
            if !pinned.contains(&p)
                && !self.phys_live[idx]
                && let Some(v) = self.reg_vreg[idx]
                && !self.is_live_at_or_after(v, self.cur_inst)
            {
                self.reg_vreg[idx] = None;
                self.dirty[idx] = false;
                self.touch(p);
                return p;
            }
        }
        if let Some(clean) = PReg::ALLOCATABLE_TEMP
            .into_iter()
            .filter(|p| {
                let idx = p.hw_enc() as usize;
                !pinned.contains(p) && !self.phys_live[idx] && !self.dirty[idx]
            })
            .min_by_key(|p| self.lru[p.hw_enc() as usize])
        {
            self.reg_vreg[clean.hw_enc() as usize] = None;
            self.touch(clean);
            return clean;
        }
        let victim = PReg::ALLOCATABLE_TEMP
            .into_iter()
            .filter(|p| !pinned.contains(p) && !self.phys_live[p.hw_enc() as usize])
            .min_by_key(|p| self.lru[p.hw_enc() as usize])
            .expect("no allocatable temp register available");
        self.evict_reg(victim, out);
        self.touch(victim);
        victim
    }

    fn ensure_in_reg(&mut self, r: Reg, pinned: &[PReg], out: &mut Vec<MachInst>) -> PReg {
        match r {
            Reg::Phys(p) => p,
            Reg::Virt(v) => match self.homes[v.0 as usize] {
                Home::CalleeSaved(p) => p,
                Home::Slot(slot) => {
                    if let Some(p) = self.find_temp(v) {
                        self.touch(p);
                        return p;
                    }
                    let p = self.pick_temp(pinned, out);
                    out.push(MachInst::Reload { dst: p, slot });
                    self.reg_vreg[p.hw_enc() as usize] = Some(v);
                    self.dirty[p.hw_enc() as usize] = false;
                    p
                }
                Home::Unassigned => {
                    if let Some(p) = self.find_temp(v) {
                        self.touch(p);
                        return p;
                    }
                    panic!("unassigned vreg r{} read without being in register", v.0)
                }
            },
        }
    }

    fn alloc_def(&mut self, r: Reg, pinned: &[PReg], out: &mut Vec<MachInst>) -> PReg {
        match r {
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
                        if !pinned.contains(&p) {
                            self.touch(p);
                            self.dirty[p.hw_enc() as usize] = true;
                            return p;
                        }
                        self.reg_vreg[p.hw_enc() as usize] = None;
                        self.dirty[p.hw_enc() as usize] = false;
                    }
                    let p = self.pick_temp(pinned, out);
                    self.reg_vreg[p.hw_enc() as usize] = Some(v);
                    self.dirty[p.hw_enc() as usize] = true;
                    p
                }
            },
        }
    }

    const fn bind_dirty(&mut self, p: PReg, v: VReg) {
        self.touch(p);
        self.reg_vreg[p.hw_enc() as usize] = Some(v);
        self.dirty[p.hw_enc() as usize] = true;
    }
}

fn allocate_ordinary_inst(mut inst: MachInst, cache: &mut BlockCache<'_>, out: &mut Vec<MachInst>) {
    // Fast-path move coalescing: transfer ownership of dead temp `src`'s physical register
    // directly to `dst` with ZERO instructions!
    if let MachInst::MovRR { dst: Reg::Virt(d), src: Reg::Virt(s) } = inst
        && !matches!(cache.homes[d.0 as usize], Home::CalleeSaved(_))
        && !matches!(cache.homes[s.0 as usize], Home::CalleeSaved(_))
        && !cache.is_live_after(s, cache.cur_inst)
        && let Some(p) = cache.find_temp(s)
        && !cache.phys_live[p.hw_enc() as usize]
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
        return;
    }

    let mut fixed_clobbers = Vec::new();
    let mut fixed_uses = Vec::new();
    let mut pinned = Vec::new();
    inst.visit_regs(|r, role| {
        if let Reg::Phys(p) = r {
            pinned.push(p);
            if matches!(role, RegRole::Def | RegRole::UseDef) {
                fixed_clobbers.push(p);
            }
            if matches!(role, RegRole::Use | RegRole::UseDef) {
                fixed_uses.push(p);
            }
        }
    });

    for &p in &fixed_clobbers {
        if PReg::ALLOCATABLE_TEMP.contains(&p) {
            cache.evict_reg(p, out);
        }
    }

    let mut map: Vec<(VReg, PReg)> = Vec::new();
    let mut uses_and_usedefs = Vec::new();
    let mut pure_defs = Vec::new();
    inst.visit_regs(|r, role| {
        if let Reg::Virt(v) = r {
            match role {
                RegRole::Use | RegRole::UseDef => uses_and_usedefs.push((v, role)),
                RegRole::Def => pure_defs.push(v),
            }
        }
    });

    for (v, role) in uses_and_usedefs {
        let p = if let Some(&(_, existing)) = map.iter().find(|&&(mv, _)| mv == v) {
            existing
        } else {
            let p = cache.ensure_in_reg(Reg::Virt(v), &pinned, out);
            pinned.push(p);
            map.push((v, p));
            p
        };
        if role == RegRole::UseDef && PReg::ALLOCATABLE_TEMP.contains(&p) {
            cache.dirty[p.hw_enc() as usize] = true;
        }
    }

    for v in pure_defs {
        if !map.iter().any(|&(mv, _)| mv == v) {
            let p = cache.alloc_def(Reg::Virt(v), &pinned, out);
            pinned.push(p);
            map.push((v, p));
        }
    }

    rewrite_inst_regs(&mut inst, |r| match r {
        Reg::Phys(p) => Reg::Phys(p),
        Reg::Virt(v) => {
            let p = map.iter().find(|&&(mv, _)| mv == v).expect("unallocated vreg").1;
            Reg::Phys(p)
        }
    });

    if let MachInst::MovRR { dst, src } = inst
        && dst == src
    {
        return;
    }

    out.push(inst);

    for p in fixed_uses {
        cache.phys_live[p.hw_enc() as usize] = false;
    }
    for p in fixed_clobbers {
        if PReg::ALLOCATABLE_TEMP.contains(&p) {
            cache.phys_live[p.hw_enc() as usize] = true;
        }
    }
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
                *a = f(*a);
            }
            if let Some(r) = ret {
                *r = f(*r);
            }
        }
        MachInst::Ret { val } => {
            if let Some(v) = val {
                *v = f(*v);
            }
        }
    }
}
