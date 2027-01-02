//! ISLE-style term-rewriting instruction selector (IR -> x86-64 `MachFunc`).
//!
//! Inspired by Chris Fallin's ISLE (<https://cfallin.org/blog/2023/01-20/cranelift-isle/>)
//! and JitSynth's per-instruction mini-compilers: each IR operator is lowered by a
//! self-contained, verified mini-compiler rule operating on virtual 64-bit limbs.

use crate::{
    ir::{BlockId, Function, IrType, Module, Op, StackSlotId, ValueId},
    mach::{
        ArgLoc, Cond, EdgeMove, MAX_FRAME_SIZE, MachBlock, MachFunc, MachInst, MemWidth, PReg,
        ParamLoc, Reg, VReg,
    },
};
use evm2_jit_backend::IntCC;
use ruint::aliases::U256;
use std::collections::HashMap;

/// Runtime helper for general 256-bit unsigned division (used only for non-pow2 i256 udiv).
extern "C" fn synth_udiv256(a: *const [u64; 4], b: *const [u64; 4], out: *mut [u64; 4]) {
    unsafe {
        let av = U256::from_limbs(*a);
        let bv = U256::from_limbs(*b);
        let r = if bv.is_zero() { U256::ZERO } else { av / bv };
        *out = *r.as_limbs();
    }
}

/// Runtime helper for general 256-bit unsigned remainder.
extern "C" fn synth_urem256(a: *const [u64; 4], b: *const [u64; 4], out: *mut [u64; 4]) {
    unsafe {
        let av = U256::from_limbs(*a);
        let bv = U256::from_limbs(*b);
        let r = if bv.is_zero() { U256::ZERO } else { av % bv };
        *out = *r.as_limbs();
    }
}

/// Runtime helper for general 256-bit signed division.
extern "C" fn synth_sdiv256(a: *const [u64; 4], b: *const [u64; 4], out: *mut [u64; 4]) {
    unsafe {
        let av = crate::semantics::Bv::new(256, U256::from_limbs(*a));
        let bv = crate::semantics::Bv::new(256, U256::from_limbs(*b));
        let r = crate::semantics::eval_sdiv(av, bv).map_or(U256::ZERO, |v| v.value);
        *out = *r.as_limbs();
    }
}

/// Runtime helper for general 256-bit signed remainder.
extern "C" fn synth_srem256(a: *const [u64; 4], b: *const [u64; 4], out: *mut [u64; 4]) {
    unsafe {
        let av = crate::semantics::Bv::new(256, U256::from_limbs(*a));
        let bv = crate::semantics::Bv::new(256, U256::from_limbs(*b));
        let r = crate::semantics::eval_srem(av, bv).map_or(U256::ZERO, |v| v.value);
        *out = *r.as_limbs();
    }
}

/// Lowers an IR `Function` into a pre-regalloc x86-64 `MachFunc`.
pub fn lower_function(module: &Module, func: &Function) -> Result<MachFunc, String> {
    if func.params.len() != func.param_values.len() {
        return Err("incomplete entry parameter list".into());
    }
    for (&ty, &v) in func.params.iter().zip(&func.param_values) {
        if abi_width(ty)? != func.value_type(v).bit_width() {
            return Err("parameter width mismatch".into());
        }
    }
    let mut cx = LowerCx::new(module, func)?;
    cx.lower()?;
    cx.finish()
}

/// Classify complete arguments, not individual limbs. If only one register
/// remains an i128 goes entirely to memory; a later scalar may still use it.
fn sysv_args(
    func: &Function,
    regs: &[[VReg; 4]],
    args: &[ValueId],
) -> Result<(Vec<ParamLoc>, u32), String> {
    let mut params = Vec::with_capacity(args.len());
    let mut next = 0;
    let mut stack = 0u32;
    for &arg in args {
        let ty = func.value_type(arg);
        let bit_width = abi_width(ty)?;
        let n = ty.num_limbs();
        let in_regs = next + n <= PReg::SYSV_ARGS.len();
        if !in_regs && n == 2 {
            stack = stack.checked_next_multiple_of(16).ok_or("argument alignment overflow")?;
        }
        for &v in &regs[arg.0 as usize][..n] {
            let loc = if in_regs {
                let p = PReg::SYSV_ARGS[next];
                next += 1;
                ArgLoc::Reg(p)
            } else {
                let off = stack;
                stack = stack
                    .checked_add(8)
                    .filter(|&s| s <= MAX_FRAME_SIZE)
                    .ok_or("SysV argument area exceeds 64 KiB")?;
                ArgLoc::Stack(off as i32)
            };
            params.push(ParamLoc { reg: Reg::Virt(v), bit_width, loc });
        }
    }
    Ok((params, stack))
}

fn abi_width(ty: IrType) -> Result<u32, String> {
    match ty {
        IrType::Ptr | IrType::Int(1 | 8 | 16 | 32 | 64 | 128) => Ok(ty.bit_width()),
        _ => Err(format!("unsupported SysV ABI type {ty}")),
    }
}

/// Stable integer ordering in bounded work per case. Most bytecode jump
/// tables already arrive sorted; avoid allocating a second buffer for them.
fn sort_cases(cases: &mut [(u64, BlockId)]) {
    if cases.is_sorted_by_key(|p| p.0) {
        return;
    }
    if cases.len() <= 256 {
        cases.sort_by_key(|p| p.0);
        return;
    }
    let mut tmp = vec![(0, BlockId(0)); cases.len()];
    for shift in (0..64).step_by(8) {
        let digit = |v: u64| ((v >> shift) & 255) as usize;
        let mut offsets = [0usize; 256];
        for &(key, _) in cases.iter() {
            offsets[digit(key)] += 1;
        }
        let mut start = 0;
        for count in &mut offsets {
            let size = *count;
            *count = start;
            start += size;
        }
        for &pair in cases.iter() {
            let i = &mut offsets[digit(pair.0)];
            tmp[*i] = pair;
            *i += 1;
        }
        cases.copy_from_slice(&tmp);
    }
}

/// Lowering context for one function.
struct LowerCx<'a> {
    module: &'a Module,
    func: &'a Function,
    next_vreg: u32,
    /// Mapping from IR `ValueId` to 1..=4 virtual registers (little-endian limbs).
    val_regs: Vec<[VReg; 4]>,
    /// Number of limbs per IR `ValueId`.
    val_limbs: Vec<u8>,
    /// Known constant values for immediate/pow2 ISLE pattern matching.
    val_consts: Vec<Option<U256>>,
    /// Constant-offset GEP base+disp for folding into Load/Store.
    val_gep_const: Vec<Option<(ValueId, i32)>>,
    /// Values whose defining instruction can be skipped (all uses folded).
    skip_val: Vec<bool>,
    /// Stack slot offsets relative to `rbp`.
    stack_slot_offsets: Vec<i32>,
    /// Total IR stack bytes.
    ir_stack_bytes: u32,
    outgoing_bytes: u32,
    /// Scratch stack slot (96 bytes = 3 x i256) allocated lazily for wide div/rem helpers.
    wide_div_scratch: Option<i32>,
    /// Lowered machine blocks.
    blocks: Vec<MachBlock>,
    /// Extra helper blocks created during lowering (e.g. sparse switch binary search).
    extra_blocks: Vec<MachBlock>,
    /// Next fresh BlockId for helper blocks.
    next_block_id: u32,
}

impl<'a> LowerCx<'a> {
    fn new(module: &'a Module, func: &'a Function) -> Result<Self, String> {
        let num_vals = func.value_types.len();
        let mut next_vreg = 0u32;
        let mut val_regs = vec![[VReg(0); 4]; num_vals];
        let mut val_limbs = vec![1u8; num_vals];
        for (i, &ty) in func.value_types.iter().enumerate() {
            let n = ty.num_limbs();
            val_limbs[i] = n as u8;
            for k in 0..n {
                val_regs[i][k] = VReg(next_vreg);
                next_vreg += 1;
            }
        }

        // Record known constants & constant-offset GEPs for ISLE folding.
        let mut val_consts = vec![None; num_vals];
        for inst in &func.insts {
            if let (Some(res), Op::Const(c)) = (inst.result, &inst.op) {
                val_consts[res.0 as usize] =
                    Some(crate::semantics::mask_u256(inst.ty.bit_width(), *c));
            }
        }

        let mut val_gep_const: Vec<Option<(ValueId, i32)>> = vec![None; num_vals];
        for inst in &func.insts {
            if let (Some(res), Op::Gep { ptr, index, scale }) = (inst.result, &inst.op)
                && let Some(c) = val_consts[index.0 as usize]
            {
                let idx_ty = func.value_type(*index);
                let signed_idx = sign_extend_u64(c.as_limbs()[0], idx_ty.bit_width());
                let disp = signed_idx.wrapping_mul(*scale as i64);
                // The last limb is the largest signed displacement. Reject the fold
                // here (before use counting) if *any* possible limb would overflow.
                if let Ok(d32) = i32::try_from(disp)
                    && d32.checked_add(24).is_some()
                {
                    val_gep_const[res.0 as usize] = Some((*ptr, d32));
                }
            }
        }

        // Determine which Const/Gep values have ALL uses folded so we skip emitting them!
        let mut total_uses = vec![0u32; num_vals];
        let mut folded_uses = vec![0u32; num_vals];
        for bb in func.block_order.iter() {
            for &inst_id in &func.blocks[bb.0 as usize].insts {
                let inst = &func.insts[inst_id.0 as usize];
                inst.op.visit_uses(|v| total_uses[v.0 as usize] += 1);
                match &inst.op {
                    Op::Gep { index, .. } => {
                        if val_consts[index.0 as usize].is_some() {
                            folded_uses[index.0 as usize] += 1;
                        }
                    }
                    Op::Load { ptr, .. } | Op::Store { ptr, .. } => {
                        if val_gep_const[ptr.0 as usize].is_some() {
                            folded_uses[ptr.0 as usize] += 1;
                        }
                    }
                    Op::Iadd(_, b) | Op::Isub(_, b) => {
                        if val_consts[b.0 as usize].and_then(small_u256_i32).is_some() {
                            folded_uses[b.0 as usize] += 1;
                        }
                    }
                    Op::Ishl(_, b) | Op::Ushr(_, b) | Op::Sshr(_, b) => {
                        if val_consts[b.0 as usize].is_some() {
                            folded_uses[b.0 as usize] += 1;
                        }
                    }
                    Op::Udiv(_, b) | Op::Urem(_, b) => {
                        if val_consts[b.0 as usize].is_some_and(|c| c.is_power_of_two()) {
                            folded_uses[b.0 as usize] += 1;
                        }
                    }
                    Op::Icmp(cc, a, b) => {
                        let op_w = func.value_type(*a).bit_width();
                        if op_w <= 64 {
                            let is_signed = matches!(
                                cc,
                                IntCC::SignedLessThan
                                    | IntCC::SignedGreaterThanOrEqual
                                    | IntCC::SignedGreaterThan
                                    | IntCC::SignedLessThanOrEqual
                            );
                            if (!is_signed || op_w == 64)
                                && val_consts[b.0 as usize].and_then(small_u256_i32).is_some()
                            {
                                folded_uses[b.0 as usize] += 1;
                            }
                        } else if matches!(cc, IntCC::Equal | IntCC::NotEqual)
                            && val_consts[b.0 as usize].is_some_and(|c| c.is_zero())
                        {
                            folded_uses[b.0 as usize] += 1;
                        }
                    }
                    Op::BrIf { cond, .. } => {
                        let def_id = func.value_def[cond.0 as usize];
                        if matches!(func.insts[def_id.0 as usize].op, Op::Icmp(..))
                            && func.blocks[bb.0 as usize].insts.contains(&def_id)
                        {
                            folded_uses[cond.0 as usize] += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut skip_val = vec![false; num_vals];
        for i in 0..num_vals {
            if total_uses[i] > 0 && folded_uses[i] == total_uses[i] {
                skip_val[i] = true;
            }
        }

        // Lay out IR stack slots below rbp with proper alignment.
        let mut stack_slot_offsets = Vec::with_capacity(func.stack_slots.len());
        let mut offset = 0u32;
        for slot in &func.stack_slots {
            let align =
                slot.align.max(8).checked_next_power_of_two().ok_or("slot alignment overflow")?;
            // RBP is guaranteed only 16-byte alignment. Reserve extra space
            // for rounding the actual address down when stricter alignment is needed.
            offset = offset
                .checked_add(slot.byte_size.max(8))
                .and_then(|n| n.checked_next_multiple_of(align))
                .filter(|&n| n <= MAX_FRAME_SIZE)
                .ok_or("IR stack slot exceeds 64 KiB")?;
            stack_slot_offsets.push(-(offset as i32));
            offset = offset.checked_add(align.saturating_sub(16)).ok_or("slot padding overflow")?;
        }
        let ir_stack_bytes = offset
            .checked_next_multiple_of(16)
            .filter(|&n| n <= MAX_FRAME_SIZE)
            .ok_or("IR stack frame exceeds 64 KiB")?;

        Ok(Self {
            module,
            func,
            next_vreg,
            val_regs,
            val_limbs,
            val_consts,
            val_gep_const,
            skip_val,
            stack_slot_offsets,
            ir_stack_bytes,
            wide_div_scratch: None,
            outgoing_bytes: 0,
            blocks: Vec::with_capacity(func.block_order.len()),
            extra_blocks: Vec::new(),
            next_block_id: func.blocks.len() as u32,
        })
    }

    #[inline]
    const fn fresh_vreg(&mut self) -> Reg {
        let r = VReg(self.next_vreg);
        self.next_vreg += 1;
        Reg::Virt(r)
    }

    #[inline]
    fn vreg(&self, v: ValueId) -> Reg {
        Reg::Virt(self.val_regs[v.0 as usize][0])
    }

    #[inline]
    fn vregs(&self, v: ValueId) -> [Reg; 4] {
        let arr = self.val_regs[v.0 as usize];
        [Reg::Virt(arr[0]), Reg::Virt(arr[1]), Reg::Virt(arr[2]), Reg::Virt(arr[3])]
    }

    fn ensure_wide_div_scratch(&mut self) -> Result<i32, String> {
        if let Some(off) = self.wide_div_scratch {
            return Ok(off);
        }
        self.ir_stack_bytes = self
            .ir_stack_bytes
            .checked_add(96)
            .filter(|&n| n <= MAX_FRAME_SIZE)
            .ok_or("division scratch exceeds 64 KiB frame")?;
        let off = -(self.ir_stack_bytes as i32);
        self.wide_div_scratch = Some(off);
        Ok(off)
    }

    fn stack_base(&mut self, slot: StackSlotId, out: &mut Vec<MachInst>) -> (Reg, i32) {
        let idx = slot.0 as usize;
        let disp = self.stack_slot_offsets[idx];
        let align = self.func.stack_slots[idx].align;
        if align <= 16 {
            return (Reg::Phys(PReg::Rbp), disp);
        }
        let dst = self.fresh_vreg();
        self.emit_stack_addr(slot, dst, out);
        (dst, 0)
    }

    fn emit_stack_addr(&self, slot: StackSlotId, dst: Reg, out: &mut Vec<MachInst>) {
        out.push(MachInst::StackSlotAddr { dst, slot });
        let align = self.func.stack_slots[slot.0 as usize].align;
        if align > 16 {
            // next_power_of_two was checked, and limited to 64 KiB, in new().
            out.push(MachInst::AndRI { dst, imm: -(align.next_power_of_two() as i32) });
        }
    }

    fn lower(&mut self) -> Result<(), String> {
        // Pre-collect phi edge moves: pred_bb -> (target_bb, Vec<EdgeMove>).
        let mut moves = HashMap::<(BlockId, BlockId), Vec<EdgeMove>>::new();
        let mut targets = vec![Vec::new(); self.func.blocks.len()];
        for bb in self.func.block_order.iter() {
            for &inst_id in &self.func.blocks[bb.0 as usize].insts {
                let inst = &self.func.insts[inst_id.0 as usize];
                if let (Some(res), Op::Phi(incoming)) = (inst.result, &inst.op) {
                    let n = self.val_limbs[res.0 as usize] as usize;
                    for &(val, pred) in incoming {
                        let list = moves.entry((pred, bb)).or_insert_with(|| {
                            targets[pred.0 as usize].push(bb);
                            Vec::new()
                        });
                        for k in 0..n {
                            list.push(EdgeMove {
                                dst: self.val_regs[res.0 as usize][k],
                                src: self.val_regs[val.0 as usize][k],
                            });
                        }
                    }
                }
            }
        }

        for bb in self.func.block_order.iter() {
            let bdata = &self.func.blocks[bb.0 as usize];
            let mut edge_moves = targets[bb.0 as usize]
                .iter()
                .map(|&target| (target, moves.remove(&(bb, target)).unwrap()))
                .collect::<Vec<_>>();
            let mut cur_id = bb;
            let mut cur_name = bdata.name.clone();
            let mut out = Vec::with_capacity(bdata.insts.len() * 2);
            let mut succs = Vec::new();
            let mut terminated = false;

            for &inst_id in &bdata.insts {
                let inst = &self.func.insts[inst_id.0 as usize];
                if matches!(inst.op, Op::Nop | Op::Param(_) | Op::Phi(_)) {
                    continue;
                }
                if terminated {
                    break;
                }
                // Fast-path i256 multiply when high limbs of `a` are zero (common in EVM!).
                if let Op::Imul(a, b) = inst.op
                    && inst.ty == IrType::Int(256)
                    && !self.val_consts[b.0 as usize].is_some_and(|c| c.is_power_of_two())
                    && let Some(res) = inst.result
                {
                    let slow_id = BlockId(self.next_block_id);
                    self.next_block_id += 1;
                    let join_id = BlockId(self.next_block_id);
                    self.next_block_id += 1;
                    let as_ = self.vregs(a);
                    let bs = self.vregs(b);
                    let dsts = self.vregs(res);
                    // Fast path: dsts[0..4] = a[0] * b[0..4] (3 mul + 1 imul).
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: as_[0] });
                    out.push(MachInst::MulR { src: bs[0] });
                    out.push(MachInst::MovRR { dst: dsts[0], src: Reg::Phys(PReg::Rax) });
                    out.push(MachInst::MovRR { dst: dsts[1], src: Reg::Phys(PReg::Rdx) });
                    let lo1 = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: as_[0] });
                    out.push(MachInst::MulR { src: bs[1] });
                    out.push(MachInst::MovRR { dst: lo1, src: Reg::Phys(PReg::Rax) });
                    out.push(MachInst::MovRR { dst: dsts[2], src: Reg::Phys(PReg::Rdx) });
                    out.push(MachInst::AddRR { dst: dsts[1], src: lo1 });
                    out.push(MachInst::AdcRI { dst: dsts[2], imm: 0 });
                    let lo2 = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: as_[0] });
                    out.push(MachInst::MulR { src: bs[2] });
                    out.push(MachInst::MovRR { dst: lo2, src: Reg::Phys(PReg::Rax) });
                    out.push(MachInst::MovRR { dst: dsts[3], src: Reg::Phys(PReg::Rdx) });
                    out.push(MachInst::AddRR { dst: dsts[2], src: lo2 });
                    out.push(MachInst::AdcRI { dst: dsts[3], imm: 0 });
                    let p3 = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: p3, src: as_[0] });
                    out.push(MachInst::ImulRR { dst: p3, src: bs[3] });
                    out.push(MachInst::AddRR { dst: dsts[3], src: p3 });
                    // If (a[1] | a[2] | a[3]) == 0, we are already done!
                    let hi_a = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: hi_a, src: as_[1] });
                    out.push(MachInst::OrRR { dst: hi_a, src: as_[2] });
                    out.push(MachInst::OrRR { dst: hi_a, src: as_[3] });
                    out.push(MachInst::TestRR { lhs: hi_a, rhs: hi_a });
                    out.push(MachInst::Jcc { cond: Cond::E, target: join_id });
                    out.push(MachInst::Jmp { target: slow_id });
                    self.blocks.push(MachBlock {
                        id: cur_id,
                        name: cur_name,
                        insts: out,
                        succs: vec![join_id, slow_id],
                        edge_moves: Vec::new(),
                    });
                    // Slow path: add remaining 6 cross-products (a[1]*b[0..3], a[2]*b[0..2],
                    // a[3]*b[0]).
                    let mut slow_out = Vec::with_capacity(32);
                    for (i, j) in [(1usize, 0usize), (1, 1), (2, 0)] {
                        let k = i + j;
                        let lo = self.fresh_vreg();
                        let hi = self.fresh_vreg();
                        slow_out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: as_[i] });
                        slow_out.push(MachInst::MulR { src: bs[j] });
                        slow_out.push(MachInst::MovRR { dst: lo, src: Reg::Phys(PReg::Rax) });
                        slow_out.push(MachInst::MovRR { dst: hi, src: Reg::Phys(PReg::Rdx) });
                        slow_out.push(MachInst::AddRR { dst: dsts[k], src: lo });
                        slow_out.push(MachInst::AdcRR { dst: dsts[k + 1], src: hi });
                        if k + 2 < 4 {
                            slow_out.push(MachInst::AdcRI { dst: dsts[k + 2], imm: 0 });
                        }
                    }
                    for (i, j) in [(1usize, 2usize), (2, 1), (3, 0)] {
                        let prod = self.fresh_vreg();
                        slow_out.push(MachInst::MovRR { dst: prod, src: as_[i] });
                        slow_out.push(MachInst::ImulRR { dst: prod, src: bs[j] });
                        slow_out.push(MachInst::AddRR { dst: dsts[3], src: prod });
                    }
                    slow_out.push(MachInst::Jmp { target: join_id });
                    self.blocks.push(MachBlock {
                        id: slow_id,
                        name: format!("mul256_slow_{}", slow_id.0),
                        insts: slow_out,
                        succs: vec![join_id],
                        edge_moves: Vec::new(),
                    });
                    cur_id = join_id;
                    cur_name = format!("mul256_join_{}", join_id.0);
                    out = Vec::new();
                    succs = Vec::new();
                    continue;
                }
                if inst.op.is_terminator() {
                    terminated = true;
                }
                self.lower_inst(
                    &inst.op,
                    inst.ty,
                    inst.result,
                    &mut edge_moves,
                    &mut out,
                    &mut succs,
                )?;
            }

            if !terminated {
                out.push(MachInst::Ud2);
            }

            self.blocks.push(MachBlock {
                id: cur_id,
                name: cur_name,
                insts: out,
                succs,
                edge_moves,
            });
            self.blocks.append(&mut self.extra_blocks);
        }
        Ok(())
    }

    fn lower_inst(
        &mut self,
        op: &Op,
        ty: IrType,
        result: Option<ValueId>,
        edge_moves: &mut Vec<(BlockId, Vec<EdgeMove>)>,
        out: &mut Vec<MachInst>,
        succs: &mut Vec<BlockId>,
    ) -> Result<(), String> {
        let w = ty.bit_width();
        match op {
            Op::Nop | Op::Param(_) | Op::Phi(_) => {}
            Op::Const(c) => {
                let res = result.unwrap();
                if self.skip_val[res.0 as usize] {
                    return Ok(());
                }
                let dsts = self.vregs(res);
                let limbs = c.as_limbs();
                let n = ty.num_limbs();
                for k in 0..n {
                    let mut val = limbs[k];
                    if k == n - 1 && !w.is_multiple_of(64) {
                        val &= (1u64 << (w % 64)) - 1;
                    }
                    out.push(MachInst::MovImm64 { dst: dsts[k], imm: val });
                }
            }
            Op::DataAddr(data) => {
                let dst = self.vreg(result.unwrap());
                out.push(MachInst::DataAddr { dst, data: *data });
            }
            Op::StackAddr(slot) => {
                let dst = self.vreg(result.unwrap());
                self.emit_stack_addr(*slot, dst, out);
            }
            Op::StackLoad(slot) => {
                let res = result.unwrap();
                let (base, disp) = self.stack_base(*slot, out);
                self.emit_load(ty, res, base, disp, out);
            }
            Op::StackStore(slot, val) => {
                let (base, disp) = self.stack_base(*slot, out);
                let val_ty = self.func.value_type(*val);
                self.emit_store(val_ty, *val, base, disp, out);
            }
            Op::Load { ptr, .. } => {
                let res = result.unwrap();
                let (base, disp) = match self.val_gep_const[ptr.0 as usize] {
                    Some((b, d)) => (self.vreg(b), d),
                    None => (self.vreg(*ptr), 0),
                };
                self.emit_load(ty, res, base, disp, out);
            }
            Op::Store { val, ptr, .. } => {
                let (base, disp) = match self.val_gep_const[ptr.0 as usize] {
                    Some((b, d)) => (self.vreg(b), d),
                    None => (self.vreg(*ptr), 0),
                };
                let val_ty = self.func.value_type(*val);
                self.emit_store(val_ty, *val, base, disp, out);
            }
            Op::Gep { ptr, index, scale } => {
                let res = result.unwrap();
                if self.skip_val[res.0 as usize] {
                    return Ok(());
                }
                let dst = self.vreg(res);
                let base = self.vreg(*ptr);
                if *scale == 0 {
                    out.push(MachInst::MovRR { dst, src: base });
                } else if let Some(c) = self.val_consts[index.0 as usize] {
                    let idx_ty = self.func.value_type(*index);
                    let signed_idx = sign_extend_u64(c.as_limbs()[0], idx_ty.bit_width());
                    let disp = signed_idx.wrapping_mul(*scale as i64);
                    if let Ok(d32) = i32::try_from(disp) {
                        out.push(MachInst::Lea { dst, base, disp: d32 });
                    } else {
                        out.push(MachInst::MovImm64 { dst, imm: disp as u64 });
                        out.push(MachInst::AddRR { dst, src: base });
                    }
                } else {
                    let idx_ty = self.func.value_type(*index);
                    let idx_r = self.vreg(*index);
                    let tmp = self.fresh_vreg();
                    if idx_ty.bit_width() >= 64 {
                        out.push(MachInst::MovRR { dst: tmp, src: idx_r });
                    } else {
                        self.emit_sext_to_64(idx_ty.bit_width(), idx_r, tmp, out);
                    }
                    if *scale > 1 {
                        if scale.is_power_of_two() {
                            out.push(MachInst::ShlRI {
                                dst: tmp,
                                imm: scale.trailing_zeros() as u8,
                            });
                        } else {
                            let sc = self.fresh_vreg();
                            out.push(MachInst::MovImm64 { dst: sc, imm: *scale as u64 });
                            out.push(MachInst::ImulRR { dst: tmp, src: sc });
                        }
                    }
                    out.push(MachInst::MovRR { dst, src: base });
                    out.push(MachInst::AddRR { dst, src: tmp });
                }
            }
            Op::Memcpy { dst, src, len } => {
                let d = self.vreg(*dst);
                let s = self.vreg(*src);
                let l = self.vreg(*len);
                out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rdi), src: d });
                out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rsi), src: s });
                out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: l });
                out.push(MachInst::RepMovsb);
            }
            Op::Iadd(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if let Some(c) = self.val_consts[b.0 as usize]
                    && let Some(imm32) = small_u256_i32(c)
                {
                    let n = w.div_ceil(64) as usize;
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::AddRI { dst: dsts[0], imm: imm32 });
                    for k in 1..n {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                        out.push(MachInst::AdcRI { dst: dsts[k], imm: 0 });
                    }
                    if !w.is_multiple_of(64) {
                        emit_mask(w % 64, dsts[n - 1], out);
                    }
                } else {
                    let bs = self.vregs(*b);
                    emit_iadd(w, &dsts, &as_, &bs, out);
                }
            }
            Op::Isub(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if let Some(c) = self.val_consts[b.0 as usize]
                    && let Some(imm32) = small_u256_i32(c)
                {
                    let n = w.div_ceil(64) as usize;
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::SubRI { dst: dsts[0], imm: imm32 });
                    for k in 1..n {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                        out.push(MachInst::SbbRI { dst: dsts[k], imm: 0 });
                    }
                    if !w.is_multiple_of(64) {
                        emit_mask(w % 64, dsts[n - 1], out);
                    }
                } else {
                    let bs = self.vregs(*b);
                    emit_isub(w, &dsts, &as_, &bs, out);
                }
            }
            Op::Imul(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                if w <= 64 {
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::ImulRR { dst: dsts[0], src: bs[0] });
                    emit_mask(w, dsts[0], out);
                } else {
                    self.emit_imul_wide(w, &dsts, &as_, &bs, out);
                }
            }
            Op::Udiv(a, b) | Op::Urem(a, b) | Op::Sdiv(a, b) | Op::Srem(a, b) => {
                let res = result.unwrap();
                let signed = matches!(op, Op::Sdiv(..) | Op::Srem(..));
                let rem = matches!(op, Op::Urem(..) | Op::Srem(..));
                if !signed
                    && let Some(c) = self.val_consts[b.0 as usize]
                    && c.is_power_of_two()
                {
                    let dsts = self.vregs(res);
                    let srcs = self.vregs(*a);
                    if rem {
                        let mask = c - U256::from(1u64);
                        for k in 0..ty.num_limbs() {
                            let dst = dsts[k];
                            let imm = mask.as_limbs()[k];
                            if imm == 0 && w > 64 {
                                out.push(MachInst::MovImm64 { dst, imm });
                                continue;
                            }
                            out.push(MachInst::MovRR { dst, src: srcs[k] });
                            if imm == u64::MAX {
                                continue;
                            }
                            if let Ok(imm) = i32::try_from(imm) {
                                out.push(MachInst::AndRI { dst, imm });
                            } else {
                                let src = self.fresh_vreg();
                                out.push(MachInst::MovImm64 { dst: src, imm });
                                out.push(MachInst::AndRR { dst, src });
                            }
                        }
                    } else {
                        self.emit_ushr_const(w, &dsts, &srcs, c.trailing_zeros() as u32, out);
                    }
                } else if w <= 64 {
                    let dividend = self.vreg(*a);
                    let original = self.vreg(*b);
                    let dst = self.vreg(res);
                    let divisor = self.fresh_vreg();
                    let one = self.fresh_vreg();
                    out.push(MachInst::MovImm64 { dst: one, imm: 1 });
                    let lhs = if signed {
                        let tmp = self.fresh_vreg();
                        self.emit_sext_to_64(w, dividend, tmp, out);
                        self.emit_sext_to_64(w, original, divisor, out);
                        if w == 64 {
                            // MIN / 1 has the desired wrapping quotient and
                            // the same zero remainder as the trapping MIN / -1.
                            let min = self.fresh_vreg();
                            let overflow = self.fresh_vreg();
                            let neg_one = self.fresh_vreg();
                            out.push(MachInst::MovImm64 { dst: min, imm: i64::MIN as u64 });
                            out.push(MachInst::CmpRR { lhs: tmp, rhs: min });
                            out.push(MachInst::Setcc { cond: Cond::E, dst: overflow });
                            out.push(MachInst::CmpRI { lhs: divisor, imm: -1 });
                            out.push(MachInst::Setcc { cond: Cond::E, dst: neg_one });
                            out.push(MachInst::AndRR { dst: overflow, src: neg_one });
                            out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: divisor, src: one });
                        }
                        tmp
                    } else {
                        out.push(MachInst::MovRR { dst: divisor, src: original });
                        dividend
                    };
                    out.push(MachInst::TestRR { lhs: original, rhs: original });
                    out.push(MachInst::Cmovcc { cond: Cond::E, dst: divisor, src: one });
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: lhs });
                    if signed {
                        out.push(MachInst::Cqo);
                        out.push(MachInst::IdivR { src: divisor });
                    } else {
                        out.push(MachInst::MovImm64 { dst: Reg::Phys(PReg::Rdx), imm: 0 });
                        out.push(MachInst::DivR { src: divisor });
                    }
                    let result_reg = if rem { PReg::Rdx } else { PReg::Rax };
                    out.push(MachInst::MovRR { dst, src: Reg::Phys(result_reg) });
                    // DIV leaves flags undefined. Re-test the original divisor,
                    // which is itself the desired zero in the exceptional case.
                    out.push(MachInst::TestRR { lhs: original, rhs: original });
                    out.push(MachInst::Cmovcc { cond: Cond::E, dst, src: original });
                    emit_mask(w, dst, out);
                } else {
                    let (addr, name) = match (signed, rem) {
                        (false, false) => (synth_udiv256 as *const (), "synth_udiv256"),
                        (false, true) => (synth_urem256 as *const (), "synth_urem256"),
                        (true, false) => (synth_sdiv256 as *const (), "synth_sdiv256"),
                        (true, true) => (synth_srem256 as *const (), "synth_srem256"),
                    };
                    self.emit_wide_div_helper(addr as usize, name, w, signed, *a, *b, res, out)?;
                }
            }
            Op::UaddSat(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                if w <= 64 {
                    let max_val = crate::semantics::width_mask(w).as_limbs()[0];
                    let max_r = self.fresh_vreg();
                    out.push(MachInst::MovImm64 { dst: max_r, imm: max_val });
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::AddRR { dst: dsts[0], src: bs[0] });
                    if w == 64 {
                        out.push(MachInst::Cmovcc { cond: Cond::B, dst: dsts[0], src: max_r });
                    } else {
                        out.push(MachInst::CmpRR { lhs: dsts[0], rhs: max_r });
                        out.push(MachInst::Cmovcc { cond: Cond::A, dst: dsts[0], src: max_r });
                    }
                } else {
                    let n = ty.num_limbs();
                    if w.is_multiple_of(64) {
                        emit_iadd(w, &dsts, &as_, &bs, out);
                        // CF is set iff the w-bit unsigned addition overflowed.
                        let max_r = self.fresh_vreg();
                        out.push(MachInst::MovImm64 { dst: max_r, imm: u64::MAX });
                        for k in 0..n {
                            out.push(MachInst::Cmovcc { cond: Cond::B, dst: dsts[k], src: max_r });
                        }
                    } else {
                        // Non-multiple-of-64 wide width (e.g. i160): sum limbs without masking top
                        // limb yet. Since a[n-1], b[n-1] <= top_mask < 2^63, dsts[n-1] never wraps
                        // 64 bits and overflow occurred iff dsts[n-1] > top_mask.
                        out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                        out.push(MachInst::AddRR { dst: dsts[0], src: bs[0] });
                        for k in 1..n {
                            out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                            out.push(MachInst::AdcRR { dst: dsts[k], src: bs[k] });
                        }
                        let top_mask = (1u64 << (w % 64)) - 1;
                        let top_max = self.fresh_vreg();
                        let full_max = self.fresh_vreg();
                        out.push(MachInst::MovImm64 { dst: top_max, imm: top_mask });
                        out.push(MachInst::MovImm64 { dst: full_max, imm: u64::MAX });
                        out.push(MachInst::CmpRR { lhs: dsts[n - 1], rhs: top_max });
                        for k in 0..(n - 1) {
                            out.push(MachInst::Cmovcc {
                                cond: Cond::A,
                                dst: dsts[k],
                                src: full_max,
                            });
                        }
                        out.push(MachInst::Cmovcc {
                            cond: Cond::A,
                            dst: dsts[n - 1],
                            src: top_max,
                        });
                    }
                }
            }
            Op::Umax(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                if w <= 64 {
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::CmpRR { lhs: as_[0], rhs: bs[0] });
                    out.push(MachInst::Cmovcc { cond: Cond::B, dst: dsts[0], src: bs[0] });
                } else {
                    let cmp_r = self.fresh_vreg();
                    self.emit_icmp_wide(w, IntCC::UnsignedLessThan, &as_, &bs, cmp_r, out);
                    out.push(MachInst::TestRR { lhs: cmp_r, rhs: cmp_r });
                    for k in 0..ty.num_limbs() {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: bs[k] });
                    }
                }
            }
            Op::Umin(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                if w <= 64 {
                    out.push(MachInst::MovRR { dst: dsts[0], src: as_[0] });
                    out.push(MachInst::CmpRR { lhs: as_[0], rhs: bs[0] });
                    out.push(MachInst::Cmovcc { cond: Cond::A, dst: dsts[0], src: bs[0] });
                } else {
                    let cmp_r = self.fresh_vreg();
                    self.emit_icmp_wide(w, IntCC::UnsignedGreaterThan, &as_, &bs, cmp_r, out);
                    out.push(MachInst::TestRR { lhs: cmp_r, rhs: cmp_r });
                    for k in 0..ty.num_limbs() {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: bs[k] });
                    }
                }
            }
            Op::Bswap(a) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let tmp = self.fresh_vreg();
                emit_bswap(w, &dsts, &as_, tmp, out);
            }
            Op::Bitor(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                for k in 0..ty.num_limbs() {
                    out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                    out.push(MachInst::OrRR { dst: dsts[k], src: bs[k] });
                }
            }
            Op::Bitand(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                for k in 0..ty.num_limbs() {
                    out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                    out.push(MachInst::AndRR { dst: dsts[k], src: bs[k] });
                }
            }
            Op::Bitxor(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let bs = self.vregs(*b);
                for k in 0..ty.num_limbs() {
                    out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                    out.push(MachInst::XorRR { dst: dsts[k], src: bs[k] });
                }
            }
            Op::Bitnot(a) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                emit_bitnot(w, &dsts, &as_, out);
            }
            Op::Clz(a) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let t1 = self.fresh_vreg();
                let t2 = self.fresh_vreg();
                let t3 = self.fresh_vreg();
                emit_clz(w, &dsts, &as_, t1, t2, t3, out);
            }
            Op::Popcnt(a) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if w <= 64 {
                    out.push(MachInst::Popcnt64 { dst: dsts[0], src: as_[0] });
                } else {
                    let tmp = self.fresh_vreg();
                    out.push(MachInst::Popcnt64 { dst: dsts[0], src: as_[0] });
                    for k in 1..ty.num_limbs() {
                        out.push(MachInst::Popcnt64 { dst: tmp, src: as_[k] });
                        out.push(MachInst::AddRR { dst: dsts[0], src: tmp });
                        out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
                    }
                }
            }
            Op::Ishl(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if let Some(c) = self.val_consts[b.0 as usize] {
                    let sh = if c >= U256::from(w as u64) { w } else { c.as_limbs()[0] as u32 };
                    self.emit_ishl_const(w, &dsts, &as_, sh, out);
                } else {
                    let bs = self.vregs(*b);
                    let count = &bs[..self.val_limbs[b.0 as usize] as usize];
                    self.emit_ishl_dyn(w, &dsts, &as_, count, out);
                }
            }
            Op::Ushr(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if let Some(c) = self.val_consts[b.0 as usize] {
                    let sh = if c >= U256::from(w as u64) { w } else { c.as_limbs()[0] as u32 };
                    self.emit_ushr_const(w, &dsts, &as_, sh, out);
                } else {
                    let bs = self.vregs(*b);
                    let count = &bs[..self.val_limbs[b.0 as usize] as usize];
                    self.emit_ushr_dyn(w, &dsts, &as_, count, out);
                }
            }
            Op::Sshr(a, b) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                if let Some(c) = self.val_consts[b.0 as usize] {
                    let sh = if c >= U256::from(w as u64) { w } else { c.as_limbs()[0] as u32 };
                    self.emit_sshr_const(w, &dsts, &as_, sh, out);
                } else {
                    let bs = self.vregs(*b);
                    let count = &bs[..self.val_limbs[b.0 as usize] as usize];
                    self.emit_sshr_dyn(w, &dsts, &as_, count, out);
                }
            }
            Op::Icmp(cc, a, b) => {
                let res = result.unwrap();
                if self.skip_val[res.0 as usize] {
                    return Ok(());
                }
                let dst = self.vreg(res);
                let op_ty = self.func.value_type(*a);
                let op_w = op_ty.bit_width();
                let as_ = self.vregs(*a);
                if op_w <= 64 {
                    let is_signed = matches!(
                        cc,
                        IntCC::SignedLessThan
                            | IntCC::SignedGreaterThanOrEqual
                            | IntCC::SignedGreaterThan
                            | IntCC::SignedLessThanOrEqual
                    );
                    if (!is_signed || op_w == 64)
                        && let Some(imm32) = self.val_consts[b.0 as usize].and_then(small_u256_i32)
                    {
                        if imm32 == 0 && matches!(cc, IntCC::Equal | IntCC::NotEqual) {
                            out.push(MachInst::TestRR { lhs: as_[0], rhs: as_[0] });
                        } else {
                            out.push(MachInst::CmpRI { lhs: as_[0], imm: imm32 });
                        }
                        out.push(MachInst::Setcc { cond: intcc_to_cond(*cc), dst });
                    } else {
                        let bs = self.vregs(*b);
                        self.emit_icmp_scalar(op_w, *cc, as_[0], bs[0], dst, out);
                    }
                } else if matches!(cc, IntCC::Equal | IntCC::NotEqual)
                    && self.val_consts[b.0 as usize].is_some_and(|c| c.is_zero())
                {
                    let n = op_w.div_ceil(64) as usize;
                    let acc = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: acc, src: as_[0] });
                    for k in 1..n {
                        out.push(MachInst::OrRR { dst: acc, src: as_[k] });
                    }
                    out.push(MachInst::TestRR { lhs: acc, rhs: acc });
                    let cond = if *cc == IntCC::Equal { Cond::E } else { Cond::Ne };
                    out.push(MachInst::Setcc { cond, dst });
                } else {
                    let bs = self.vregs(*b);
                    self.emit_icmp_wide(op_w, *cc, &as_, &bs, dst, out);
                }
            }
            Op::Select { cond, then_val, else_val } => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let cr = self.vreg(*cond);
                let ts = self.vregs(*then_val);
                let es = self.vregs(*else_val);
                out.push(MachInst::TestRR { lhs: cr, rhs: cr });
                for k in 0..ty.num_limbs() {
                    out.push(MachInst::MovRR { dst: dsts[k], src: es[k] });
                    out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: ts[k] });
                }
            }
            Op::Zext(a) => {
                let res = result.unwrap();
                let src_ty = self.func.value_type(*a);
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let src_n = src_ty.num_limbs();
                let dst_n = ty.num_limbs();
                for k in 0..dst_n {
                    if k < src_n {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                    } else {
                        out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
                    }
                }
            }
            Op::Sext(a) => {
                let res = result.unwrap();
                let src_ty = self.func.value_type(*a);
                let src_w = src_ty.bit_width();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let src_n = src_ty.num_limbs();
                let dst_n = ty.num_limbs();
                if src_w <= 64 {
                    self.emit_sext_to_64(src_w, as_[0], dsts[0], out);
                    if dst_n == 1 {
                        emit_mask(w, dsts[0], out);
                    } else {
                        let fill = self.fresh_vreg();
                        out.push(MachInst::MovRR { dst: fill, src: dsts[0] });
                        out.push(MachInst::SarRI { dst: fill, imm: 63 });
                        for k in 1..dst_n {
                            out.push(MachInst::MovRR { dst: dsts[k], src: fill });
                        }
                        if !w.is_multiple_of(64) {
                            emit_mask(w % 64, dsts[dst_n - 1], out);
                        }
                    }
                } else {
                    for k in 0..src_n {
                        out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                    }
                    let top_bits = src_w % 64;
                    let fill = self.fresh_vreg();
                    if top_bits != 0 {
                        self.emit_sext_to_64(top_bits, as_[src_n - 1], dsts[src_n - 1], out);
                    }
                    out.push(MachInst::MovRR { dst: fill, src: dsts[src_n - 1] });
                    out.push(MachInst::SarRI { dst: fill, imm: 63 });
                    for k in src_n..dst_n {
                        out.push(MachInst::MovRR { dst: dsts[k], src: fill });
                    }
                    if !w.is_multiple_of(64) {
                        emit_mask(w % 64, dsts[dst_n - 1], out);
                    }
                }
            }
            Op::Ireduce(a) => {
                let res = result.unwrap();
                let dsts = self.vregs(res);
                let as_ = self.vregs(*a);
                let dst_n = ty.num_limbs();
                for k in 0..dst_n {
                    out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                }
                if !w.is_multiple_of(64) {
                    emit_mask(w % 64, dsts[dst_n - 1], out);
                }
            }
            Op::IntToPtr(a) => {
                let dst = self.vreg(result.unwrap());
                let src = self.vreg(*a);
                out.push(MachInst::MovRR { dst, src });
            }
            Op::Call { func, args } => {
                let decl = self.module.decls.get(func.0 as usize).ok_or("invalid call target")?;
                let addr = decl
                    .address
                    .filter(|&p| p != 0)
                    .ok_or_else(|| format!("unresolved call to {}", decl.name))?;
                // The IR has no separate variadic signature bit. printf is
                // variadic even for a format-only call; extra arguments beyond
                // the fixed prefix also require the SysV vector count.
                let variadic = decl.name == "printf" || args.len() > decl.params.len();
                if args.len() < decl.params.len() {
                    return Err(format!("missing arguments for {}", decl.name));
                }
                for (&arg, &ty) in args.iter().zip(&decl.params) {
                    if self.func.value_type(arg).bit_width() != abi_width(ty)? {
                        return Err(format!("argument width mismatch for {}", decl.name));
                    }
                }
                let (args, bytes) = sysv_args(self.func, &self.val_regs, args)?;
                self.outgoing_bytes = self.outgoing_bytes.max(bytes);
                let ret_bits = decl.ret.map(abi_width).transpose()?.unwrap_or(0);
                let ret = match result {
                    Some(r) if ret_bits == w => self.vregs(r)[..ty.num_limbs()].to_vec(),
                    Some(_) => return Err("call result width mismatch".into()),
                    None => Vec::new(),
                };
                out.push(MachInst::CallAbs {
                    addr,
                    name: decl.name.clone(),
                    args,
                    variadic,
                    ret,
                    ret_bits,
                });
            }
            Op::Br(target) => {
                out.push(MachInst::Jmp { target: *target });
                succs.push(*target);
            }
            Op::BrIf { cond, then_bb, else_bb, .. } => {
                if self.skip_val[cond.0 as usize] {
                    let def_id = self.func.value_def[cond.0 as usize];
                    if let Op::Icmp(cc, a, b) = self.func.insts[def_id.0 as usize].op {
                        let op_w = self.func.value_type(a).bit_width();
                        let as_ = self.vregs(a);
                        let jcc_cond = if op_w <= 64 {
                            let is_signed = matches!(
                                cc,
                                IntCC::SignedLessThan
                                    | IntCC::SignedGreaterThanOrEqual
                                    | IntCC::SignedGreaterThan
                                    | IntCC::SignedLessThanOrEqual
                            );
                            if (!is_signed || op_w == 64)
                                && let Some(imm32) =
                                    self.val_consts[b.0 as usize].and_then(small_u256_i32)
                            {
                                if imm32 == 0 && matches!(cc, IntCC::Equal | IntCC::NotEqual) {
                                    out.push(MachInst::TestRR { lhs: as_[0], rhs: as_[0] });
                                } else {
                                    out.push(MachInst::CmpRI { lhs: as_[0], imm: imm32 });
                                }
                            } else {
                                let bs = self.vregs(b);
                                if is_signed && op_w < 64 {
                                    let sa = self.fresh_vreg();
                                    let sb = self.fresh_vreg();
                                    self.emit_sext_to_64(op_w, as_[0], sa, out);
                                    self.emit_sext_to_64(op_w, bs[0], sb, out);
                                    out.push(MachInst::CmpRR { lhs: sa, rhs: sb });
                                } else {
                                    out.push(MachInst::CmpRR { lhs: as_[0], rhs: bs[0] });
                                }
                            }
                            intcc_to_cond(cc)
                        } else if matches!(cc, IntCC::Equal | IntCC::NotEqual)
                            && self.val_consts[b.0 as usize].is_some_and(|c| c.is_zero())
                        {
                            let n = op_w.div_ceil(64) as usize;
                            let acc = self.fresh_vreg();
                            out.push(MachInst::MovRR { dst: acc, src: as_[0] });
                            for k in 1..n {
                                out.push(MachInst::OrRR { dst: acc, src: as_[k] });
                            }
                            out.push(MachInst::TestRR { lhs: acc, rhs: acc });
                            if cc == IntCC::Equal { Cond::E } else { Cond::Ne }
                        } else {
                            let bs = self.vregs(b);
                            let tmp = self.fresh_vreg();
                            self.emit_icmp_wide(op_w, cc, &as_, &bs, tmp, out);
                            out.push(MachInst::TestRR { lhs: tmp, rhs: tmp });
                            Cond::Ne
                        };
                        out.push(MachInst::Jcc { cond: jcc_cond, target: *then_bb });
                        out.push(MachInst::Jmp { target: *else_bb });
                        succs.push(*then_bb);
                        if else_bb != then_bb {
                            succs.push(*else_bb);
                        }
                        return Ok(());
                    }
                }
                let cr = self.vreg(*cond);
                out.push(MachInst::TestRR { lhs: cr, rhs: cr });
                out.push(MachInst::Jcc { cond: Cond::Ne, target: *then_bb });
                out.push(MachInst::Jmp { target: *else_bb });
                succs.push(*then_bb);
                if else_bb != then_bb {
                    succs.push(*else_bb);
                }
            }
            Op::Switch { index, default_bb, targets } => {
                // All paths for an original (predecessor, target) must go
                // through the same phi copies, even from different BST nodes.
                let mut tramps = HashMap::with_capacity(edge_moves.len());
                for (target, moves) in edge_moves.drain(..) {
                    let id = BlockId(self.next_block_id);
                    self.next_block_id += 1;
                    tramps.insert(target, id);
                    self.extra_blocks.push(MachBlock {
                        id,
                        name: format!("sw_edge_{}", id.0),
                        insts: vec![MachInst::Jmp { target }],
                        succs: vec![target],
                        edge_moves: vec![(target, moves)],
                    });
                }
                let resolve = |t| tramps.get(&t).copied().unwrap_or(t);
                let default_bb = resolve(*default_bb);
                let selector = self.func.value_type(*index);
                let limbs = self.vregs(*index);
                if selector.bit_width() > 64 && !targets.is_empty() {
                    let hi = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: hi, src: limbs[1] });
                    for &src in &limbs[2..selector.num_limbs()] {
                        out.push(MachInst::OrRR { dst: hi, src });
                    }
                    out.push(MachInst::TestRR { lhs: hi, rhs: hi });
                    out.push(MachInst::Jcc { cond: Cond::Ne, target: default_bb });
                    succs.push(default_bb);
                }
                let mask = u64::MAX >> (64 - selector.bit_width().min(64));
                let mut sorted: Vec<_> =
                    targets.iter().map(|&(v, t)| (v & mask, resolve(t))).collect();
                // Stable: first case wins when distinct input literals normalize to one key.
                sort_cases(&mut sorted);
                sorted.dedup_by_key(|p| p.0);
                self.emit_switch(limbs[0], default_bb, &sorted, out, succs);
            }
            Op::Ret(val) => {
                if self.func.ret.map(abi_width).transpose()?
                    != val.map(|v| self.func.value_type(v).bit_width())
                {
                    return Err("return width mismatch".into());
                }
                let vals = if let Some(id) = *val {
                    let ty = self.func.value_type(id);
                    abi_width(ty)?;
                    self.vregs(id)[..ty.num_limbs()].to_vec()
                } else {
                    Vec::new()
                };
                out.push(MachInst::Ret { vals });
            }
            Op::Unreachable => {
                out.push(MachInst::Ud2);
            }
        }
        Ok(())
    }

    fn emit_switch(
        &mut self,
        idx_r: Reg,
        default_bb: BlockId,
        sorted: &[(u64, BlockId)],
        out: &mut Vec<MachInst>,
        succs: &mut Vec<BlockId>,
    ) {
        if sorted.len() <= 3 {
            self.emit_switch_bst(idx_r, default_bb, sorted, out, succs);
            return;
        }

        let min_val = sorted[0].0;
        let max_val = sorted[sorted.len() - 1].0;
        let span = max_val.checked_sub(min_val).and_then(|d| d.checked_add(1));
        let dense_limit = (sorted.len() as u64).saturating_mul(8).max(64);
        if let Some(s) = span
            && s <= 32768
            && s <= dense_limit
        {
            // O(1) RIP-relative jump table.
            let mut dense = vec![default_bb; s as usize];
            for &(v, target) in sorted {
                dense[(v - min_val) as usize] = target;
                succs.push(target);
            }
            succs.push(default_bb);
            let table_idx = if min_val == 0 {
                idx_r
            } else {
                let t = self.fresh_vreg();
                out.push(MachInst::MovRR { dst: t, src: idx_r });
                if let Ok(imm32) = i32::try_from(min_val as i64) {
                    out.push(MachInst::SubRI { dst: t, imm: imm32 });
                } else {
                    let m = self.fresh_vreg();
                    out.push(MachInst::MovImm64 { dst: m, imm: min_val });
                    out.push(MachInst::SubRR { dst: t, src: m });
                }
                t
            };
            out.push(MachInst::JumpTable { idx: table_idx, default_bb, targets: dense });
            return;
        }

        // Sparse switch: O(log N) balanced binary search tree.
        self.emit_switch_bst(idx_r, default_bb, sorted, out, succs);
    }

    fn emit_cmp_imm64(&mut self, lhs: Reg, val: u64, out: &mut Vec<MachInst>) {
        if let Ok(imm32) = i32::try_from(val as i64) {
            out.push(MachInst::CmpRI { lhs, imm: imm32 });
        } else {
            let tmp = self.fresh_vreg();
            out.push(MachInst::MovImm64 { dst: tmp, imm: val });
            out.push(MachInst::CmpRR { lhs, rhs: tmp });
        }
    }

    fn emit_switch_bst(
        &mut self,
        idx_r: Reg,
        default_bb: BlockId,
        cases: &[(u64, BlockId)],
        out: &mut Vec<MachInst>,
        succs: &mut Vec<BlockId>,
    ) {
        if cases.len() <= 3 {
            for &(case_val, target) in cases {
                self.emit_cmp_imm64(idx_r, case_val, out);
                out.push(MachInst::Jcc { cond: Cond::E, target });
                succs.push(target);
            }
            out.push(MachInst::Jmp { target: default_bb });
            succs.push(default_bb);
            return;
        }
        let mid = cases.len() / 2;
        let (mid_val, mid_target) = cases[mid];
        let lo_cases = &cases[..mid];
        let hi_cases = &cases[mid + 1..];
        let hi_bb = if hi_cases.is_empty() {
            default_bb
        } else {
            let id = BlockId(self.next_block_id);
            self.next_block_id += 1;
            let mut hi_out = Vec::new();
            let mut hi_succs = Vec::new();
            self.emit_switch_bst(idx_r, default_bb, hi_cases, &mut hi_out, &mut hi_succs);
            self.extra_blocks.push(MachBlock {
                id,
                name: format!("sw_hi_{}", id.0),
                insts: hi_out,
                succs: hi_succs,
                edge_moves: Vec::new(),
            });
            id
        };
        self.emit_cmp_imm64(idx_r, mid_val, out);
        out.push(MachInst::Jcc { cond: Cond::E, target: mid_target });
        out.push(MachInst::Jcc { cond: Cond::A, target: hi_bb });
        succs.push(mid_target);
        succs.push(hi_bb);
        self.emit_switch_bst(idx_r, default_bb, lo_cases, out, succs);
    }

    fn emit_load(
        &mut self,
        ty: IrType,
        res: ValueId,
        base: Reg,
        disp: i32,
        out: &mut Vec<MachInst>,
    ) {
        let dsts = self.vregs(res);
        match ty {
            IrType::Int(1) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B1 });
                out.push(MachInst::AndRI { dst: dsts[0], imm: 1 });
            }
            IrType::Int(8) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B1 });
            }
            IrType::Int(16) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B2 });
            }
            IrType::Int(32) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B4 });
            }
            IrType::Int(64) | IrType::Ptr => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B8 });
            }
            IrType::Int(128) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B8 });
                out.push(MachInst::Load {
                    dst: dsts[1],
                    base,
                    disp: disp + 8,
                    width: MemWidth::B8,
                });
            }
            IrType::Int(160) => {
                out.push(MachInst::Load { dst: dsts[0], base, disp, width: MemWidth::B8 });
                out.push(MachInst::Load {
                    dst: dsts[1],
                    base,
                    disp: disp + 8,
                    width: MemWidth::B8,
                });
                out.push(MachInst::Load {
                    dst: dsts[2],
                    base,
                    disp: disp + 16,
                    width: MemWidth::B4,
                });
            }
            IrType::Int(256) => {
                for k in 0..4 {
                    out.push(MachInst::Load {
                        dst: dsts[k],
                        base,
                        disp: disp + (k as i32) * 8,
                        width: MemWidth::B8,
                    });
                }
            }
            other => panic!("unsupported load type: {other}"),
        }
    }

    fn emit_store(
        &mut self,
        ty: IrType,
        val: ValueId,
        base: Reg,
        disp: i32,
        out: &mut Vec<MachInst>,
    ) {
        let srcs = self.vregs(val);
        match ty {
            IrType::Int(1) | IrType::Int(8) => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B1 });
            }
            IrType::Int(16) => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B2 });
            }
            IrType::Int(32) => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B4 });
            }
            IrType::Int(64) | IrType::Ptr => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B8 });
            }
            IrType::Int(128) => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B8 });
                out.push(MachInst::Store {
                    src: srcs[1],
                    base,
                    disp: disp + 8,
                    width: MemWidth::B8,
                });
            }
            IrType::Int(160) => {
                out.push(MachInst::Store { src: srcs[0], base, disp, width: MemWidth::B8 });
                out.push(MachInst::Store {
                    src: srcs[1],
                    base,
                    disp: disp + 8,
                    width: MemWidth::B8,
                });
                out.push(MachInst::Store {
                    src: srcs[2],
                    base,
                    disp: disp + 16,
                    width: MemWidth::B4,
                });
            }
            IrType::Int(256) => {
                for k in 0..4 {
                    out.push(MachInst::Store {
                        src: srcs[k],
                        base,
                        disp: disp + (k as i32) * 8,
                        width: MemWidth::B8,
                    });
                }
            }
            other => panic!("unsupported store type: {other}"),
        }
    }

    fn emit_sext_to_64(&self, src_w: u32, src: Reg, dst: Reg, out: &mut Vec<MachInst>) {
        match src_w {
            1 => {
                out.push(MachInst::MovRR { dst, src });
                out.push(MachInst::AndRI { dst, imm: 1 });
                out.push(MachInst::NegR { dst });
            }
            8 => out.push(MachInst::Movsx8 { dst, src }),
            16 => out.push(MachInst::Movsx16 { dst, src }),
            32 => out.push(MachInst::Movsx32 { dst, src }),
            64 => out.push(MachInst::MovRR { dst, src }),
            w => {
                let sh = (64 - w) as u8;
                out.push(MachInst::MovRR { dst, src });
                out.push(MachInst::ShlRI { dst, imm: sh });
                out.push(MachInst::SarRI { dst, imm: sh });
            }
        }
    }

    fn emit_icmp_scalar(
        &mut self,
        w: u32,
        cc: IntCC,
        a: Reg,
        b: Reg,
        dst: Reg,
        out: &mut Vec<MachInst>,
    ) {
        let is_signed = matches!(
            cc,
            IntCC::SignedLessThan
                | IntCC::SignedGreaterThanOrEqual
                | IntCC::SignedGreaterThan
                | IntCC::SignedLessThanOrEqual
        );
        if is_signed && w < 64 {
            let sa = self.fresh_vreg();
            let sb = self.fresh_vreg();
            self.emit_sext_to_64(w, a, sa, out);
            self.emit_sext_to_64(w, b, sb, out);
            out.push(MachInst::CmpRR { lhs: sa, rhs: sb });
        } else {
            out.push(MachInst::CmpRR { lhs: a, rhs: b });
        }
        out.push(MachInst::Setcc { cond: intcc_to_cond(cc), dst });
    }

    fn emit_icmp_wide(
        &mut self,
        w: u32,
        cc: IntCC,
        a: &[Reg; 4],
        b: &[Reg; 4],
        dst: Reg,
        out: &mut Vec<MachInst>,
    ) {
        let n = w.div_ceil(64) as usize;
        match cc {
            IntCC::Equal | IntCC::NotEqual => {
                let acc = self.fresh_vreg();
                let tmp = self.fresh_vreg();
                out.push(MachInst::MovRR { dst: acc, src: a[0] });
                out.push(MachInst::XorRR { dst: acc, src: b[0] });
                for k in 1..n {
                    out.push(MachInst::MovRR { dst: tmp, src: a[k] });
                    out.push(MachInst::XorRR { dst: tmp, src: b[k] });
                    out.push(MachInst::OrRR { dst: acc, src: tmp });
                }
                out.push(MachInst::TestRR { lhs: acc, rhs: acc });
                let cond = if cc == IntCC::Equal { Cond::E } else { Cond::Ne };
                out.push(MachInst::Setcc { cond, dst });
            }
            IntCC::UnsignedLessThan
            | IntCC::UnsignedGreaterThanOrEqual
            | IntCC::UnsignedGreaterThan
            | IntCC::UnsignedLessThanOrEqual
            | IntCC::SignedLessThan
            | IntCC::SignedGreaterThanOrEqual
            | IntCC::SignedGreaterThan
            | IntCC::SignedLessThanOrEqual => {
                let (lhs, rhs, cond) = match cc {
                    IntCC::UnsignedLessThan => (a, b, Cond::B),
                    IntCC::UnsignedGreaterThanOrEqual => (a, b, Cond::Ae),
                    IntCC::UnsignedGreaterThan => (b, a, Cond::B),
                    IntCC::UnsignedLessThanOrEqual => (b, a, Cond::Ae),
                    IntCC::SignedLessThan => (a, b, Cond::L),
                    IntCC::SignedGreaterThanOrEqual => (a, b, Cond::Ge),
                    IntCC::SignedGreaterThan => (b, a, Cond::L),
                    IntCC::SignedLessThanOrEqual => (b, a, Cond::Ge),
                    _ => unreachable!(),
                };
                let tmp = self.fresh_vreg();
                out.push(MachInst::MovRR { dst: tmp, src: lhs[0] });
                out.push(MachInst::SubRR { dst: tmp, src: rhs[0] });
                for k in 1..n {
                    if k == n - 1 && !w.is_multiple_of(64) && matches!(cond, Cond::L | Cond::Ge) {
                        // Sign-extend top partial limb (e.g. i160) while preserving CF!
                        let sl = self.fresh_vreg();
                        let sr = self.fresh_vreg();
                        let sh = (64 - (w % 64)) as u8;
                        // Save CF via sbb before shifting? Better: handle i160 signed cmp with full
                        // 256-bit trick: Actually, i160 is never signed-compared in EVM, but let's
                        // be sound anyway:
                        let cf_r = self.fresh_vreg();
                        out.push(MachInst::Setcc { cond: Cond::B, dst: cf_r });
                        out.push(MachInst::MovRR { dst: sl, src: lhs[k] });
                        out.push(MachInst::ShlRI { dst: sl, imm: sh });
                        out.push(MachInst::SarRI { dst: sl, imm: sh });
                        out.push(MachInst::MovRR { dst: sr, src: rhs[k] });
                        out.push(MachInst::ShlRI { dst: sr, imm: sh });
                        out.push(MachInst::SarRI { dst: sr, imm: sh });
                        out.push(MachInst::CmpRI { lhs: cf_r, imm: 1 }); // CF = (cf_r < 1) -> invert!
                        out.push(MachInst::NegR { dst: cf_r }); // CF = (cf_r != 0)
                        out.push(MachInst::SbbRR { dst: sl, src: sr });
                    } else {
                        out.push(MachInst::MovRR { dst: tmp, src: lhs[k] });
                        out.push(MachInst::SbbRR { dst: tmp, src: rhs[k] });
                    }
                }
                out.push(MachInst::Setcc { cond, dst });
            }
        }
    }

    fn emit_imul_wide(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg; 4],
        out: &mut Vec<MachInst>,
    ) {
        let n = w.div_ceil(64) as usize;
        // Schoolbook n x n -> lower n limbs with minimal register pressure:
        // 1. Initialize dsts[0], dsts[1] directly from a[0] * b[0] (no zero reg needed!).
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: a[0] });
        out.push(MachInst::MulR { src: b[0] });
        out.push(MachInst::MovRR { dst: dsts[0], src: Reg::Phys(PReg::Rax) });
        out.push(MachInst::MovRR { dst: dsts[1], src: Reg::Phys(PReg::Rdx) });
        for k in 2..n {
            out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
        }

        // 2. Full 64x64->128 products for i + j < n - 1 (excluding (0, 0)), using AdcRI(0).
        for i in 0..n {
            for j in 0..(n - 1 - i) {
                if i == 0 && j == 0 {
                    continue;
                }
                let k = i + j;
                let lo = self.fresh_vreg();
                let hi = self.fresh_vreg();
                out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: a[i] });
                out.push(MachInst::MulR { src: b[j] });
                out.push(MachInst::MovRR { dst: lo, src: Reg::Phys(PReg::Rax) });
                out.push(MachInst::MovRR { dst: hi, src: Reg::Phys(PReg::Rdx) });
                out.push(MachInst::AddRR { dst: dsts[k], src: lo });
                out.push(MachInst::AdcRR { dst: dsts[k + 1], src: hi });
                for m in (k + 2)..n {
                    out.push(MachInst::AdcRI { dst: dsts[m], imm: 0 });
                }
            }
        }

        // 3. Low-64-only products for the top limb (i + j == n - 1) via ImulRR (no rdx clobber!).
        for i in 0..n {
            let j = n - 1 - i;
            let prod = self.fresh_vreg();
            out.push(MachInst::MovRR { dst: prod, src: a[i] });
            out.push(MachInst::ImulRR { dst: prod, src: b[j] });
            out.push(MachInst::AddRR { dst: dsts[n - 1], src: prod });
        }

        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_wide_div_helper(
        &mut self,
        helper_addr: usize,
        name: &str,
        w: u32,
        signed: bool,
        a: ValueId,
        b: ValueId,
        res: ValueId,
        out: &mut Vec<MachInst>,
    ) -> Result<(), String> {
        let n = w.div_ceil(64) as usize;
        let base_off = self.ensure_wide_div_scratch()?;
        let pa = self.fresh_vreg();
        let pb = self.fresh_vreg();
        let po = self.fresh_vreg();
        out.push(MachInst::Lea { dst: pa, base: Reg::Phys(PReg::Rbp), disp: base_off });
        out.push(MachInst::Lea { dst: pb, base: Reg::Phys(PReg::Rbp), disp: base_off + 32 });
        out.push(MachInst::Lea { dst: po, base: Reg::Phys(PReg::Rbp), disp: base_off + 64 });
        let as_ = self.vregs(a);
        let bs = self.vregs(b);
        let mut store_operand = |limbs: &[Reg; 4], ptr: Reg| {
            for k in 0..(n - 1) {
                out.push(MachInst::Store {
                    src: limbs[k],
                    base: ptr,
                    disp: (k as i32) * 8,
                    width: MemWidth::B8,
                });
            }
            let top = if signed && !w.is_multiple_of(64) {
                let t = self.fresh_vreg();
                let sh = (64 - (w % 64)) as u8;
                out.push(MachInst::MovRR { dst: t, src: limbs[n - 1] });
                out.push(MachInst::ShlRI { dst: t, imm: sh });
                out.push(MachInst::SarRI { dst: t, imm: sh });
                t
            } else {
                limbs[n - 1]
            };
            out.push(MachInst::Store {
                src: top,
                base: ptr,
                disp: ((n - 1) as i32) * 8,
                width: MemWidth::B8,
            });
            if n < 4 {
                let fill = self.fresh_vreg();
                if signed {
                    out.push(MachInst::MovRR { dst: fill, src: top });
                    out.push(MachInst::SarRI { dst: fill, imm: 63 });
                } else {
                    out.push(MachInst::MovImm64 { dst: fill, imm: 0 });
                }
                for k in n..4 {
                    out.push(MachInst::Store {
                        src: fill,
                        base: ptr,
                        disp: (k as i32) * 8,
                        width: MemWidth::B8,
                    });
                }
            }
        };
        store_operand(&as_, pa);
        store_operand(&bs, pb);
        out.push(MachInst::CallAbs {
            addr: helper_addr,
            name: name.to_string(),
            args: [pa, pb, po]
                .into_iter()
                .zip(PReg::SYSV_ARGS)
                .map(|(reg, p)| ParamLoc { reg, bit_width: 64, loc: ArgLoc::Reg(p) })
                .collect(),
            ret: Vec::new(),
            ret_bits: 0,
            variadic: false,
        });
        let dsts = self.vregs(res);
        for k in 0..n {
            out.push(MachInst::Load {
                dst: dsts[k],
                base: po,
                disp: (k as i32) * 8,
                width: MemWidth::B8,
            });
        }
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
        Ok(())
    }

    fn emit_ishl_const(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        sh: u32,
        out: &mut Vec<MachInst>,
    ) {
        let n = w.div_ceil(64) as usize;
        if sh >= w {
            for k in 0..n {
                out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
            }
            return;
        }
        if n == 1 {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            if sh > 0 {
                out.push(MachInst::ShlRI { dst: dsts[0], imm: sh as u8 });
            }
            emit_mask(w, dsts[0], out);
            return;
        }
        let ws = (sh / 64) as usize;
        let bs = (sh % 64) as u8;
        for k in (0..n).rev() {
            if k < ws {
                out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
            } else if bs == 0 {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[k - ws] });
            } else if k == ws {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[0] });
                out.push(MachInst::ShlRI { dst: dsts[k], imm: bs });
            } else {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[k - ws] });
                out.push(MachInst::ShldRI { dst: dsts[k], src: a[k - ws - 1], imm: bs });
            }
        }
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    fn emit_ushr_const(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        sh: u32,
        out: &mut Vec<MachInst>,
    ) {
        let n = w.div_ceil(64) as usize;
        if sh >= w {
            for k in 0..n {
                out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
            }
            return;
        }
        if n == 1 {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            if sh > 0 {
                out.push(MachInst::ShrRI { dst: dsts[0], imm: sh as u8 });
            }
            return;
        }
        let ws = (sh / 64) as usize;
        let bs = (sh % 64) as u8;
        for k in 0..n {
            if k + ws >= n {
                out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
            } else if bs == 0 {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[k + ws] });
            } else if k + ws == n - 1 {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[n - 1] });
                out.push(MachInst::ShrRI { dst: dsts[k], imm: bs });
            } else {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[k + ws] });
                out.push(MachInst::ShrdRI { dst: dsts[k], src: a[k + ws + 1], imm: bs });
            }
        }
    }

    fn emit_sshr_const(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        sh: u32,
        out: &mut Vec<MachInst>,
    ) {
        let n = w.div_ceil(64) as usize;
        if n == 1 {
            self.emit_sext_to_64(w, a[0], dsts[0], out);
            let amt = sh.min(63) as u8;
            if amt > 0 {
                out.push(MachInst::SarRI { dst: dsts[0], imm: amt });
            }
            emit_mask(w, dsts[0], out);
            return;
        }
        let fill = self.fresh_vreg();
        if !w.is_multiple_of(64) {
            self.emit_sext_to_64(w % 64, a[n - 1], fill, out);
        } else {
            out.push(MachInst::MovRR { dst: fill, src: a[n - 1] });
        }
        out.push(MachInst::SarRI { dst: fill, imm: 63 });
        if sh >= w {
            for k in 0..n {
                out.push(MachInst::MovRR { dst: dsts[k], src: fill });
            }
            if !w.is_multiple_of(64) {
                emit_mask(w % 64, dsts[n - 1], out);
            }
            return;
        }
        let ws = (sh / 64) as usize;
        let bs = (sh % 64) as u8;
        let top = if !w.is_multiple_of(64) {
            let t = self.fresh_vreg();
            self.emit_sext_to_64(w % 64, a[n - 1], t, out);
            t
        } else {
            a[n - 1]
        };
        for k in 0..n {
            if k + ws >= n {
                out.push(MachInst::MovRR { dst: dsts[k], src: fill });
            } else if bs == 0 {
                let src = if k + ws == n - 1 { top } else { a[k + ws] };
                out.push(MachInst::MovRR { dst: dsts[k], src });
            } else if k + ws == n - 1 {
                out.push(MachInst::MovRR { dst: dsts[k], src: top });
                out.push(MachInst::SarRI { dst: dsts[k], imm: bs });
            } else {
                let hi = if k + ws + 1 == n - 1 { top } else { a[k + ws + 1] };
                out.push(MachInst::MovRR { dst: dsts[k], src: a[k + ws] });
                out.push(MachInst::ShrdRI { dst: dsts[k], src: hi, imm: bs });
            }
        }
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    // Hardware masks CL to six bits. An out-of-range shift instead produces
    // zero (or the sign fill), regardless of the width of the count operand.
    fn fill_overshift(
        &mut self,
        w: u32,
        count: &[Reg],
        dsts: &[Reg],
        fill: Reg,
        out: &mut Vec<MachInst>,
    ) {
        out.push(MachInst::CmpRI { lhs: count[0], imm: w as i32 });
        let cond = if count.len() == 1 {
            Cond::Ae
        } else {
            let high = self.fresh_vreg();
            out.push(MachInst::Setcc { cond: Cond::Ae, dst: high });
            for &src in &count[1..] {
                out.push(MachInst::OrRR { dst: high, src });
            }
            out.push(MachInst::TestRR { lhs: high, rhs: high });
            Cond::Ne
        };
        for &dst in dsts {
            out.push(MachInst::Cmovcc { cond, dst, src: fill });
        }
    }

    fn emit_ishl_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let zero = self.fresh_vreg();
            out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::ShlCl { dst: dsts[0] });
            self.fill_overshift(w, b, &dsts[..1], zero, out);
            emit_mask(w, dsts[0], out);
            return;
        }
        // Wide (65..=256-bit) branchless dynamic left shift using fresh temps for unused limbs.
        let n = w.div_ceil(64) as usize;
        let zero = self.fresh_vreg();
        out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
        let sa = [
            a[0],
            if n > 1 { a[1] } else { zero },
            if n > 2 { a[2] } else { zero },
            if n > 3 { a[3] } else { zero },
        ];
        let td = [
            dsts[0],
            if n > 1 { dsts[1] } else { self.fresh_vreg() },
            if n > 2 { dsts[2] } else { self.fresh_vreg() },
            if n > 3 { dsts[3] } else { self.fresh_vreg() },
        ];

        // Step 1: bit shift by (b[0] & 63) in CL.
        out.push(MachInst::MovRR { dst: td[3], src: sa[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: td[3], src: sa[2] });
        out.push(MachInst::MovRR { dst: td[2], src: sa[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: td[2], src: sa[1] });
        out.push(MachInst::MovRR { dst: td[1], src: sa[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: td[1], src: sa[0] });
        out.push(MachInst::MovRR { dst: td[0], src: sa[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShlCl { dst: td[0] });

        // Step 2: limb shift by 2 if (b[0] & 128) != 0.
        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: td[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: td[0] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: zero });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: zero });

        // Step 3: limb shift by 1 if (b[0] & 64) != 0.
        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: td[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: td[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: td[0] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: zero });

        // Step 4: zero all active limbs if the full count is out of range.
        self.fill_overshift(w, b, &td[..n], zero, out);
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    fn emit_ushr_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let zero = self.fresh_vreg();
            out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::ShrCl { dst: dsts[0] });
            self.fill_overshift(w, b, &dsts[..1], zero, out);
            return;
        }
        // Wide (65..=256-bit) branchless dynamic logical right shift using fresh temps.
        let n = w.div_ceil(64) as usize;
        let zero = self.fresh_vreg();
        out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
        let sa = [
            a[0],
            if n > 1 { a[1] } else { zero },
            if n > 2 { a[2] } else { zero },
            if n > 3 { a[3] } else { zero },
        ];
        let td = [
            dsts[0],
            if n > 1 { dsts[1] } else { self.fresh_vreg() },
            if n > 2 { dsts[2] } else { self.fresh_vreg() },
            if n > 3 { dsts[3] } else { self.fresh_vreg() },
        ];

        out.push(MachInst::MovRR { dst: td[0], src: sa[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[0], src: sa[1] });
        out.push(MachInst::MovRR { dst: td[1], src: sa[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[1], src: sa[2] });
        out.push(MachInst::MovRR { dst: td[2], src: sa[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[2], src: sa[3] });
        out.push(MachInst::MovRR { dst: td[3], src: sa[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrCl { dst: td[3] });

        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: td[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: td[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: zero });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: zero });

        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: td[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: td[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: td[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: zero });

        self.fill_overshift(w, b, &td[..n], zero, out);
    }

    fn emit_sshr_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let fill = self.fresh_vreg();
            self.emit_sext_to_64(w, a[0], dsts[0], out);
            out.push(MachInst::MovRR { dst: fill, src: dsts[0] });
            out.push(MachInst::SarRI { dst: fill, imm: 63 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::SarCl { dst: dsts[0] });
            self.fill_overshift(w, b, &dsts[..1], fill, out);
            emit_mask(w, dsts[0], out);
            return;
        }
        // Wide (65..=256-bit) branchless dynamic arithmetic right shift using fresh temps.
        let n = w.div_ceil(64) as usize;
        let top = if !w.is_multiple_of(64) {
            let t = self.fresh_vreg();
            let sh = (64 - (w % 64)) as u8;
            out.push(MachInst::MovRR { dst: t, src: a[n - 1] });
            out.push(MachInst::ShlRI { dst: t, imm: sh });
            out.push(MachInst::SarRI { dst: t, imm: sh });
            t
        } else {
            a[n - 1]
        };
        let fill = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: fill, src: top });
        out.push(MachInst::SarRI { dst: fill, imm: 63 });
        let sa = [
            if n == 1 { top } else { a[0] },
            if n == 2 {
                top
            } else if n > 2 {
                a[1]
            } else {
                fill
            },
            if n == 3 {
                top
            } else if n > 3 {
                a[2]
            } else {
                fill
            },
            if n == 4 { top } else { fill },
        ];
        let td = [
            dsts[0],
            if n > 1 { dsts[1] } else { self.fresh_vreg() },
            if n > 2 { dsts[2] } else { self.fresh_vreg() },
            if n > 3 { dsts[3] } else { self.fresh_vreg() },
        ];

        out.push(MachInst::MovRR { dst: td[0], src: sa[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[0], src: sa[1] });
        out.push(MachInst::MovRR { dst: td[1], src: sa[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[1], src: sa[2] });
        out.push(MachInst::MovRR { dst: td[2], src: sa[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: td[2], src: sa[3] });
        out.push(MachInst::MovRR { dst: td[3], src: sa[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::SarCl { dst: td[3] });

        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: td[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: td[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: fill });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: fill });

        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[0], src: td[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[1], src: td[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[2], src: td[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: td[3], src: fill });

        self.fill_overshift(w, b, &td[..n], fill, out);
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    fn finish(mut self) -> Result<MachFunc, String> {
        // A generation per block gives constant-time deduplication, including
        // sparse BST helper blocks, without clearing a block-sized bitset per switch.
        let mut seen = vec![0u32; self.next_block_id as usize];
        for (i, b) in self.blocks.iter_mut().enumerate() {
            let generation = u32::try_from(i + 1).map_err(|_| "too many blocks")?;
            b.succs
                .retain(|s| std::mem::replace(&mut seen[s.0 as usize], generation) != generation);
        }
        let (params, _) = sysv_args(self.func, &self.val_regs, &self.func.param_values)?;
        Ok(MachFunc {
            name: self.func.name.clone(),
            params,
            outgoing_bytes: self.outgoing_bytes,
            num_vregs: self.next_vreg,
            stack_slot_offsets: self.stack_slot_offsets,
            ir_stack_bytes: self.ir_stack_bytes,
            num_spill_slots: 0,
            used_callee_saved: Vec::new(),
            blocks: self.blocks,
        })
    }
}

/// Standalone verified mini-compiler for `iadd` (1..=256 bits).
pub fn emit_iadd(w: u32, dsts: &[Reg; 4], a: &[Reg; 4], b: &[Reg; 4], out: &mut Vec<MachInst>) {
    let n = w.div_ceil(64) as usize;
    out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
    out.push(MachInst::AddRR { dst: dsts[0], src: b[0] });
    for k in 1..n {
        out.push(MachInst::MovRR { dst: dsts[k], src: a[k] });
        out.push(MachInst::AdcRR { dst: dsts[k], src: b[k] });
    }
    if !w.is_multiple_of(64) {
        emit_mask(w % 64, dsts[n - 1], out);
    }
}

/// Standalone verified mini-compiler for `isub` (1..=256 bits).
pub fn emit_isub(w: u32, dsts: &[Reg; 4], a: &[Reg; 4], b: &[Reg; 4], out: &mut Vec<MachInst>) {
    let n = w.div_ceil(64) as usize;
    out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
    out.push(MachInst::SubRR { dst: dsts[0], src: b[0] });
    for k in 1..n {
        out.push(MachInst::MovRR { dst: dsts[k], src: a[k] });
        out.push(MachInst::SbbRR { dst: dsts[k], src: b[k] });
    }
    if !w.is_multiple_of(64) {
        emit_mask(w % 64, dsts[n - 1], out);
    }
}

/// Standalone verified mini-compiler for `bitnot` (1..=256 bits).
pub fn emit_bitnot(w: u32, dsts: &[Reg; 4], a: &[Reg; 4], out: &mut Vec<MachInst>) {
    let n = w.div_ceil(64) as usize;
    for k in 0..n {
        out.push(MachInst::MovRR { dst: dsts[k], src: a[k] });
        out.push(MachInst::NotR { dst: dsts[k] });
    }
    if !w.is_multiple_of(64) {
        emit_mask(w % 64, dsts[n - 1], out);
    }
}

/// Standalone verified mini-compiler for `bswap` (16, 32, 64, 128, 160, 256 bits).
pub fn emit_bswap(w: u32, dsts: &[Reg; 4], a: &[Reg; 4], tmp: Reg, out: &mut Vec<MachInst>) {
    match w {
        8 => out.push(MachInst::MovRR { dst: dsts[0], src: a[0] }),
        16 => {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::Bswap64 { dst: dsts[0] });
            out.push(MachInst::ShrRI { dst: dsts[0], imm: 48 });
        }
        32 => {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::Bswap32 { dst: dsts[0] });
        }
        64 => {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::Bswap64 { dst: dsts[0] });
        }
        128 => {
            out.push(MachInst::MovRR { dst: dsts[0], src: a[1] });
            out.push(MachInst::Bswap64 { dst: dsts[0] });
            out.push(MachInst::MovRR { dst: dsts[1], src: a[0] });
            out.push(MachInst::Bswap64 { dst: dsts[1] });
        }
        160 => {
            // 20-byte Ethereum address reversal:
            // new_w0 = bswap32(a2) | ((bswap64(a1) & 0xffff_ffff) << 32)
            // new_w1 = (bswap64(a1) >> 32) | ((bswap64(a0) & 0xffff_ffff) << 32)
            // new_w2 = bswap64(a0) >> 32
            out.push(MachInst::MovRR { dst: dsts[0], src: a[2] });
            out.push(MachInst::Bswap32 { dst: dsts[0] });
            out.push(MachInst::MovRR { dst: tmp, src: a[1] });
            out.push(MachInst::Bswap64 { dst: tmp });
            out.push(MachInst::MovRR { dst: dsts[1], src: tmp });
            out.push(MachInst::ShlRI { dst: tmp, imm: 32 });
            out.push(MachInst::OrRR { dst: dsts[0], src: tmp });
            out.push(MachInst::ShrRI { dst: dsts[1], imm: 32 });
            out.push(MachInst::MovRR { dst: tmp, src: a[0] });
            out.push(MachInst::Bswap64 { dst: tmp });
            out.push(MachInst::MovRR { dst: dsts[2], src: tmp });
            out.push(MachInst::ShlRI { dst: tmp, imm: 32 });
            out.push(MachInst::OrRR { dst: dsts[1], src: tmp });
            out.push(MachInst::ShrRI { dst: dsts[2], imm: 32 });
        }
        256 => {
            for k in 0..4 {
                out.push(MachInst::MovRR { dst: dsts[k], src: a[3 - k] });
                out.push(MachInst::Bswap64 { dst: dsts[k] });
            }
        }
        _ => panic!("unsupported bswap width: {w}"),
    }
}

/// Standalone verified branchless mini-compiler for `clz` (1..=256 bits).
pub fn emit_clz(
    w: u32,
    dsts: &[Reg; 4],
    a: &[Reg; 4],
    t_bsr: Reg,
    t_lz: Reg,
    t_64: Reg,
    out: &mut Vec<MachInst>,
) {
    let n = w.div_ceil(64) as usize;
    if n == 1 {
        out.push(MachInst::Bsr64 { dst: t_bsr, src: a[0] });
        out.push(MachInst::MovImm64 { dst: dsts[0], imm: 63 });
        out.push(MachInst::SubRR { dst: dsts[0], src: t_bsr });
        out.push(MachInst::MovImm64 { dst: t_64, imm: 64 });
        out.push(MachInst::TestRR { lhs: a[0], rhs: a[0] });
        out.push(MachInst::Cmovcc { cond: Cond::E, dst: dsts[0], src: t_64 });
        if w < 64 {
            out.push(MachInst::SubRI { dst: dsts[0], imm: (64 - w) as i32 });
        }
        return;
    }
    // Branchless multi-limb clz: start with acc = w, sweep from limb 0 up to limb n-1.
    out.push(MachInst::MovImm64 { dst: dsts[0], imm: w as u64 });
    for k in 0..n {
        let high_bits = w - ((k as u32 + 1) * 64).min(w);
        let limb_bits = if k == n - 1 && !w.is_multiple_of(64) { w % 64 } else { 64 };
        out.push(MachInst::Bsr64 { dst: t_bsr, src: a[k] });
        out.push(MachInst::MovImm64 { dst: t_lz, imm: (high_bits + limb_bits - 1) as u64 });
        out.push(MachInst::SubRR { dst: t_lz, src: t_bsr });
        out.push(MachInst::TestRR { lhs: a[k], rhs: a[k] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: t_lz });
    }
    for k in 1..n {
        out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
    }
}

/// Masks `dst` to `bits` (1..64).
pub fn emit_mask(bits: u32, dst: Reg, out: &mut Vec<MachInst>) {
    match bits {
        64 => {}
        32 => out.push(MachInst::Movzx32 { dst, src: dst }),
        16 => out.push(MachInst::Movzx16 { dst, src: dst }),
        8 => out.push(MachInst::Movzx8 { dst, src: dst }),
        1..=31 => out.push(MachInst::AndRI { dst, imm: ((1u64 << bits) - 1) as i32 }),
        33..=63 => {
            let sh = (64 - bits) as u8;
            out.push(MachInst::ShlRI { dst, imm: sh });
            out.push(MachInst::ShrRI { dst, imm: sh });
        }
        _ => {}
    }
}

#[inline]
const fn intcc_to_cond(cc: IntCC) -> Cond {
    match cc {
        IntCC::Equal => Cond::E,
        IntCC::NotEqual => Cond::Ne,
        IntCC::UnsignedLessThan => Cond::B,
        IntCC::UnsignedGreaterThanOrEqual => Cond::Ae,
        IntCC::UnsignedGreaterThan => Cond::A,
        IntCC::UnsignedLessThanOrEqual => Cond::Be,
        IntCC::SignedLessThan => Cond::L,
        IntCC::SignedGreaterThanOrEqual => Cond::Ge,
        IntCC::SignedGreaterThan => Cond::G,
        IntCC::SignedLessThanOrEqual => Cond::Le,
    }
}

/// Returns `Some(imm32)` if `c` fits in a non-negative `i32` (`0..=i32::MAX`).
#[inline]
const fn small_u256_i32(c: U256) -> Option<i32> {
    let l = c.as_limbs();
    if l[1] == 0 && l[2] == 0 && l[3] == 0 && l[0] <= i32::MAX as u64 {
        Some(l[0] as i32)
    } else {
        None
    }
}

#[inline]
const fn sign_extend_u64(v: u64, bits: u32) -> i64 {
    if bits >= 64 {
        v as i64
    } else {
        let sh = 64 - bits;
        ((v << sh) as i64) >> sh
    }
}

#[cfg(all(test, target_arch = "x86_64", unix))]
mod tests {
    use super::*;
    use crate::{
        ir::{FuncDecl, StackSlotData},
        jit_mem::JitAllocation,
        regalloc::allocate_registers,
        regalloc_checker::verify_allocation,
        x64_emit::emit_function,
    };
    use evm2_jit_backend::{CallConv, Linkage};
    use std::mem::transmute;

    const I64: IrType = IrType::Int(64);
    const I128: IrType = IrType::Int(128);

    fn function(params: &[IrType], ret: IrType) -> (Function, BlockId) {
        let mut f = Function::new("test".into(), params.to_vec(), Some(ret), Linkage::Public);
        let entry = f.create_block("entry");
        for (i, &ty) in params.iter().enumerate() {
            let (_, v) = f.push_value_inst(entry, ty, Op::Param(i));
            f.param_values.push(v);
        }
        (f, entry)
    }

    fn compile(module: &Module, f: &Function) -> JitAllocation {
        f.verify().unwrap();
        let mut mf = lower_function(module, f).unwrap();
        allocate_registers(&mut mf).unwrap();
        verify_allocation(&mf).unwrap();
        let code = emit_function(module, &mf).unwrap();
        JitAllocation::new(&code.bytes, code.code_size).unwrap()
    }

    #[test]
    fn sysv_pairs_rollback_and_aligned_stack() {
        extern "C" fn mix(
            a: u128,
            b: u64,
            c: u64,
            d: u64,
            e: u128,
            f: u64,
            g: u64,
            h: u128,
        ) -> u128 {
            (a ^ e.rotate_left(11) ^ h.rotate_right(13))
                .wrapping_add(u128::from(b + 2 * c + 3 * d + 4 * f + 5 * g))
        }
        let params = [I128, I64, I64, I64, I128, I64, I64, I128];
        let (mut f, bb) = function(&params, I128);
        let mut module = Module::default();
        let func = module.add_decl(FuncDecl {
            name: "mix".into(),
            params: params.to_vec(),
            ret: Some(I128),
            address: Some(mix as *const () as usize),
            linkage: Linkage::Import,
            call_conv: CallConv::Default,
        });
        let mut args = f.param_values.clone();
        args.swap(0, 4);
        args.swap(5, 6);
        let (_, v) = f.push_value_inst(bb, I128, Op::Call { func, args });
        let (_, sum) = f.push_value_inst(bb, I128, Op::Iadd(v, f.param_values[7]));
        f.push_void_inst(bb, Op::Ret(Some(sum)));
        let alloc = compile(&module, &f);
        // SAFETY: the allocation remains live and its signature matches the IR.
        let run: extern "C" fn(u128, u64, u64, u64, u128, u64, u64, u128) -> u128 =
            unsafe { transmute(alloc.addr()) };
        let (a, e, h) = (u128::MAX - 27, (1 << 110) + 12, (1 << 93) + 17);
        assert_eq!(run(a, 1, 2, 3, e, 4, 5, h), mix(e, 1, 2, 3, a, 5, 4, h).wrapping_add(h));
    }

    #[test]
    fn narrow_entry_and_call_results_discard_high_bits() {
        extern "C" fn dirty() -> u64 {
            0xdead_beef_0102_0305
        }
        for bits in [1, 8, 16, 32] {
            let ty = IrType::Int(bits);
            let (mut f, bb) = function(&[ty], I64);
            let mut module = Module::default();
            let func = module.add_decl(FuncDecl {
                name: "dirty".into(),
                params: vec![],
                ret: Some(ty),
                address: Some(dirty as *const () as usize),
                linkage: Linkage::Import,
                call_conv: CallConv::Default,
            });
            let (_, v) = f.push_value_inst(bb, ty, Op::Call { func, args: vec![] });
            let (_, a) = f.push_value_inst(bb, I64, Op::Zext(f.param_values[0]));
            let (_, b) = f.push_value_inst(bb, I64, Op::Zext(v));
            let (_, sum) = f.push_value_inst(bb, I64, Op::Iadd(a, b));
            f.push_void_inst(bb, Op::Ret(Some(sum)));
            let alloc = compile(&module, &f);
            // SAFETY: SysV INTEGER arguments occupy a GPR. Deliberately
            // supply garbage in the unspecified high bits of the parameter.
            let run: extern "C" fn(u64) -> u64 = unsafe { transmute(alloc.addr()) };
            let mask = (1 << bits) - 1;
            assert_eq!(run(u64::MAX), mask + (dirty() & mask));
        }
    }

    #[test]
    fn scalar_division_zero_overflow_and_power_of_two() {
        for op in [Op::Udiv as fn(_, _) -> _, Op::Urem, Op::Sdiv, Op::Srem] {
            let (mut f, bb) = function(&[I64, I64], I64);
            let (_, v) = f.push_value_inst(bb, I64, op(f.param_values[0], f.param_values[1]));
            f.push_void_inst(bb, Op::Ret(Some(v)));
            let alloc = compile(&Module::default(), &f);
            // SAFETY: the allocation implements the two-u64 signature.
            let run: extern "C" fn(u64, u64) -> u64 = unsafe { transmute(alloc.addr()) };
            assert_eq!(run(123, 0), 0);
            assert_eq!(run(1 << 63, 0), 0);
            let expected = match f.insts[2].op {
                Op::Udiv(..) => 0,
                Op::Urem(..) | Op::Sdiv(..) => 1 << 63,
                Op::Srem(..) => 0,
                _ => unreachable!(),
            };
            assert_eq!(run(1 << 63, u64::MAX), expected);
        }
        let (mut f, bb) = function(&[I64], I64);
        let (_, k) = f.push_value_inst(bb, I64, Op::Const(U256::from(32)));
        let (_, q) = f.push_value_inst(bb, I64, Op::Udiv(f.param_values[0], k));
        let (_, r) = f.push_value_inst(bb, I64, Op::Urem(f.param_values[0], k));
        let (_, sum) = f.push_value_inst(bb, I64, Op::Iadd(q, r));
        f.push_void_inst(bb, Op::Ret(Some(sum)));
        let mf = lower_function(&Module::default(), &f).unwrap();
        let insts = &mf.blocks[0].insts;
        assert!(insts.iter().any(|i| matches!(i, MachInst::ShrRI { imm: 5, .. })));
        assert!(insts.iter().any(|i| matches!(i, MachInst::AndRI { imm: 31, .. })));
        assert!(!insts.iter().any(|i| matches!(i, MachInst::DivR { .. })));
    }

    #[test]
    fn large_switch_sort_preserves_input_order_on_ties() {
        let mut cases: Vec<_> = (0..4096)
            .map(|i| (u64::from(i % 991).wrapping_mul(0xfedc_ba98_7654_3211), BlockId(i)))
            .collect();
        let mut expected = cases.clone();
        expected.sort_by_key(|p| p.0);
        sort_cases(&mut cases);
        assert_eq!(cases, expected);
    }

    #[test]
    fn wide_switch_shares_default_phi_and_checks_high_limb() {
        for stride in [1, 10000] {
            let (mut f, bb) = function(&[I128, I64], I64);
            let hit = f.create_block("hit");
            let miss = f.create_block("miss");
            let targets = (0..100).map(|i| (i * stride, hit)).collect();
            f.push_void_inst(
                bb,
                Op::Switch { index: f.param_values[0], default_bb: miss, targets },
            );
            let (_, found) = f.push_value_inst(hit, I64, Op::Const(U256::from(1)));
            f.push_void_inst(hit, Op::Ret(Some(found)));
            let (_, fallback) =
                f.push_value_inst(miss, I64, Op::Phi(vec![(f.param_values[1], bb)]));
            f.push_void_inst(miss, Op::Ret(Some(fallback)));
            let mf = lower_function(&Module::default(), &f).unwrap();
            assert_eq!(mf.blocks.iter().filter(|b| !b.edge_moves.is_empty()).count(), 1);
            let alloc = compile(&Module::default(), &f);
            // SAFETY: matches the IR signature; the allocation outlives all calls.
            let run: extern "C" fn(u128, u64) -> u64 = unsafe { transmute(alloc.addr()) };
            let idx = u128::from(83 * stride);
            assert_eq!(run(idx, 42), 1);
            assert_eq!(run((1 << 100) | idx, 42), 42);
            assert_eq!(run(12345678, 57), 57);
        }
    }

    #[test]
    fn narrow_switch_and_signed_or_truncated_gep_indices() {
        let byte = IrType::Int(8);
        let (mut f, bb) = function(&[byte], I64);
        let hit = f.create_block("hit");
        let miss = f.create_block("miss");
        f.push_void_inst(
            bb,
            Op::Switch {
                index: f.param_values[0],
                default_bb: miss,
                targets: vec![(257, hit), (1, miss)],
            },
        );
        for (block, value) in [(hit, 42), (miss, 0)] {
            let (_, v) = f.push_value_inst(block, I64, Op::Const(U256::from(value)));
            f.push_void_inst(block, Op::Ret(Some(v)));
        }
        let alloc = compile(&Module::default(), &f);
        // SAFETY: matches the signature and alloc remains live through the calls.
        let run: extern "C" fn(u8) -> u64 = unsafe { transmute(alloc.addr()) };
        assert_eq!(run(1), 42);
        assert_eq!(run(2), 0);

        let (mut f, bb) = function(&[IrType::Ptr, I128], IrType::Ptr);
        let (_, neg) = f.push_value_inst(bb, byte, Op::Const(U256::from(255)));
        let mut ptr = f.param_values[0];
        for (index, scale) in [(f.param_values[1], 0), (neg, 4), (f.param_values[1], 3)] {
            ptr = f.push_value_inst(bb, IrType::Ptr, Op::Gep { ptr, index, scale }).1;
        }
        f.push_void_inst(bb, Op::Ret(Some(ptr)));
        let alloc = compile(&Module::default(), &f);
        // SAFETY: GEP computes but never dereferences the given address.
        let run: extern "C" fn(usize, u128) -> usize = unsafe { transmute(alloc.addr()) };
        assert_eq!(run(100, (1 << 90) | 5), 111);
    }

    #[test]
    fn checked_gep_and_descending_slot_layout() {
        let (mut f, bb) = function(&[IrType::Ptr, I128], IrType::Ptr);
        let base = f.param_values[0];
        let (_, idx) = f.push_value_inst(bb, I64, Op::Const(U256::from(i32::MAX as u64)));
        let (_, ptr) =
            f.push_value_inst(bb, IrType::Ptr, Op::Gep { ptr: base, index: idx, scale: 1 });
        let (_, v) = f.push_value_inst(bb, IrType::Int(256), Op::Load { ptr, align: 1 });
        f.push_void_inst(bb, Op::Store { ptr, val: v, align: 1 });
        let (_, p) = f.push_value_inst(
            bb,
            IrType::Ptr,
            Op::Gep { ptr: base, index: f.param_values[1], scale: 0 },
        );
        f.push_void_inst(bb, Op::Ret(Some(p)));
        f.stack_slots.push(StackSlotData {
            name: "odd".into(),
            ty: IrType::Int(160),
            byte_size: 20,
            align: 20,
        });
        let mf = lower_function(&Module::default(), &f).unwrap();
        assert_eq!(mf.stack_slot_offsets[0], -32);
        let offsets: Vec<_> = mf.blocks[0]
            .insts
            .iter()
            .filter_map(|i| match i {
                MachInst::Load { disp, .. } | MachInst::Store { disp, .. } => Some(*disp),
                _ => None,
            })
            .collect();
        assert_eq!(offsets, [0, 8, 16, 24, 0, 8, 16, 24]);
        f.stack_slots[0].byte_size = u32::MAX;
        assert!(lower_function(&Module::default(), &f).is_err());
    }

    #[test]
    fn dynamic_shifts_use_the_counts_own_width() {
        let value = (1_u128 << 127) | (1 << 63) | 13;
        for (i, op) in [Op::Ishl as fn(_, _) -> _, Op::Ushr, Op::Sshr].into_iter().enumerate() {
            let build = |lhs, count| {
                let (mut f, bb) = function(&[lhs, count], lhs);
                let (_, v) = f.push_value_inst(bb, lhs, op(f.param_values[0], f.param_values[1]));
                f.push_void_inst(bb, Op::Ret(Some(v)));
                compile(&Module::default(), &f)
            };
            let wide = build(I128, I64);
            let narrow = build(I64, I128);
            // SAFETY: Each signature matches its live SysV allocation.
            let wide_shift: extern "C" fn(u128, u64) -> u128 = unsafe { transmute(wide.addr()) };
            // SAFETY: The second allocation takes the opposite argument widths.
            let narrow_shift: extern "C" fn(u64, u128) -> u64 = unsafe { transmute(narrow.addr()) };
            let x = value as u64;
            for n in [0, 1, 63, 64, 65, 127] {
                assert_eq!(
                    wide_shift(value, n),
                    [value << n, value >> n, ((value as i128) >> n) as u128][i]
                );
                if n < 64 {
                    assert_eq!(
                        narrow_shift(x, u128::from(n)),
                        [x << n, x >> n, ((x as i64) >> n) as u64][i]
                    );
                }
                assert_eq!(narrow_shift(x, (1 << 100) | u128::from(n)), [0, 0, u64::MAX][i]);
            }
            assert_eq!(wide_shift(value, 128), [0, 0, u128::MAX][i]);
            assert_eq!(narrow_shift(x, 64), [0, 0, u64::MAX][i]);
        }
    }
}
