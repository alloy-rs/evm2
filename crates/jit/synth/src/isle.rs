//! ISLE-style term-rewriting instruction selector (IR -> x86-64 `MachFunc`).
//!
//! Inspired by Chris Fallin's ISLE (<https://cfallin.org/blog/2023/01-20/cranelift-isle/>)
//! and JitSynth's per-instruction mini-compilers: each IR operator is lowered by a
//! self-contained, verified mini-compiler rule operating on virtual 64-bit limbs.

use crate::ir::{BlockId, Function, IrType, Module, Op, ValueId};
use crate::mach::{Cond, EdgeMove, MachBlock, MachFunc, MachInst, MemWidth, PReg, Reg, VReg};
use evm2_jit_backend::IntCC;
use ruint::aliases::U256;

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
pub fn lower_function(module: &Module, func: &Function) -> MachFunc {
    let mut cx = LowerCx::new(module, func);
    cx.lower();
    cx.finish()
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
    /// Scratch stack slot (96 bytes = 3 x i256) allocated lazily for wide div/rem helpers.
    wide_div_scratch: Option<i32>,
    /// Lowered machine blocks.
    blocks: Vec<MachBlock>,
}

impl<'a> LowerCx<'a> {
    fn new(module: &'a Module, func: &'a Function) -> Self {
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
                val_consts[res.0 as usize] = Some(*c);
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
                if let Ok(d32) = i32::try_from(disp) {
                    val_gep_const[res.0 as usize] = Some((*ptr, d32));
                }
            }
        }

        // Determine which Const/Gep values have ALL uses folded so we skip emitting them!
        let mut total_uses = vec![0u32; num_vals];
        let mut folded_uses = vec![0u32; num_vals];
        for &bb in &func.block_order {
            for &inst_id in &func.blocks[bb.0 as usize].insts {
                let inst = &func.insts[inst_id.0 as usize];
                inst.op.visit_uses(|v| total_uses[v.0 as usize] += 1);
                match &inst.op {
                    Op::Gep { index, scale, .. } => {
                        if let Some(c) = val_consts[index.0 as usize] {
                            let idx_ty = func.value_type(*index);
                            let disp = sign_extend_u64(c.as_limbs()[0], idx_ty.bit_width())
                                .wrapping_mul(*scale as i64);
                            if i32::try_from(disp).is_ok() {
                                folded_uses[index.0 as usize] += 1;
                            }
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
                        if inst.ty.bit_width() > 64
                            && val_consts[b.0 as usize].is_some_and(|c| c.is_power_of_two())
                        {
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
            let align = slot.align.max(8);
            offset = (offset + align - 1) & !(align - 1);
            offset += slot.byte_size.max(8);
            stack_slot_offsets.push(-(offset as i32));
        }
        // Align total IR stack bytes to 16 bytes.
        let ir_stack_bytes = (offset + 15) & !15;

        Self {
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
            blocks: Vec::with_capacity(func.block_order.len()),
        }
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

    const fn ensure_wide_div_scratch(&mut self) -> i32 {
        if let Some(off) = self.wide_div_scratch {
            return off;
        }
        self.ir_stack_bytes += 96;
        let off = -(self.ir_stack_bytes as i32);
        self.wide_div_scratch = Some(off);
        off
    }

    fn lower(&mut self) {
        // Pre-collect phi edge moves: pred_bb -> (target_bb, Vec<EdgeMove>).
        let mut pred_moves: Vec<Vec<(BlockId, Vec<EdgeMove>)>> =
            vec![Vec::new(); self.func.blocks.len()];
        for &bb in &self.func.block_order {
            for &inst_id in &self.func.blocks[bb.0 as usize].insts {
                let inst = &self.func.insts[inst_id.0 as usize];
                if let (Some(res), Op::Phi(incoming)) = (inst.result, &inst.op) {
                    let n = self.val_limbs[res.0 as usize] as usize;
                    for &(val, pred) in incoming {
                        let entry = pred_moves[pred.0 as usize].iter_mut().find(|(t, _)| *t == bb);
                        let list = match entry {
                            Some((_, list)) => list,
                            None => {
                                pred_moves[pred.0 as usize].push((bb, Vec::new()));
                                &mut pred_moves[pred.0 as usize].last_mut().unwrap().1
                            }
                        };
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

        for &bb in &self.func.block_order {
            let bdata = &self.func.blocks[bb.0 as usize];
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
                if inst.op.is_terminator() {
                    terminated = true;
                }
                self.lower_inst(&inst.op, inst.ty, inst.result, &mut out, &mut succs);
            }

            if !terminated {
                out.push(MachInst::Ud2);
            }

            self.blocks.push(MachBlock {
                id: bb,
                name: bdata.name.clone(),
                insts: out,
                succs,
                edge_moves: std::mem::take(&mut pred_moves[bb.0 as usize]),
            });
        }
    }

    fn lower_inst(
        &mut self,
        op: &Op,
        ty: IrType,
        result: Option<ValueId>,
        out: &mut Vec<MachInst>,
        succs: &mut Vec<BlockId>,
    ) {
        let w = ty.bit_width();
        match op {
            Op::Nop | Op::Param(_) | Op::Phi(_) => {}
            Op::Const(c) => {
                let res = result.unwrap();
                if self.skip_val[res.0 as usize] {
                    return;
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
                out.push(MachInst::StackSlotAddr { dst, slot: *slot });
            }
            Op::StackLoad(slot) => {
                let res = result.unwrap();
                let disp = self.stack_slot_offsets[slot.0 as usize];
                self.emit_load(ty, res, Reg::Phys(PReg::Rbp), disp, out);
            }
            Op::StackStore(slot, val) => {
                let disp = self.stack_slot_offsets[slot.0 as usize];
                let val_ty = self.func.value_type(*val);
                self.emit_store(val_ty, *val, Reg::Phys(PReg::Rbp), disp, out);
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
                    return;
                }
                let dst = self.vreg(res);
                let base = self.vreg(*ptr);
                if let Some(c) = self.val_consts[index.0 as usize] {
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
                    self.emit_sext_to_64(idx_ty.bit_width(), idx_r, tmp, out);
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
            Op::Udiv(a, b) => {
                let res = result.unwrap();
                if w <= 64 {
                    let dst = self.vreg(res);
                    let ar = self.vreg(*a);
                    let br = self.vreg(*b);
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: ar });
                    out.push(MachInst::MovImm64 { dst: Reg::Phys(PReg::Rdx), imm: 0 });
                    out.push(MachInst::DivR { src: br });
                    out.push(MachInst::MovRR { dst, src: Reg::Phys(PReg::Rax) });
                    emit_mask(w, dst, out);
                } else if let Some(c) = self.val_consts[b.0 as usize]
                    && c.is_power_of_two()
                {
                    let sh = c.trailing_zeros() as u32;
                    let dsts = self.vregs(res);
                    let as_ = self.vregs(*a);
                    self.emit_ushr_const(w, &dsts, &as_, sh, out);
                } else {
                    self.emit_wide_div_helper(
                        synth_udiv256 as *const () as usize,
                        "synth_udiv256",
                        *a,
                        *b,
                        res,
                        out,
                    );
                }
            }
            Op::Urem(a, b) => {
                let res = result.unwrap();
                if w <= 64 {
                    let dst = self.vreg(res);
                    let ar = self.vreg(*a);
                    let br = self.vreg(*b);
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: ar });
                    out.push(MachInst::MovImm64 { dst: Reg::Phys(PReg::Rdx), imm: 0 });
                    out.push(MachInst::DivR { src: br });
                    out.push(MachInst::MovRR { dst, src: Reg::Phys(PReg::Rdx) });
                    emit_mask(w, dst, out);
                } else if let Some(c) = self.val_consts[b.0 as usize]
                    && c.is_power_of_two()
                {
                    let mask = c - U256::from(1u64);
                    let dsts = self.vregs(res);
                    let as_ = self.vregs(*a);
                    let m = mask.as_limbs();
                    let n = ty.num_limbs();
                    for k in 0..n {
                        if m[k] == 0 {
                            out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
                        } else if m[k] == u64::MAX {
                            out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                        } else {
                            let mr = self.fresh_vreg();
                            out.push(MachInst::MovImm64 { dst: mr, imm: m[k] });
                            out.push(MachInst::MovRR { dst: dsts[k], src: as_[k] });
                            out.push(MachInst::AndRR { dst: dsts[k], src: mr });
                        }
                    }
                } else {
                    self.emit_wide_div_helper(
                        synth_urem256 as *const () as usize,
                        "synth_urem256",
                        *a,
                        *b,
                        res,
                        out,
                    );
                }
            }
            Op::Sdiv(a, b) => {
                let res = result.unwrap();
                if w <= 64 {
                    let dst = self.vreg(res);
                    let ar = self.vreg(*a);
                    let br = self.vreg(*b);
                    let sa = self.fresh_vreg();
                    let sb = self.fresh_vreg();
                    self.emit_sext_to_64(w, ar, sa, out);
                    self.emit_sext_to_64(w, br, sb, out);
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: sa });
                    out.push(MachInst::Cqo);
                    out.push(MachInst::IdivR { src: sb });
                    out.push(MachInst::MovRR { dst, src: Reg::Phys(PReg::Rax) });
                    emit_mask(w, dst, out);
                } else {
                    self.emit_wide_div_helper(
                        synth_sdiv256 as *const () as usize,
                        "synth_sdiv256",
                        *a,
                        *b,
                        res,
                        out,
                    );
                }
            }
            Op::Srem(a, b) => {
                let res = result.unwrap();
                if w <= 64 {
                    let dst = self.vreg(res);
                    let ar = self.vreg(*a);
                    let br = self.vreg(*b);
                    let sa = self.fresh_vreg();
                    let sb = self.fresh_vreg();
                    self.emit_sext_to_64(w, ar, sa, out);
                    self.emit_sext_to_64(w, br, sb, out);
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: sa });
                    out.push(MachInst::Cqo);
                    out.push(MachInst::IdivR { src: sb });
                    out.push(MachInst::MovRR { dst, src: Reg::Phys(PReg::Rdx) });
                    emit_mask(w, dst, out);
                } else {
                    self.emit_wide_div_helper(
                        synth_srem256 as *const () as usize,
                        "synth_srem256",
                        *a,
                        *b,
                        res,
                        out,
                    );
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
                    emit_iadd(w, &dsts, &as_, &bs, out);
                    // CF is set iff 256-bit unsigned addition overflowed!
                    let max_r = self.fresh_vreg();
                    out.push(MachInst::MovImm64 { dst: max_r, imm: u64::MAX });
                    let n = ty.num_limbs();
                    for k in 0..n {
                        out.push(MachInst::Cmovcc { cond: Cond::B, dst: dsts[k], src: max_r });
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
                    self.emit_ishl_dyn(w, &dsts, &as_, &bs, out);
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
                    self.emit_ushr_dyn(w, &dsts, &as_, &bs, out);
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
                    self.emit_sshr_dyn(w, &dsts, &as_, &bs, out);
                }
            }
            Op::Icmp(cc, a, b) => {
                let res = result.unwrap();
                if self.skip_val[res.0 as usize] {
                    return;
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
                let decl = &self.module.decls[func.0 as usize];
                let addr = decl.address.expect("unresolved external function in synth JIT");
                let mut reg_args = Vec::with_capacity(args.len());
                for &a in args {
                    reg_args.push(self.vreg(a));
                }
                let ret = result.map(|r| self.vreg(r));
                out.push(MachInst::CallAbs { addr, name: decl.name.clone(), args: reg_args, ret });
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
                        return;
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
                let idx_r = self.vreg(*index);
                for &(case_val, target) in targets {
                    if let Ok(imm32) = i32::try_from(case_val as i64) {
                        out.push(MachInst::CmpRI { lhs: idx_r, imm: imm32 });
                    } else {
                        let tmp = self.fresh_vreg();
                        out.push(MachInst::MovImm64 { dst: tmp, imm: case_val });
                        out.push(MachInst::CmpRR { lhs: idx_r, rhs: tmp });
                    }
                    out.push(MachInst::Jcc { cond: Cond::E, target });
                    if !succs.contains(&target) {
                        succs.push(target);
                    }
                }
                out.push(MachInst::Jmp { target: *default_bb });
                if !succs.contains(default_bb) {
                    succs.push(*default_bb);
                }
            }
            Op::Ret(val) => {
                let v = val.map(|id| self.vreg(id));
                out.push(MachInst::Ret { val: v });
            }
            Op::Unreachable => {
                out.push(MachInst::Ud2);
            }
        }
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
                        // Save CF via sbb before shifting? Better: handle i160 signed cmp with full 256-bit trick:
                        // Actually, i160 is never signed-compared in EVM, but let's be sound anyway:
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
        // Schoolbook n x n -> lower n limbs.
        // Zero accumulators dsts[0..n].
        for k in 0..n {
            out.push(MachInst::MovImm64 { dst: dsts[k], imm: 0 });
        }
        let zero = self.fresh_vreg();
        out.push(MachInst::MovImm64 { dst: zero, imm: 0 });

        for i in 0..n {
            for j in 0..(n - i) {
                let k = i + j;
                if k == n - 1 {
                    // Only need low 64 bits for the highest limb!
                    let prod = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: prod, src: a[i] });
                    out.push(MachInst::ImulRR { dst: prod, src: b[j] });
                    out.push(MachInst::AddRR { dst: dsts[k], src: prod });
                } else {
                    // Full 64x64->128 product: rdx:rax = a[i] * b[j].
                    let lo = self.fresh_vreg();
                    let hi = self.fresh_vreg();
                    out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rax), src: a[i] });
                    out.push(MachInst::MulR { src: b[j] });
                    out.push(MachInst::MovRR { dst: lo, src: Reg::Phys(PReg::Rax) });
                    out.push(MachInst::MovRR { dst: hi, src: Reg::Phys(PReg::Rdx) });
                    out.push(MachInst::AddRR { dst: dsts[k], src: lo });
                    out.push(MachInst::AdcRR { dst: dsts[k + 1], src: hi });
                    for m in (k + 2)..n {
                        out.push(MachInst::AdcRR { dst: dsts[m], src: zero });
                    }
                }
            }
        }
        if !w.is_multiple_of(64) {
            emit_mask(w % 64, dsts[n - 1], out);
        }
    }

    fn emit_wide_div_helper(
        &mut self,
        helper_addr: usize,
        name: &str,
        a: ValueId,
        b: ValueId,
        res: ValueId,
        out: &mut Vec<MachInst>,
    ) {
        let base_off = self.ensure_wide_div_scratch();
        let pa = self.fresh_vreg();
        let pb = self.fresh_vreg();
        let po = self.fresh_vreg();
        out.push(MachInst::Lea { dst: pa, base: Reg::Phys(PReg::Rbp), disp: base_off });
        out.push(MachInst::Lea { dst: pb, base: Reg::Phys(PReg::Rbp), disp: base_off + 32 });
        out.push(MachInst::Lea { dst: po, base: Reg::Phys(PReg::Rbp), disp: base_off + 64 });
        let as_ = self.vregs(a);
        let bs = self.vregs(b);
        for k in 0..4 {
            out.push(MachInst::Store {
                src: as_[k],
                base: pa,
                disp: (k as i32) * 8,
                width: MemWidth::B8,
            });
            out.push(MachInst::Store {
                src: bs[k],
                base: pb,
                disp: (k as i32) * 8,
                width: MemWidth::B8,
            });
        }
        out.push(MachInst::CallAbs {
            addr: helper_addr,
            name: name.to_string(),
            args: vec![pa, pb, po],
            ret: None,
        });
        let dsts = self.vregs(res);
        for k in 0..4 {
            out.push(MachInst::Load {
                dst: dsts[k],
                base: po,
                disp: (k as i32) * 8,
                width: MemWidth::B8,
            });
        }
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

    fn emit_ishl_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg; 4],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let zero = self.fresh_vreg();
            out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::ShlCl { dst: dsts[0] });
            out.push(MachInst::CmpRI { lhs: b[0], imm: w as i32 });
            out.push(MachInst::Cmovcc { cond: Cond::Ae, dst: dsts[0], src: zero });
            emit_mask(w, dsts[0], out);
            return;
        }
        // 256-bit branchless dynamic left shift!
        let zero = self.fresh_vreg();
        out.push(MachInst::MovImm64 { dst: zero, imm: 0 });

        // Step 1: bit shift by (b[0] & 63) in CL.
        out.push(MachInst::MovRR { dst: dsts[3], src: a[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: dsts[3], src: a[2] });
        out.push(MachInst::MovRR { dst: dsts[2], src: a[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: dsts[2], src: a[1] });
        out.push(MachInst::MovRR { dst: dsts[1], src: a[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShldCl { dst: dsts[1], src: a[0] });
        out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShlCl { dst: dsts[0] });

        // Step 2: limb shift by 2 if (b[0] & 128) != 0.
        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: dsts[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: dsts[0] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: zero });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: zero });

        // Step 3: limb shift by 1 if (b[0] & 64) != 0.
        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: dsts[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: dsts[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: dsts[0] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: zero });

        // Step 4: zero all limbs if b >= 256 (b[0] >= 256 || b[1]|b[2]|b[3] != 0).
        let hi = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: hi, src: b[0] });
        out.push(MachInst::ShrRI { dst: hi, imm: 8 });
        out.push(MachInst::OrRR { dst: hi, src: b[1] });
        out.push(MachInst::OrRR { dst: hi, src: b[2] });
        out.push(MachInst::OrRR { dst: hi, src: b[3] });
        out.push(MachInst::TestRR { lhs: hi, rhs: hi });
        for k in 0..4 {
            out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: zero });
        }
    }

    fn emit_ushr_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg; 4],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let zero = self.fresh_vreg();
            out.push(MachInst::MovImm64 { dst: zero, imm: 0 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
            out.push(MachInst::ShrCl { dst: dsts[0] });
            out.push(MachInst::CmpRI { lhs: b[0], imm: w as i32 });
            out.push(MachInst::Cmovcc { cond: Cond::Ae, dst: dsts[0], src: zero });
            return;
        }
        // 256-bit branchless dynamic logical right shift!
        let zero = self.fresh_vreg();
        out.push(MachInst::MovImm64 { dst: zero, imm: 0 });

        out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[0], src: a[1] });
        out.push(MachInst::MovRR { dst: dsts[1], src: a[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[1], src: a[2] });
        out.push(MachInst::MovRR { dst: dsts[2], src: a[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[2], src: a[3] });
        out.push(MachInst::MovRR { dst: dsts[3], src: a[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrCl { dst: dsts[3] });

        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: dsts[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: dsts[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: zero });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: zero });

        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: dsts[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: dsts[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: dsts[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: zero });

        let hi = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: hi, src: b[0] });
        out.push(MachInst::ShrRI { dst: hi, imm: 8 });
        out.push(MachInst::OrRR { dst: hi, src: b[1] });
        out.push(MachInst::OrRR { dst: hi, src: b[2] });
        out.push(MachInst::OrRR { dst: hi, src: b[3] });
        out.push(MachInst::TestRR { lhs: hi, rhs: hi });
        for k in 0..4 {
            out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: zero });
        }
    }

    fn emit_sshr_dyn(
        &mut self,
        w: u32,
        dsts: &[Reg; 4],
        a: &[Reg; 4],
        b: &[Reg; 4],
        out: &mut Vec<MachInst>,
    ) {
        if w <= 64 {
            let fill = self.fresh_vreg();
            self.emit_sext_to_64(w, a[0], dsts[0], out);
            out.push(MachInst::MovRR { dst: fill, src: dsts[0] });
            out.push(MachInst::SarRI { dst: fill, imm: 63 });
            out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
            out.push(MachInst::SarCl { dst: dsts[0] });
            out.push(MachInst::CmpRI { lhs: b[0], imm: w as i32 });
            out.push(MachInst::Cmovcc { cond: Cond::Ae, dst: dsts[0], src: fill });
            emit_mask(w, dsts[0], out);
            return;
        }
        // 256-bit branchless dynamic arithmetic right shift!
        let fill = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: fill, src: a[3] });
        out.push(MachInst::SarRI { dst: fill, imm: 63 });

        out.push(MachInst::MovRR { dst: dsts[0], src: a[0] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[0], src: a[1] });
        out.push(MachInst::MovRR { dst: dsts[1], src: a[1] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[1], src: a[2] });
        out.push(MachInst::MovRR { dst: dsts[2], src: a[2] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::ShrdCl { dst: dsts[2], src: a[3] });
        out.push(MachInst::MovRR { dst: dsts[3], src: a[3] });
        out.push(MachInst::MovRR { dst: Reg::Phys(PReg::Rcx), src: b[0] });
        out.push(MachInst::SarCl { dst: dsts[3] });

        let bit128 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit128, src: b[0] });
        out.push(MachInst::AndRI { dst: bit128, imm: 128 });
        out.push(MachInst::TestRR { lhs: bit128, rhs: bit128 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: dsts[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: dsts[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: fill });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: fill });

        let bit64 = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: bit64, src: b[0] });
        out.push(MachInst::AndRI { dst: bit64, imm: 64 });
        out.push(MachInst::TestRR { lhs: bit64, rhs: bit64 });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[0], src: dsts[1] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[1], src: dsts[2] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[2], src: dsts[3] });
        out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[3], src: fill });

        let hi = self.fresh_vreg();
        out.push(MachInst::MovRR { dst: hi, src: b[0] });
        out.push(MachInst::ShrRI { dst: hi, imm: 8 });
        out.push(MachInst::OrRR { dst: hi, src: b[1] });
        out.push(MachInst::OrRR { dst: hi, src: b[2] });
        out.push(MachInst::OrRR { dst: hi, src: b[3] });
        out.push(MachInst::TestRR { lhs: hi, rhs: hi });
        for k in 0..4 {
            out.push(MachInst::Cmovcc { cond: Cond::Ne, dst: dsts[k], src: fill });
        }
    }

    fn finish(self) -> MachFunc {
        let param_vregs =
            self.func.param_values.iter().map(|&v| self.val_regs[v.0 as usize][0]).collect();
        MachFunc {
            name: self.func.name.clone(),
            param_vregs,
            num_vregs: self.next_vreg,
            stack_slot_offsets: self.stack_slot_offsets,
            ir_stack_bytes: self.ir_stack_bytes,
            num_spill_slots: 0,
            used_callee_saved: Vec::new(),
            blocks: self.blocks,
        }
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
