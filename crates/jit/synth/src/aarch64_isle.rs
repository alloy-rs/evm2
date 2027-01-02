//! Instruction selection for canonical, little-endian SSA limbs. Slices have exactly
//! the live limb count. Only explicit extension operations may introduce extra limbs.

use crate::{
    aarch64_mach::{
        A64Func,
        A64Inst::{self, *},
        A64Reg::{self, *},
        Cond,
        Reg::{self, P, V},
        Width, align_up,
    },
    ir::{BlockId, Function, InstData, IrType, Module, Op, StackSlotId, ValueId},
    semantics::{Bv, eval_sdiv, eval_srem},
};
use evm2_jit_backend::IntCC;
use ruint::aliases::U256;
use std::collections::HashMap;

const ZERO: Reg = P(Xzr);

pub(crate) fn div_result(a: [u64; 4], b: [u64; 4], kind: u64) -> [u64; 4] {
    let a = Bv::new(256, U256::from_limbs(a));
    let b = Bv::new(256, U256::from_limbs(b));
    if b.value == U256::ZERO {
        return [0; 4];
    }
    match kind {
        0 => (a.value / b.value).into_limbs(),
        1 => (a.value % b.value).into_limbs(),
        2 => eval_sdiv(a, b).map_or([0; 4], |v| v.limbs()),
        _ => eval_srem(a, b).map_or([0; 4], |v| v.limbs()),
    }
}

pub(crate) unsafe extern "C" fn divide(buf: *mut [[u64; 4]; 3], kind: u64) {
    // SAFETY: the only caller supplies a 16-byte-aligned private 96-byte stack
    // region, initialized at offsets 0..64. Do not form a reference to unwritten bytes.
    unsafe {
        let a = std::ptr::addr_of!((*buf)[0]).read();
        let b = std::ptr::addr_of!((*buf)[1]).read();
        std::ptr::addr_of_mut!((*buf)[2]).write(div_result(a, b, kind));
    }
}

#[derive(Clone, Copy)]
enum Arg {
    Register(A64Reg),
    Stack(i64, Width),
}

#[derive(Default)]
struct Abi {
    next: usize,
    stack: u32,
    darwin: bool,
}

impl Abi {
    fn argument(&mut self, w: u32) -> Result<Vec<Arg>, String> {
        let n = w.div_ceil(64) as usize;
        if !matches!(w, 1 | 8 | 16 | 32 | 64 | 128) {
            return Err("unsupported integer argument".into());
        }
        if n == 2 && !self.darwin {
            self.next = self.next.next_multiple_of(2);
        }
        if self.next + n <= 8 {
            let i = self.next;
            self.next += n;
            return Ok(A64Reg::ARGS[i..self.next].iter().copied().map(Arg::Register).collect());
        }
        self.next = 8;
        let len = if self.darwin { w.div_ceil(8) } else { w.div_ceil(8).max(8) };
        let offset = align_up(self.stack, len)?;
        self.stack =
            offset.checked_add(len).filter(|&x| x <= 65536).ok_or("argument area overflow")?;
        let width = Width::for_bits(w.min(64))?;
        Ok((0..n).map(|i| Arg::Stack(i64::from(offset) + 8 * i as i64, width)).collect())
    }
}

struct Lower<'a> {
    module: &'a Module,
    ir: &'a Function,
    f: A64Func,
    values: Vec<Vec<Reg>>,
    darwin: bool,
    next_label: u32,
    sret: Option<Reg>,
    scratch: Option<StackSlotId>,
}

fn mask(w: u32) -> u64 {
    u64::MAX >> ((64 - w % 64) % 64)
}

fn limb_width(w: u32, i: usize) -> Result<Width, String> {
    Width::for_bits(w.saturating_sub(64 * i as u32).min(64))
}

impl Lower<'_> {
    fn reg(&mut self) -> Reg {
        let v = self.f.num_vregs;
        self.f.num_vregs += 1;
        V(v)
    }

    fn label(&mut self) -> Result<BlockId, String> {
        let l = self.next_label;
        self.next_label = l.checked_add(1).ok_or("too many labels")?;
        Ok(BlockId(l))
    }

    fn emit(&mut self, i: A64Inst) {
        self.f.insts.push(i)
    }

    fn value(&self, v: ValueId) -> Vec<Reg> {
        self.values[v.0 as usize].clone()
    }

    fn low(&self, v: ValueId) -> Reg {
        self.values[v.0 as usize][0]
    }

    fn width(&self, v: ValueId) -> u32 {
        self.ir.value_type(v).bit_width()
    }

    fn imm(&mut self, v: u64) -> Reg {
        let r = self.reg();
        self.emit(MovImm64(r, v));
        r
    }

    fn slot(&mut self, n: u32) -> Result<StackSlotId, String> {
        let id =
            StackSlotId(u32::try_from(self.f.slots.len()).map_err(|_| "too many stack slots")?);
        self.f.slots.push((n, 16));
        Ok(id)
    }

    fn addr(&mut self, id: StackSlotId) -> Reg {
        let p = self.reg();
        self.emit(StackSlotAddr(p, id));
        p
    }

    fn canonical(&mut self, d: &[Reg], w: u32) {
        if let Some(&top) = d.last()
            && !w.is_multiple_of(64)
        {
            self.emit(AndRI(top, top, mask(w)));
        }
    }

    fn signed_top(&mut self, a: Reg, w: u32) -> Reg {
        let k = ((64 - w % 64) % 64) as u8;
        if k == 0 {
            return a;
        }
        let t = self.reg();
        self.emit(LslRI(t, a, k));
        self.emit(AsrRI(t, t, k));
        t
    }

    fn extend(&mut self, mut a: Vec<Reg>, w: u32, n: usize, signed: bool) -> Vec<Reg> {
        let last = a.len() - 1;
        let mut fill = ZERO;
        if signed {
            a[last] = self.signed_top(a[last], w);
            if n > a.len() {
                fill = self.reg();
                self.emit(AsrRI(fill, a[last], 63));
            }
        }
        a.resize(n, fill);
        a
    }

    fn memory(
        &mut self,
        load: bool,
        regs: &[Reg],
        w: u32,
        base: Reg,
        disp: i64,
    ) -> Result<(), String> {
        for (i, &r) in regs.iter().enumerate() {
            let offset = disp.checked_add(i as i64 * 8).ok_or("limb offset overflow")?;
            let size = limb_width(w, i)?;
            self.emit(if load {
                Load(r, base, offset, size)
            } else {
                Store(r, base, offset, size)
            });
        }
        Ok(())
    }

    fn params(&mut self) -> Result<(), String> {
        let mut abi = Abi { darwin: self.darwin, ..Abi::default() };
        let mut copies = Vec::new();
        let mut stack = Vec::new();
        let mut indirect = Vec::new();
        if self.ir.ret.is_some_and(|t| t.bit_width() > 128) {
            let p = self.reg();
            self.sret = Some(p);
            copies.push((p, P(X8)));
        }
        let mut ids = vec![None; self.ir.params.len()];
        for inst in &self.ir.insts {
            if let Op::Param(i) = inst.op {
                let dst = ids.get_mut(i).ok_or("invalid parameter index")?;
                if dst.is_some() || self.ir.params[i] != inst.ty {
                    return Err("inconsistent parameter".into());
                }
                *dst = inst.result;
            }
        }
        for (&ty, id) in self.ir.params.iter().zip(&ids) {
            let w = ty.bit_width();
            let locs = abi.argument(if w > 128 { 64 } else { w })?;
            let Some(v) = *id else { continue };
            let mut dst = self.value(v);
            if w > 128 {
                let p = self.reg();
                indirect.push((dst, w, p));
                dst = vec![p];
            }
            for (r, arg) in dst.into_iter().zip(locs) {
                match arg {
                    Arg::Register(p) => copies.push((r, P(p))),
                    Arg::Stack(o, s) => stack.push(Load(r, P(X29), o + 16, s)),
                }
            }
        }
        self.emit(Parallel(copies));
        self.f.insts.extend(stack);
        for (d, w, p) in indirect {
            self.memory(true, &d, w, p, 0)?;
        }
        for v in ids.into_iter().flatten() {
            self.canonical(&self.value(v), self.width(v));
        }
        Ok(())
    }

    fn call(
        &mut self,
        addr: usize,
        values: &[ValueId],
        fixed: usize,
        d: &[Reg],
        w: u32,
    ) -> Result<(), String> {
        let mut abi = Abi { darwin: self.darwin, ..Abi::default() };
        let mut args = Vec::new();
        for (i, &v) in values.iter().enumerate() {
            // Darwin places unnamed arguments in eight-byte stack slots, even
            // with unused argument registers. Linux continues normal AAPCS64.
            if i == fixed && self.darwin {
                abi.next = A64Reg::ARGS.len();
                abi.darwin = false;
            }
            let mut regs = self.value(v);
            let mut bits = self.width(v);
            if i >= fixed {
                bits = bits.max(32);
            }
            if bits > 128 {
                let slot = self.slot(32)?;
                let p = self.addr(slot);
                self.memory(false, &regs, bits, p, 0)?;
                regs = vec![p];
                bits = 64;
            }
            for (r, arg) in regs.into_iter().zip(abi.argument(bits)?) {
                match arg {
                    Arg::Register(p) => args.push((p, r)),
                    Arg::Stack(o, s) => self.emit(Store(r, P(Sp), o, s)),
                }
            }
        }
        self.f.outgoing = self.f.outgoing.max(abi.stack);
        if w > 128 {
            let slot = self.slot(32)?;
            let p = self.addr(slot);
            args.push((X8, p));
            self.emit(CallAbs { addr, args, ret: Vec::new() });
            self.memory(true, d, w, p, 0)?;
        } else {
            let ret = A64Reg::RETURNS.into_iter().zip(d.iter().copied()).collect();
            self.emit(CallAbs { addr, args, ret });
        }
        Ok(())
    }

    fn sum(&mut self, d: &[Reg], a: &[Reg], b: &[Reg], sub: bool, flags: bool) {
        let len = d.len();
        for (i, ((&d, &a), &b)) in d.iter().zip(a).zip(b).enumerate() {
            let set = i + 1 < len || flags;
            let op = match (sub, i != 0, set) {
                (false, false, false) => AddRR,
                (false, false, true) => AddsRR,
                (false, true, false) => AdcRR,
                (false, true, true) => AdcsRR,
                (true, false, false) => SubRR,
                (true, false, true) => SubsRR,
                (true, true, false) => SbcRR,
                (true, true, true) => SbcsRR,
            };
            self.emit(op(d, a, b));
        }
    }

    fn product(&mut self, d: &[Reg], a: &[Reg], b: &[Reg]) {
        let n = d.len();
        if n == 1 {
            self.emit(MulRR(d[0], a[0], b[0]));
            return;
        }
        for &r in d {
            self.emit(MovImm64(r, 0));
        }
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().take(n - i).enumerate() {
                let k = i + j;
                let lo = self.reg();
                self.emit(MulRR(lo, x, y));
                let mut add = vec![lo];
                if k + 1 < n {
                    let hi = self.reg();
                    self.emit(UmulhRR(hi, x, y));
                    add.push(hi);
                }
                add.resize(n - k, ZERO);
                self.sum(&d[k..], &d[k..], &add, false, false);
            }
        }
    }

    fn div(
        &mut self,
        d: &[Reg],
        a: Vec<Reg>,
        b: Vec<Reg>,
        w: u32,
        kind: u64,
    ) -> Result<(), String> {
        let signed = kind >= 2;
        if w <= 64 {
            let (x, y) = if signed {
                (self.signed_top(a[0], w), self.signed_top(b[0], w))
            } else {
                (a[0], b[0])
            };
            let q = d[0];
            // SDIV wraps MIN/-1 and both opcodes give zero on divisor zero.
            self.emit(if signed { SdivRR(q, x, y) } else { UdivRR(q, x, y) });
            if kind & 1 != 0 {
                self.emit(MsubRRR(q, q, y, x));
                self.emit(CmpRI(y, 0));
                self.emit(CselRRR(q, ZERO, q, Cond::Eq));
            }
        } else {
            let slot = if let Some(id) = self.scratch {
                id
            } else {
                let id = self.slot(96)?;
                self.scratch = Some(id);
                id
            };
            let p = self.addr(slot);
            let a = self.extend(a, w, 4, signed);
            let b = self.extend(b, w, 4, signed);
            self.memory(false, &a, 256, p, 0)?;
            self.memory(false, &b, 256, p, 32)?;
            let mode = self.imm(kind);
            self.emit(CallAbs {
                addr: divide as *const () as usize,
                args: vec![(X0, p), (X1, mode)],
                ret: Vec::new(),
            });
            self.memory(true, d, w, p, 64)?;
        }
        Ok(())
    }

    fn reduce_or(&mut self, rs: &[Reg]) -> Reg {
        let mut acc = rs[0];
        for &r in &rs[1..] {
            let t = self.reg();
            self.emit(OrrRR(t, acc, r));
            acc = t;
        }
        acc
    }

    fn compare(&mut self, cc: IntCC, mut a: Vec<Reg>, mut b: Vec<Reg>, w: u32) -> Cond {
        if matches!(cc, IntCC::Equal | IntCC::NotEqual) {
            let mut diffs = Vec::new();
            for (x, y) in a.into_iter().zip(b) {
                let t = self.reg();
                self.emit(EorRR(t, x, y));
                diffs.push(t);
            }
            let r = self.reduce_or(&diffs);
            self.emit(TstRR(r, r));
            return if cc == IntCC::Equal { Cond::Eq } else { Cond::Ne };
        }
        if matches!(
            cc,
            IntCC::SignedGreaterThan
                | IntCC::SignedLessThanOrEqual
                | IntCC::UnsignedGreaterThan
                | IntCC::UnsignedLessThanOrEqual
        ) {
            std::mem::swap(&mut a, &mut b);
        }
        let signed = matches!(
            cc,
            IntCC::SignedGreaterThan
                | IntCC::SignedLessThanOrEqual
                | IntCC::SignedLessThan
                | IntCC::SignedGreaterThanOrEqual
        );
        let lt = matches!(
            cc,
            IntCC::SignedGreaterThan
                | IntCC::SignedLessThan
                | IntCC::UnsignedGreaterThan
                | IntCC::UnsignedLessThan
        );
        let i = a.len() - 1;
        if signed {
            a[i] = self.signed_top(a[i], w);
            b[i] = self.signed_top(b[i], w);
        }
        self.sum(&[ZERO; 4][..a.len()], &a, &b, true, true);
        match (signed, lt) {
            (true, true) => Cond::Lt,
            (true, false) => Cond::Ge,
            (false, true) => Cond::Lo,
            (false, false) => Cond::Hs,
        }
    }

    fn shift(&mut self, d: &[Reg], a: Vec<Reg>, count: ValueId, w: u32, left: bool, signed: bool) {
        let n = d.len();
        let mut src = self.extend(a, w, n, signed);
        let fill = if signed {
            let t = self.reg();
            self.emit(AsrRI(t, src[n - 1], 63));
            t
        } else {
            ZERO
        };
        let at = |words: &[Reg], i: usize, k: usize| -> Reg {
            let idx = if left { i.checked_sub(k) } else { i.checked_add(k) };
            idx.and_then(|j| words.get(j)).copied().unwrap_or(fill)
        };
        if let Op::Const(c) = self.ir.insts[self.ir.value_def[count.0 as usize].0 as usize].op {
            let count = Bv::new(self.width(count), c).value;
            if count >= U256::from(w) {
                for &r in d {
                    self.emit(MovRR(r, fill));
                }
                return;
            }
            let count = count.as_limbs()[0] as usize;
            let k = (count % 64) as u8;
            for (i, &r) in d.iter().enumerate() {
                let x = at(&src, i, count / 64);
                let y = at(&src, i, count / 64 + 1);
                self.emit(if k == 0 {
                    MovRR(r, x)
                } else if left {
                    ExtrRRI(r, x, y, 64 - k)
                } else {
                    ExtrRRI(r, y, x, k)
                });
            }
            return;
        }
        let counts = self.value(count);
        let s = counts[0];
        let in_range = self.reg();
        self.emit(CmpRI(s, u64::from(w)));
        self.emit(CsetR(in_range, Cond::Lo));
        if counts.len() > 1 {
            let high = self.reduce_or(&counts[1..]);
            self.emit(TstRR(high, high));
            self.emit(CselRRR(in_range, in_range, ZERO, Cond::Eq));
        }
        // Barrel shift by whole limbs first. Then (neighbor >> 1) >> (63-k)
        // contributes zero even at k=0, without ever encoding a shift by 64.
        for k in [1, 2] {
            if k >= n {
                break;
            }
            let selector = self.reg();
            self.emit(AndRI(selector, s, (k * 64) as u64));
            self.emit(TstRR(selector, selector));
            let mut next = Vec::new();
            for i in 0..n {
                let t = self.reg();
                self.emit(CselRRR(t, at(&src, i, k), src[i], Cond::Ne));
                next.push(t);
            }
            src = next;
        }
        let inv = self.reg();
        self.emit(MvnRR(inv, s));
        self.emit(TstRR(in_range, in_range));
        for (i, &r) in d.iter().enumerate() {
            let other = at(&src, i, 1);
            self.emit(if left { LslRR(r, src[i], s) } else { LsrRR(r, src[i], s) });
            if other != ZERO {
                let t = self.reg();
                self.emit(if left { LsrRI(t, other, 1) } else { LslRI(t, other, 1) });
                self.emit(if left { LsrRR(t, t, inv) } else { LslRR(t, t, inv) });
                self.emit(OrrRR(r, r, t));
            }
            self.emit(CselRRR(r, r, fill, Cond::Ne));
        }
    }

    fn sparse(&mut self, r: Reg, cases: &[(u64, BlockId)], default: BlockId) -> Result<(), String> {
        if cases.is_empty() {
            self.emit(B(default));
            return Ok(());
        }
        let mid = cases.len() / 2;
        let (key, hit) = cases[mid];
        self.emit(CmpRI(r, key));
        self.emit(Bcond(Cond::Eq, hit));
        if mid == 0 {
            self.emit(B(default));
            return Ok(());
        }
        let less = self.label()?;
        self.emit(Bcond(Cond::Lo, less));
        self.sparse(r, &cases[mid + 1..], default)?;
        self.emit(Label(less));
        self.sparse(r, &cases[..mid], default)
    }

    fn switch(
        &mut self,
        v: ValueId,
        mut cases: Vec<(u64, BlockId)>,
        default: BlockId,
    ) -> Result<(), String> {
        let a = self.value(v);
        if a.len() > 1 {
            let high = self.reduce_or(&a[1..]);
            self.emit(TstRR(high, high));
            self.emit(Bcond(Cond::Ne, default));
        }
        let r = a[0];
        let bitmask = mask(self.width(v).min(64));
        for (key, _) in &mut cases {
            *key &= bitmask;
        }
        // Stable LSD radix sort also preserves the first case after width normalization.
        let mut tmp = cases.clone();
        for bit in (0..64).step_by(8) {
            let mut offsets = [0usize; 256];
            let digit = |v: u64| ((v >> bit) & 255) as usize;
            for &(k, _) in &cases {
                offsets[digit(k)] += 1;
            }
            let mut pos = 0;
            for x in &mut offsets {
                let n = *x;
                *x = pos;
                pos += n;
            }
            for &pair in &cases {
                let p = &mut offsets[digit(pair.0)];
                tmp[*p] = pair;
                *p += 1;
            }
            std::mem::swap(&mut tmp, &mut cases);
        }
        cases.dedup_by_key(|pair| pair.0);
        if let (Some(&(lo, _)), Some(&(hi, _))) = (cases.first(), cases.last())
            && let Some(span) = (hi - lo).checked_add(1)
            && span <= 32768
            && span <= 64.max((cases.len() as u64).saturating_mul(8))
        {
            let mut table = vec![default; span as usize];
            for (k, l) in cases {
                table[(k - lo) as usize] = l;
            }
            let idx = self.reg();
            self.emit(SubRI(idx, r, lo));
            self.emit(CmpRI(idx, span));
            self.emit(Bcond(Cond::Hs, default));
            self.emit(JumpTable(idx, table));
            Ok(())
        } else {
            self.sparse(r, &cases, default)
        }
    }

    fn select(&mut self, inst: &InstData, edges: &HashMap<BlockId, BlockId>) -> Result<(), String> {
        let dest = |l: BlockId| edges.get(&l).copied().unwrap_or(l);
        let d = inst.result.map_or_else(Vec::new, |v| self.value(v));
        let w = inst.ty.bit_width();
        let n = d.len();
        let op = &inst.op;
        let binary = |a, b| -> Result<_, String> {
            if self.width(a) != self.width(b) || self.width(a) != w {
                return Err("binary operand width mismatch".into());
            }
            Ok((self.value(a), self.value(b)))
        };
        match *op {
            Op::Nop | Op::Param(_) | Op::Phi(_) => return Ok(()),
            Op::Const(c) => {
                for (&r, &v) in d.iter().zip(c.as_limbs()) {
                    self.emit(MovImm64(r, v));
                }
            }
            Op::DataAddr(id) => self.emit(DataAddr(d[0], id)),
            Op::StackAddr(id) => self.emit(StackSlotAddr(d[0], id)),
            Op::StackLoad(id) => {
                let p = self.addr(id);
                self.memory(true, &d, w, p, 0)?;
            }
            Op::StackStore(id, v) => {
                let p = self.addr(id);
                self.memory(false, &self.value(v), self.width(v), p, 0)?;
            }
            Op::Load { ptr, .. } => self.memory(true, &d, w, self.low(ptr), 0)?,
            Op::Store { ptr, val, .. } => {
                self.memory(false, &self.value(val), self.width(val), self.low(ptr), 0)?
            }
            Op::Gep { ptr, index, scale } => {
                let base = self.low(ptr);
                if scale == 0 {
                    self.emit(MovRR(d[0], base));
                } else {
                    let idx = self.signed_top(self.low(index), self.width(index).min(64));
                    let t = self.imm(u64::from(scale));
                    self.emit(MulRR(t, t, idx));
                    self.emit(AddRR(d[0], base, t));
                }
            }
            Op::Memcpy { dst, src, len } => self.emit(CallAbs {
                addr: libc::memcpy as *const () as usize,
                args: vec![(X0, self.low(dst)), (X1, self.low(src)), (X2, self.low(len))],
                ret: Vec::new(),
            }),
            Op::Select { cond, then_val, else_val } => {
                let (a, b) = binary(then_val, else_val)?;
                let c = self.reduce_or(&self.value(cond));
                self.emit(TstRR(c, c));
                for i in 0..n {
                    self.emit(CselRRR(d[i], a[i], b[i], Cond::Ne));
                }
            }
            Op::Icmp(cc, x, y) => {
                if self.width(x) != self.width(y) {
                    return Err("comparison width mismatch".into());
                }
                let cond = self.compare(cc, self.value(x), self.value(y), self.width(x));
                self.emit(CsetR(d[0], cond));
            }
            Op::Iadd(x, y) | Op::Isub(x, y) | Op::UaddSat(x, y) => {
                let (a, b) = binary(x, y)?;
                let sat = matches!(op, Op::UaddSat(..));
                self.sum(&d, &a, &b, matches!(op, Op::Isub(..)), sat);
                if sat {
                    let top = mask(w);
                    let cond = if top != u64::MAX {
                        self.emit(CmpRI(d[n - 1], top));
                        Cond::Hi
                    } else {
                        Cond::Hs
                    };
                    for (i, &r) in d.iter().enumerate() {
                        let max = self.imm(if i + 1 == n { top } else { u64::MAX });
                        self.emit(CselRRR(r, max, r, cond));
                    }
                }
            }
            Op::Imul(x, y) => {
                let (a, b) = binary(x, y)?;
                self.product(&d, &a, &b);
            }
            Op::Udiv(x, y) | Op::Urem(x, y) | Op::Sdiv(x, y) | Op::Srem(x, y) => {
                let (a, b) = binary(x, y)?;
                let kind = match op {
                    Op::Udiv(..) => 0,
                    Op::Urem(..) => 1,
                    Op::Sdiv(..) => 2,
                    _ => 3,
                };
                self.div(&d, a, b, w, kind)?;
            }
            Op::Umin(x, y) | Op::Umax(x, y) => {
                let (a, b) = binary(x, y)?;
                self.sum(&[ZERO; 4][..n], &a, &b, true, true);
                let c = if matches!(op, Op::Umin(..)) { Cond::Lo } else { Cond::Hs };
                for i in 0..n {
                    self.emit(CselRRR(d[i], a[i], b[i], c));
                }
            }
            Op::Bitand(x, y) | Op::Bitor(x, y) | Op::Bitxor(x, y) => {
                let (a, b) = binary(x, y)?;
                let f = match op {
                    Op::Bitand(..) => AndRR,
                    Op::Bitor(..) => OrrRR,
                    _ => EorRR,
                };
                for i in 0..n {
                    self.emit(f(d[i], a[i], b[i]));
                }
            }
            Op::Bitnot(x) | Op::Bswap(x) | Op::Clz(x) | Op::Popcnt(x) => {
                if w != self.width(x) {
                    return Err("unary width mismatch".into());
                }
                let a = self.value(x);
                match op {
                    Op::Bitnot(_) => {
                        for i in 0..n {
                            self.emit(MvnRR(d[i], a[i]));
                        }
                    }
                    Op::Bswap(_) => {
                        if w == 1 {
                            self.emit(MovRR(d[0], ZERO));
                        } else if w == 32 {
                            self.emit(Rev32R(d[0], a[0]));
                        } else {
                            let mut rev = Vec::new();
                            for x in a.into_iter().rev() {
                                let t = self.reg();
                                self.emit(Rev64R(t, x));
                                rev.push(t);
                            }
                            rev.push(ZERO);
                            let k = (64 * n as u32 - w) as u8;
                            for i in 0..n {
                                self.emit(ExtrRRI(d[i], rev[i + 1], rev[i], k));
                            }
                        }
                    }
                    _ => {
                        for &r in &d {
                            self.emit(MovImm64(r, 0));
                        }
                        let bits = 64 * n as u64;
                        let clz = matches!(op, Op::Clz(_));
                        if clz {
                            self.emit(MovImm64(d[0], bits));
                        }
                        for (i, r) in a.into_iter().enumerate() {
                            let t = self.reg();
                            if clz {
                                self.emit(ClzR(t, r));
                                self.emit(AddRI(t, t, bits - 64 * (i as u64 + 1)));
                                self.emit(TstRR(r, r));
                                self.emit(CselRRR(d[0], t, d[0], Cond::Ne));
                            } else {
                                self.emit(Popcnt64R(t, r));
                                self.emit(AddRR(d[0], d[0], t));
                            }
                        }
                        if clz {
                            self.emit(SubRI(d[0], d[0], bits - u64::from(w)));
                        }
                    }
                }
            }
            Op::Ishl(x, y) | Op::Ushr(x, y) | Op::Sshr(x, y) => {
                if w != self.width(x) {
                    return Err("shift width mismatch".into());
                }
                self.shift(
                    &d,
                    self.value(x),
                    y,
                    w,
                    matches!(op, Op::Ishl(..)),
                    matches!(op, Op::Sshr(..)),
                );
            }
            Op::Sext(x) | Op::Ireduce(x) | Op::Zext(x) | Op::IntToPtr(x) => {
                let a = self.extend(self.value(x), self.width(x), n, matches!(op, Op::Sext(_)));
                for (r, s) in d.iter().copied().zip(a) {
                    self.emit(MovRR(r, s));
                }
            }
            Op::Call { func, ref args } => {
                let decl = self.module.decls.get(func.0 as usize).ok_or("unknown callee")?;
                if !decl.accepts_arity(args.len())
                    || decl.params.iter().zip(args).any(|(ty, &v)| ty.bit_width() != self.width(v))
                    || decl.ret.map_or(0, IrType::bit_width) != w
                {
                    return Err(format!("signature mismatch for {}", decl.name));
                }
                let addr = decl
                    .address
                    .filter(|&p| p != 0)
                    .ok_or_else(|| format!("unresolved callee {}", decl.name))?;
                self.call(addr, args, decl.params.len(), &d, w)?;
            }
            Op::Br(t) => self.emit(B(dest(t))),
            Op::BrIf { cond, then_bb, else_bb, .. } => {
                let r = self.reduce_or(&self.value(cond));
                self.emit(TstRR(r, r));
                self.emit(Bcond(Cond::Ne, dest(then_bb)));
                self.emit(B(dest(else_bb)));
            }
            Op::Switch { index, default_bb, ref targets } => self.switch(
                index,
                targets.iter().map(|&(k, t)| (k, dest(t))).collect(),
                dest(default_bb),
            )?,
            Op::Ret(v) => {
                if v.map(|x| self.width(x)) != self.ir.ret.map(IrType::bit_width) {
                    return Err("return type mismatch".into());
                }
                let mut regs = v.map_or_else(Vec::new, |x| self.value(x));
                if let (Some(p), Some(v)) = (self.sret, v) {
                    self.memory(false, &regs, self.width(v), p, 0)?;
                    regs.clear();
                }
                self.emit(Ret(regs));
            }
            Op::Unreachable => self.emit(Brk),
        }
        self.canonical(&d, w);
        Ok(())
    }
}

/// Lower an SSA function, splitting phi edges exactly once per predecessor/target pair.
pub fn lower_function(module: &Module, func: &Function, darwin: bool) -> Result<A64Func, String> {
    func.verify()?;
    let mut l = Lower {
        module,
        ir: func,
        f: A64Func {
            slots: func.stack_slots.iter().map(|s| (s.byte_size, s.align)).collect(),
            ..A64Func::default()
        },
        values: Vec::new(),
        darwin,
        next_label: u32::try_from(func.blocks.len()).map_err(|_| "too many blocks")?,
        sret: None,
        scratch: None,
    };
    for ty in &func.value_types {
        let regs = (0..ty.num_limbs()).map(|_| l.reg()).collect();
        l.values.push(regs);
    }
    l.params()?;
    let mut edges = vec![HashMap::new(); func.blocks.len()];
    let mut moves = vec![Vec::new(); func.blocks.len()];
    let mut edge_index = HashMap::new();
    for target in func.block_order.iter() {
        for id in &func.blocks[target.0 as usize].insts {
            let inst = &func.insts[id.0 as usize];
            if let (Some(v), Op::Phi(incoming)) = (inst.result, &inst.op) {
                let dst = l.value(v);
                let mut seen = HashMap::new();
                for &(src, pred) in incoming {
                    if let Some(previous) = seen.insert(pred, src) {
                        if previous != src {
                            return Err("conflicting phi sources for one predecessor".into());
                        }
                        continue;
                    }
                    let list = &mut moves[pred.0 as usize];
                    let idx = match edge_index.entry((pred, target)) {
                        std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                        std::collections::hash_map::Entry::Vacant(e) => {
                            let label = l.label()?;
                            edges[pred.0 as usize].insert(target, label);
                            let i = list.len();
                            list.push((label, target, Vec::new()));
                            *e.insert(i)
                        }
                    };
                    list[idx].2.extend(dst.iter().copied().zip(l.value(src)));
                }
            }
        }
    }
    for bb in func.block_order.iter() {
        let i = bb.0 as usize;
        l.emit(Label(bb));
        let mut terminated = false;
        for id in &func.blocks[i].insts {
            let inst = &func.insts[id.0 as usize];
            l.select(inst, &edges[i])?;
            terminated |= inst.op.is_terminator();
        }
        if !terminated {
            l.emit(Brk);
        }
        for (label, target, copies) in moves[i].drain(..) {
            l.emit(Label(label));
            l.emit(Parallel(copies));
            l.emit(B(target));
        }
    }
    Ok(l.f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Target, compile_for, ir::FuncDecl};
    use evm2_jit_backend::{CallConv, Linkage};

    #[test]
    fn printf_integer_argument_uses_the_platform_variadic_abi() {
        let int = IrType::Int(32);
        let mut module = Module::default();
        let func = module.add_decl(FuncDecl {
            name: "printf".into(),
            params: vec![IrType::Ptr],
            ret: Some(int),
            address: Some(libc::printf as *const () as usize),
            linkage: Linkage::Import,
            call_conv: CallConv::Default,
        });
        let mut f = Function::new("print".into(), vec![IrType::Ptr], Some(int), Linkage::Public);
        let bb = f.create_block("entry");
        let (_, fmt) = f.push_value_inst(bb, IrType::Ptr, Op::Param(0));
        f.param_values.push(fmt);
        let (_, value) = f.push_value_inst(bb, int, Op::Const(U256::from(42)));
        let (_, result) = f.push_value_inst(bb, int, Op::Call { func, args: vec![fmt, value] });
        f.push_void_inst(bb, Op::Ret(Some(result)));
        for target in [Target::A64Linux, Target::A64Darwin] {
            assert!(!compile_for(target, &module, &f).unwrap().is_empty());
            let darwin = target == Target::A64Darwin;
            let machine = lower_function(&module, &f, darwin).unwrap();
            let regs = machine
                .insts
                .iter()
                .find_map(|inst| match inst {
                    CallAbs { args, .. } => Some(args.iter().map(|&(r, _)| r).collect::<Vec<_>>()),
                    _ => None,
                })
                .unwrap();
            if darwin {
                assert_eq!(regs, [X0]);
                assert_eq!(machine.outgoing, 8);
                assert!(machine.insts.iter().any(|i| matches!(i, Store(_, P(Sp), 0, Width::B4))));
            } else {
                assert_eq!(regs, [X0, X1]);
                assert_eq!(machine.outgoing, 0);
            }
        }
        module.decls[func.0 as usize].name = "fixed".into();
        assert!(lower_function(&module, &f, false).is_err());
    }
}
