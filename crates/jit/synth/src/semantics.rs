//! Executable denotational semantics for the SSA IR and target x86-64 ISA.
//!
//! Inspired by JitSynth (CAV 2020) and Chris Fallin's VeriISLE / Crocus (ASPLOS 2024, WAW 2025):
//! pure IR operators and straight-line x86-64 instructions have bitvector denotations
//! used to check algebraic rewrites and instruction selection. Flag-dependent operations
//! reject undefined inputs rather than assuming an arbitrary value.

use crate::{
    ir::{IrType, Op},
    mach::{Cond, MachInst, PReg, Reg},
};
use evm2_jit_backend::IntCC;
use ruint::aliases::U256;

/// Arbitrary-width bitvector (1..=256 bits) represented canonically with unused high bits zeroed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bv {
    /// Bit width in `1..=256`.
    pub width: u32,
    /// Canonical value masked to `width` bits.
    pub value: U256,
}

impl Bv {
    /// Creates a canonical bitvector of `width` bits from a `U256`.
    #[inline]
    pub fn new(width: u32, value: U256) -> Self {
        assert!((1..=256).contains(&width), "invalid bitvector width");
        Self { width, value: mask_u256(width, value) }
    }

    /// Creates a canonical bitvector from a `u64`.
    #[inline]
    pub fn from_u64(width: u32, v: u64) -> Self {
        Self::new(width, U256::from(v))
    }

    /// Creates a 1-bit boolean bitvector.
    #[inline]
    pub fn from_bool(b: bool) -> Self {
        Self { width: 1, value: if b { U256::from(1u64) } else { U256::ZERO } }
    }

    /// Returns the 4 little-endian 64-bit limbs.
    #[inline]
    pub const fn limbs(self) -> [u64; 4] {
        *self.value.as_limbs()
    }

    /// Returns the sign bit (MSB at `width - 1`).
    #[inline]
    pub const fn sign_bit(self) -> bool {
        if self.width == 0 {
            return false;
        }
        self.value.bit((self.width - 1) as usize)
    }

    /// Sign-extends this bitvector to `new_width` bits (assuming `new_width >= self.width`).
    pub fn sext(self, new_width: u32) -> Self {
        if self.width == 0 || !self.sign_bit() || new_width <= self.width {
            return Self::new(new_width, self.value);
        }
        let low_mask = width_mask(self.width);
        let high_mask = width_mask(new_width) & !low_mask;
        Self::new(new_width, self.value | high_mask)
    }

    /// Zero-extends this bitvector to `new_width` bits.
    #[inline]
    pub fn zext(self, new_width: u32) -> Self {
        Self::new(new_width, self.value)
    }

    /// Truncates this bitvector to `new_width` bits.
    #[inline]
    pub fn trunc(self, new_width: u32) -> Self {
        Self::new(new_width, self.value)
    }
}

/// Returns a `U256` mask with the lowest `width` bits set.
#[inline]
pub fn width_mask(width: u32) -> U256 {
    if width == 0 {
        U256::ZERO
    } else if width >= 256 {
        U256::MAX
    } else {
        (U256::from(1u64) << (width as usize)) - U256::from(1u64)
    }
}

/// Masks `v` to `width` bits.
#[inline]
pub fn mask_u256(width: u32, v: U256) -> U256 {
    v & width_mask(width)
}

/// Signed less-than comparison on canonical `width`-bit bitvectors.
pub fn bv_slt(a: Bv, b: Bv) -> bool {
    assert_eq!(a.width, b.width);
    let sa = a.sign_bit();
    let sb = b.sign_bit();
    if sa != sb { sa } else { a.value < b.value }
}

/// Evaluates an integer comparison condition on two canonical bitvectors.
pub fn eval_icmp(cc: IntCC, a: Bv, b: Bv) -> bool {
    assert_eq!(a.width, b.width);
    match cc {
        IntCC::Equal => a.value == b.value,
        IntCC::NotEqual => a.value != b.value,
        IntCC::UnsignedLessThan => a.value < b.value,
        IntCC::UnsignedGreaterThanOrEqual => a.value >= b.value,
        IntCC::UnsignedGreaterThan => a.value > b.value,
        IntCC::UnsignedLessThanOrEqual => a.value <= b.value,
        IntCC::SignedLessThan => bv_slt(a, b),
        IntCC::SignedGreaterThanOrEqual => !bv_slt(a, b),
        IntCC::SignedGreaterThan => bv_slt(b, a),
        IntCC::SignedLessThanOrEqual => !bv_slt(b, a),
    }
}

/// Byte-swaps a canonical bitvector of width `8 * N` (e.g., 16, 32, 64, 160, 256).
pub fn eval_bswap(a: Bv) -> Bv {
    let nbytes = (a.width / 8) as usize;
    let le = a.value.to_le_bytes::<32>();
    let mut out = [0u8; 32];
    for i in 0..nbytes {
        out[i] = le[nbytes - 1 - i];
    }
    Bv::new(a.width, U256::from_le_bytes(out))
}

/// Count leading zeros within `a.width` bits (returns `a.width` for zero).
pub fn eval_clz(a: Bv) -> Bv {
    if a.value.is_zero() {
        return Bv::from_u64(a.width, a.width as u64);
    }
    let lz256 = a.value.leading_zeros() as u32;
    let unused = 256 - a.width;
    Bv::from_u64(a.width, (lz256 - unused) as u64)
}

/// Population count within `a.width` bits.
pub fn eval_popcnt(a: Bv) -> Bv {
    Bv::from_u64(a.width, a.value.count_ones() as u64)
}

/// Signed division on canonical `width`-bit bitvectors (truncating toward zero).
pub fn eval_sdiv(a: Bv, b: Bv) -> Option<Bv> {
    if a.width != b.width {
        return None;
    }
    if b.value.is_zero() {
        return Some(Bv::from_u64(a.width, 0));
    }
    let w = a.width;
    let sa = a.sign_bit();
    let sb = b.sign_bit();
    let abs_a = if sa { mask_u256(w, U256::ZERO.wrapping_sub(a.value)) } else { a.value };
    let abs_b = if sb { mask_u256(w, U256::ZERO.wrapping_sub(b.value)) } else { b.value };
    let q = abs_a / abs_b;
    let res = if sa != sb { U256::ZERO.wrapping_sub(q) } else { q };
    Some(Bv::new(w, res))
}

/// Signed remainder on canonical `width`-bit bitvectors (sign matches dividend).
pub fn eval_srem(a: Bv, b: Bv) -> Option<Bv> {
    if a.width != b.width {
        return None;
    }
    if b.value.is_zero() {
        return Some(Bv::from_u64(a.width, 0));
    }
    let w = a.width;
    let sa = a.sign_bit();
    let sb = b.sign_bit();
    let abs_a = if sa { mask_u256(w, U256::ZERO.wrapping_sub(a.value)) } else { a.value };
    let abs_b = if sb { mask_u256(w, U256::ZERO.wrapping_sub(b.value)) } else { b.value };
    let r = abs_a % abs_b;
    let res = if sa { U256::ZERO.wrapping_sub(r) } else { r };
    Some(Bv::new(w, res))
}

/// Executable denotational semantics for pure IR operators.
///
/// Division and remainder by zero yield zero, as in the EVM. This differs from
/// the trapping semantics of the raw x86 instructions below.
pub fn eval_ir_op(op: &Op, out_ty: IrType, args: &[Bv]) -> Option<Bv> {
    let w = out_ty.bit_width();
    match op {
        Op::Const(c) => Some(Bv::new(w, *c)),
        Op::Iadd(..) => Some(Bv::new(w, args[0].value.wrapping_add(args[1].value))),
        Op::Isub(..) => Some(Bv::new(w, args[0].value.wrapping_sub(args[1].value))),
        Op::Imul(..) => Some(Bv::new(w, args[0].value.wrapping_mul(args[1].value))),
        Op::Udiv(..) => {
            if args[1].value.is_zero() {
                Some(Bv::from_u64(w, 0))
            } else {
                Some(Bv::new(w, args[0].value / args[1].value))
            }
        }
        Op::Urem(..) => {
            if args[1].value.is_zero() {
                Some(Bv::from_u64(w, 0))
            } else {
                Some(Bv::new(w, args[0].value % args[1].value))
            }
        }
        Op::Sdiv(..) => eval_sdiv(args[0], args[1]),
        Op::Srem(..) => eval_srem(args[0], args[1]),
        Op::UaddSat(..) => {
            let max = width_mask(w);
            let sum = args[0].value.wrapping_add(args[1].value);
            let masked = sum & max;
            // Overflow iff masked < args[0] or (w < 256 && sum > max).
            let overflow = if w == 256 { masked < args[0].value } else { sum > max };
            Some(Bv::new(w, if overflow { max } else { masked }))
        }
        Op::Umax(..) => Some(Bv::new(w, args[0].value.max(args[1].value))),
        Op::Umin(..) => Some(Bv::new(w, args[0].value.min(args[1].value))),
        Op::Bswap(_) => Some(eval_bswap(args[0])),
        Op::Bitor(..) => Some(Bv::new(w, args[0].value | args[1].value)),
        Op::Bitand(..) => Some(Bv::new(w, args[0].value & args[1].value)),
        Op::Bitxor(..) => Some(Bv::new(w, args[0].value ^ args[1].value)),
        Op::Bitnot(_) => Some(Bv::new(w, !args[0].value)),
        Op::Clz(_) => Some(eval_clz(args[0])),
        Op::Popcnt(_) => Some(eval_popcnt(args[0])),
        Op::Ishl(..) => {
            let sh = args[1].value.as_limbs()[0] as usize;
            let val = if args[1].value >= U256::from(w as u64) {
                U256::ZERO
            } else {
                args[0].value << sh
            };
            Some(Bv::new(w, val))
        }
        Op::Ushr(..) => {
            let sh = args[1].value.as_limbs()[0] as usize;
            let val = if args[1].value >= U256::from(w as u64) {
                U256::ZERO
            } else {
                args[0].value >> sh
            };
            Some(Bv::new(w, val))
        }
        Op::Sshr(..) => {
            let sh = args[1].value.as_limbs()[0] as usize;
            let neg = args[0].sign_bit();
            let val = if args[1].value >= U256::from(w as u64) {
                if neg { width_mask(w) } else { U256::ZERO }
            } else if neg {
                let shifted = args[0].value >> sh;
                let fill =
                    if sh == 0 { U256::ZERO } else { width_mask(w) & !width_mask(w - sh as u32) };
                shifted | fill
            } else {
                args[0].value >> sh
            };
            Some(Bv::new(w, val))
        }
        Op::Icmp(cc, ..) => Some(Bv::from_bool(eval_icmp(*cc, args[0], args[1]))),
        Op::Select { .. } => Some(if !args[0].value.is_zero() { args[1] } else { args[2] }),
        Op::Zext(_) => Some(args[0].zext(w)),
        Op::Sext(_) => Some(args[0].sext(w)),
        Op::Ireduce(_) => Some(args[0].trunc(w)),
        Op::IntToPtr(_) => Some(args[0].zext(64)),
        _ => None,
    }
}

/// The x86-64 condition flags used by the selector. `None` means that no
/// instruction has defined this flag, or its last writer left it undefined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RFlags {
    /// Carry flag.
    pub cf: Option<bool>,
    /// Zero flag.
    pub zf: Option<bool>,
    /// Sign flag.
    pub sf: Option<bool>,
    /// Overflow flag.
    pub of: Option<bool>,
}

impl RFlags {
    /// Reject a condition if any flag it reads is undefined, even when the
    /// other flag would suffice for a short-circuit evaluation.
    pub fn eval_cond(self, cond: Cond) -> Option<bool> {
        Some(match cond {
            Cond::E => self.zf?,
            Cond::Ne => !self.zf?,
            Cond::B => self.cf?,
            Cond::Ae => !self.cf?,
            Cond::Be => self.cf? | self.zf?,
            Cond::A => !(self.cf? | self.zf?),
            Cond::L => self.sf? != self.of?,
            Cond::Ge => self.sf? == self.of?,
            Cond::Le => self.zf? | (self.sf? != self.of?),
            Cond::G => !(self.zf? | (self.sf? != self.of?)),
        })
    }

    const fn result(res: u64, cf: bool, of: Option<bool>) -> Self {
        Self { cf: Some(cf), zf: Some(res == 0), sf: Some((res as i64) < 0), of }
    }

    const fn set_add64(&mut self, a: u64, b: u64, carry: bool) -> u64 {
        let (sum, c1) = a.overflowing_add(b);
        let (res, c2) = sum.overflowing_add(carry as u64);
        let overflow = (!(a ^ b) & (a ^ res)) >> 63 != 0;
        *self = Self::result(res, c1 || c2, Some(overflow));
        res
    }

    const fn set_sub64(&mut self, a: u64, b: u64, borrow: bool) -> u64 {
        let (diff, c1) = a.overflowing_sub(b);
        let (res, c2) = diff.overflowing_sub(borrow as u64);
        let overflow = ((a ^ b) & (a ^ res)) >> 63 != 0;
        *self = Self::result(res, c1 || c2, Some(overflow));
        res
    }

    const fn set_logic64(&mut self, res: u64) {
        *self = Self::result(res, false, Some(false));
    }

    const fn product(overflow: bool) -> Self {
        Self { cf: Some(overflow), of: Some(overflow), sf: None, zf: None }
    }
}

/// Concrete x86-64 machine state for JitSynth / VeriISLE denotational equivalence checking.
///
/// Models both physical registers (0..16) and unbounded virtual registers during
/// pre-regalloc instruction-selection verification!
#[derive(Clone, Debug, Default)]
pub struct X64State {
    /// Physical registers `rax..r15`.
    pub pregs: [u64; 16],
    /// Virtual registers (for verifying pre-regalloc ISLE lowering rules).
    pub vregs: Vec<u64>,
    /// Architectural flags.
    pub flags: RFlags,
}

impl X64State {
    /// Reads a register (physical or virtual).
    #[inline]
    pub fn get(&self, r: Reg) -> u64 {
        match r {
            Reg::Phys(p) => self.pregs[p.hw_enc() as usize],
            Reg::Virt(v) => self.vregs.get(v.0 as usize).copied().unwrap_or(0),
        }
    }

    /// Writes a register (physical or virtual).
    #[inline]
    pub fn set(&mut self, r: Reg, val: u64) {
        match r {
            Reg::Phys(p) => self.pregs[p.hw_enc() as usize] = val,
            Reg::Virt(v) => {
                let idx = v.0 as usize;
                if idx >= self.vregs.len() {
                    self.vregs.resize(idx + 1, 0);
                }
                self.vregs[idx] = val;
            }
        }
    }

    /// Writes a multi-limb bitvector into a slice of registers according to the JitSynth state
    /// refinement relation `R(src, tgt)`.
    pub fn write_bv(&mut self, regs: &[Reg], bv: Bv) {
        assert_eq!(regs.len(), bv.width.div_ceil(64) as usize);
        let limbs = bv.limbs();
        for (i, &r) in regs.iter().enumerate() {
            self.set(r, limbs[i]);
        }
    }

    /// Reads a multi-limb bitvector from a slice of registers under the refinement relation.
    pub fn read_bv(&self, regs: &[Reg], width: u32) -> Bv {
        assert_eq!(regs.len(), width.div_ceil(64) as usize);
        let mut limbs = [0u64; 4];
        for (i, &r) in regs.iter().enumerate() {
            limbs[i] = self.get(r);
        }
        Bv::new(width, U256::from_limbs(limbs))
    }
}

/// Executable denotational semantics of a single x86-64 `MachInst`.
///
/// Returns `true` if the instruction was executed, `false` for control-flow/memory
/// instructions outside the pure straight-line verifier subset, a divide error,
/// or a read of an undefined flag.
pub fn eval_mach_inst(inst: &MachInst, st: &mut X64State) -> bool {
    match *inst {
        MachInst::Nop => {}
        MachInst::MovImm64 { dst, imm } => st.set(dst, imm),
        MachInst::MovRR { dst, src } => st.set(dst, st.get(src)),
        MachInst::AddRR { dst, src } => {
            let r = st.flags.set_add64(st.get(dst), st.get(src), false);
            st.set(dst, r);
        }
        MachInst::AddRI { dst, imm } => {
            let r = st.flags.set_add64(st.get(dst), imm as i64 as u64, false);
            st.set(dst, r);
        }
        MachInst::AdcRR { dst, .. }
        | MachInst::AdcRI { dst, .. }
        | MachInst::SbbRR { dst, .. }
        | MachInst::SbbRI { dst, .. } => {
            let Some(carry) = st.flags.cf else { return false };
            let (rhs, subtract) = match *inst {
                MachInst::AdcRR { src, .. } => (st.get(src), false),
                MachInst::AdcRI { imm, .. } => (imm as i64 as u64, false),
                MachInst::SbbRR { src, .. } => (st.get(src), true),
                MachInst::SbbRI { imm, .. } => (imm as i64 as u64, true),
                _ => unreachable!(),
            };
            let lhs = st.get(dst);
            let result = if subtract {
                st.flags.set_sub64(lhs, rhs, carry)
            } else {
                st.flags.set_add64(lhs, rhs, carry)
            };
            st.set(dst, result);
        }
        MachInst::SubRR { dst, src } => {
            let r = st.flags.set_sub64(st.get(dst), st.get(src), false);
            st.set(dst, r);
        }
        MachInst::SubRI { dst, imm } => {
            let r = st.flags.set_sub64(st.get(dst), imm as i64 as u64, false);
            st.set(dst, r);
        }
        MachInst::ImulRR { dst, src } => {
            let (product, overflow) = (st.get(dst) as i64).overflowing_mul(st.get(src) as i64);
            st.flags = RFlags::product(overflow);
            st.set(dst, product as u64);
        }
        MachInst::MulR { src } => {
            let a = st.get(Reg::Phys(PReg::Rax)) as u128;
            let b = st.get(src) as u128;
            let prod = a * b;
            st.set(Reg::Phys(PReg::Rax), prod as u64);
            st.set(Reg::Phys(PReg::Rdx), (prod >> 64) as u64);
            st.flags = RFlags::product(prod >> 64 != 0);
        }
        MachInst::Cqo => {
            let sign = (st.get(Reg::Phys(PReg::Rax)) as i64) >> 63;
            st.set(Reg::Phys(PReg::Rdx), sign as u64);
        }
        MachInst::DivR { src } | MachInst::IdivR { src } => {
            let lo = Reg::Phys(PReg::Rax);
            let hi = Reg::Phys(PReg::Rdx);
            let dividend = (u128::from(st.get(hi)) << 64) | u128::from(st.get(lo));
            let divisor = st.get(src);
            // #DE leaves the architectural state untouched.
            let (q, r) = if matches!(inst, MachInst::IdivR { .. }) {
                let a = dividend as i128;
                let b = i128::from(divisor as i64);
                let Some(q) = a.checked_div(b).and_then(|q| i64::try_from(q).ok()) else {
                    return false;
                };
                (q as u64, (a % b) as u64)
            } else {
                let b = u128::from(divisor);
                let Some(q) = dividend.checked_div(b).and_then(|q| u64::try_from(q).ok()) else {
                    return false;
                };
                (q, (dividend % b) as u64)
            };
            st.set(lo, q);
            st.set(hi, r);
            st.flags = RFlags::default();
        }
        MachInst::AndRR { dst, src } => {
            let r = st.get(dst) & st.get(src);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::AndRI { dst, imm } => {
            let r = st.get(dst) & (imm as i64 as u64);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::OrRR { dst, src } => {
            let r = st.get(dst) | st.get(src);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::OrRI { dst, imm } => {
            let r = st.get(dst) | (imm as i64 as u64);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::XorRR { dst, src } => {
            let r = st.get(dst) ^ st.get(src);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::XorRI { dst, imm } => {
            let r = st.get(dst) ^ (imm as i64 as u64);
            st.flags.set_logic64(r);
            st.set(dst, r);
        }
        MachInst::NotR { dst } => {
            let r = !st.get(dst);
            st.set(dst, r);
        }
        MachInst::NegR { dst } => {
            let v = st.get(dst);
            let r = st.flags.set_sub64(0, v, false);
            st.set(dst, r);
        }
        MachInst::ShlRI { dst, .. }
        | MachInst::ShrRI { dst, .. }
        | MachInst::SarRI { dst, .. }
        | MachInst::ShlCl { dst }
        | MachInst::ShrCl { dst }
        | MachInst::SarCl { dst }
        | MachInst::ShldRI { dst, .. }
        | MachInst::ShrdRI { dst, .. }
        | MachInst::ShldCl { dst, .. }
        | MachInst::ShrdCl { dst, .. } => {
            let count = match *inst {
                MachInst::ShlRI { imm, .. }
                | MachInst::ShrRI { imm, .. }
                | MachInst::SarRI { imm, .. }
                | MachInst::ShldRI { imm, .. }
                | MachInst::ShrdRI { imm, .. } => imm,
                _ => st.get(Reg::Phys(PReg::Rcx)) as u8,
            } & 63;
            if count == 0 {
                return true;
            }
            let old = st.get(dst);
            let (result, left) = match *inst {
                MachInst::ShlRI { .. } | MachInst::ShlCl { .. } => (old << count, true),
                MachInst::ShrRI { .. } | MachInst::ShrCl { .. } => (old >> count, false),
                MachInst::SarRI { .. } | MachInst::SarCl { .. } => {
                    (((old as i64) >> count) as u64, false)
                }
                MachInst::ShldRI { src, .. } | MachInst::ShldCl { src, .. } => {
                    ((old << count) | (st.get(src) >> (64 - count)), true)
                }
                MachInst::ShrdRI { src, .. } | MachInst::ShrdCl { src, .. } => {
                    ((old >> count) | (st.get(src) << (64 - count)), false)
                }
                _ => unreachable!(),
            };
            let last = if left { 64 - count } else { count - 1 };
            // For one-bit shifts OF is the change in sign (always false for SAR).
            let of = (count == 1).then_some((old ^ result) >> 63 != 0);
            st.flags = RFlags::result(result, (old >> last) & 1 != 0, of);
            st.set(dst, result);
        }
        MachInst::Bswap64 { dst } => {
            st.set(dst, st.get(dst).swap_bytes());
        }
        MachInst::Bswap32 { dst } => {
            st.set(dst, (st.get(dst) as u32).swap_bytes() as u64);
        }
        MachInst::Popcnt64 { dst, src } => {
            let c = st.get(src).count_ones() as u64;
            st.flags.set_logic64(c);
            st.set(dst, c);
        }
        MachInst::Bsr64 { dst, src } => {
            let v = st.get(src);
            st.flags = RFlags { zf: Some(v == 0), ..RFlags::default() };
            // For zero the destination is unspecified; retain its old value.
            if v != 0 {
                st.set(dst, (63 - v.leading_zeros()) as u64);
            }
        }
        MachInst::CmpRR { lhs, rhs } => {
            st.flags.set_sub64(st.get(lhs), st.get(rhs), false);
        }
        MachInst::CmpRI { lhs, imm } => {
            st.flags.set_sub64(st.get(lhs), imm as i64 as u64, false);
        }
        MachInst::TestRR { lhs, rhs } => {
            st.flags.set_logic64(st.get(lhs) & st.get(rhs));
        }
        MachInst::Setcc { cond, dst } => {
            let Some(taken) = st.flags.eval_cond(cond) else { return false };
            st.set(dst, u64::from(taken));
        }
        MachInst::Cmovcc { cond, dst, src } => {
            let Some(taken) = st.flags.eval_cond(cond) else { return false };
            if taken {
                st.set(dst, st.get(src));
            }
        }
        MachInst::Movzx8 { dst, src } => {
            st.set(dst, (st.get(src) as u8) as u64);
        }
        MachInst::Movzx16 { dst, src } => {
            st.set(dst, (st.get(src) as u16) as u64);
        }
        MachInst::Movzx32 { dst, src } => {
            st.set(dst, (st.get(src) as u32) as u64);
        }
        MachInst::Movsx8 { dst, src } => {
            st.set(dst, (st.get(src) as i8) as i64 as u64);
        }
        MachInst::Movsx16 { dst, src } => {
            st.set(dst, (st.get(src) as i16) as i64 as u64);
        }
        MachInst::Movsx32 { dst, src } => {
            st.set(dst, (st.get(src) as i32) as i64 as u64);
        }
        _ => return false,
    }
    true
}

/// Evaluates a straight-line sequence of `MachInst`s against `st`.
pub fn eval_mach_seq(insts: &[MachInst], st: &mut X64State) -> bool {
    for inst in insts {
        if !eval_mach_inst(inst, st) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Target,
        aarch64_semantics::{Arm64State, execute_a64_image},
        compile_for,
        ir::{Function, Module, StackSlotData, StackSlotId},
    };
    use evm2_jit_backend::Linkage;

    #[cfg(all(unix, target_arch = "x86_64"))]
    use crate::jit_mem::JitAllocation;

    const A: Reg = Reg::Phys(PReg::Rax);
    const B: Reg = Reg::Phys(PReg::Rbx);
    const C: Reg = Reg::Phys(PReg::Rcx);
    const D: Reg = Reg::Phys(PReg::Rdx);

    #[test]
    fn undefined_flags_reject_consumers_without_changing_state() {
        let mut st = X64State::default();
        st.set(A, 1);
        st.set(B, 2);
        for inst in [
            MachInst::AdcRR { dst: A, src: B },
            MachInst::SbbRI { dst: A, imm: 1 },
            MachInst::Setcc { dst: A, cond: Cond::E },
            MachInst::Cmovcc { dst: A, src: B, cond: Cond::Ge },
        ] {
            assert!(!eval_mach_inst(&inst, &mut st));
            assert_eq!(st.get(A), 1);
        }
        st.flags.set_logic64(0);
        assert!(eval_mach_inst(&MachInst::Bsr64 { dst: B, src: D }, &mut st));
        assert_eq!(st.flags.eval_cond(Cond::E), Some(true));
        assert_eq!(st.flags.eval_cond(Cond::Le), None);
        assert_eq!(st.flags.eval_cond(Cond::Be), None);
        assert!(!eval_mach_inst(&MachInst::AdcRI { dst: A, imm: 0 }, &mut st));
        assert!(eval_mach_inst(&MachInst::Popcnt64 { dst: A, src: D }, &mut st));
        assert_eq!(st.flags, RFlags::result(0, false, Some(false)));
        st.set(A, u64::MAX);
        st.set(B, 2); // BSR with zero input left this destination unspecified.
        assert!(eval_mach_inst(&MachInst::MulR { src: B }, &mut st));
        assert_eq!(st.flags, RFlags::product(true));
        assert_eq!(st.get(D), 1);
        assert!(!eval_mach_inst(&MachInst::Setcc { dst: A, cond: Cond::Ne }, &mut st));
        assert!(eval_mach_inst(&MachInst::ImulRR { dst: A, src: B }, &mut st));
        assert_eq!(st.flags, RFlags::product(false));
        st.set(A, i64::MAX as u64);
        assert!(eval_mach_inst(&MachInst::ImulRR { dst: A, src: B }, &mut st));
        assert_eq!(st.flags, RFlags::product(true));
    }

    #[test]
    fn carry_and_borrow_match_widened_arithmetic() {
        let mut st = X64State::default();
        let values = [0, 1, i64::MAX as u64, i64::MIN as u64, u64::MAX];
        for a in values {
            for b in values {
                for carry in [false, true] {
                    for subtract in [false, true] {
                        st.set(A, a);
                        st.set(B, b);
                        st.flags.cf = Some(carry);
                        let x = a as i64 as i128;
                        let y = b as i64 as i128 + i128::from(carry);
                        let (op, signed, cf) = if subtract {
                            (
                                MachInst::SbbRR { dst: A, src: B },
                                x - y,
                                (a as u128) < b as u128 + u128::from(carry),
                            )
                        } else {
                            (
                                MachInst::AdcRR { dst: A, src: B },
                                x + y,
                                a as u128 + b as u128 + u128::from(carry) > u64::MAX as u128,
                            )
                        };
                        assert!(eval_mach_inst(&op, &mut st));
                        assert_eq!(st.get(A), signed as u64);
                        assert_eq!(
                            st.flags,
                            RFlags::result(signed as u64, cf, Some(i64::try_from(signed).is_err()))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn hardware_division_traps_or_invalidates_flags() {
        let mut st = X64State::default();
        st.flags.set_logic64(1);
        st.set(A, (-7i64) as u64);
        assert!(eval_mach_inst(&MachInst::Cqo, &mut st));
        assert_eq!(st.get(D), u64::MAX);
        let before = st.clone();
        assert!(!eval_mach_inst(&MachInst::IdivR { src: B }, &mut st));
        assert_eq!(st.pregs, before.pregs);
        assert_eq!(st.flags, before.flags);
        st.set(B, 3);
        assert!(eval_mach_inst(&MachInst::IdivR { src: B }, &mut st));
        assert_eq!((st.get(A) as i64, st.get(D) as i64), (-2, -1));
        assert_eq!(st.flags, RFlags::default());
        assert!(!eval_mach_inst(&MachInst::DivR { src: B }, &mut st));
        st.set(A, i64::MIN as u64);
        st.set(B, u64::MAX);
        assert!(!eval_mach_inst(&MachInst::IdivR { src: B }, &mut st));
        st.set(D, 0);
        st.set(A, 7);
        st.set(B, 3);
        st.flags.set_logic64(1);
        assert!(eval_mach_inst(&MachInst::DivR { src: B }, &mut st));
        assert_eq!((st.get(A), st.get(D)), (2, 1));
        assert_eq!(st.flags, RFlags::default());
    }

    #[test]
    fn shifts_mask_the_count_and_define_overflow_only_for_one_bit() {
        let old = 0x8000_0000_0000_0001;
        for count in [0u8, 1, 2, 63, 64, 65, 255] {
            for (immediate, variable, left) in [
                (MachInst::ShlRI { dst: A, imm: count }, MachInst::ShlCl { dst: A }, true),
                (MachInst::ShrRI { dst: A, imm: count }, MachInst::ShrCl { dst: A }, false),
                (MachInst::SarRI { dst: A, imm: count }, MachInst::SarCl { dst: A }, false),
                (
                    MachInst::ShldRI { dst: A, src: B, imm: count },
                    MachInst::ShldCl { dst: A, src: B },
                    true,
                ),
                (
                    MachInst::ShrdRI { dst: A, src: B, imm: count },
                    MachInst::ShrdCl { dst: A, src: B },
                    false,
                ),
            ] {
                let mut st = X64State::default();
                st.set(A, old);
                st.set(B, u64::MAX);
                st.set(C, u64::from(count));
                st.flags = RFlags::product(true);
                let mut other = st.clone();
                assert!(eval_mach_inst(&immediate, &mut st));
                assert!(eval_mach_inst(&variable, &mut other));
                assert_eq!((st.get(A), st.flags), (other.get(A), other.flags));
                let n = count & 63;
                if n == 0 {
                    assert_eq!((st.get(A), st.flags), (old, RFlags::product(true)));
                    continue;
                }
                let result = st.get(A);
                let cf = if left {
                    old.rotate_left(n.into()) & 1 != 0
                } else {
                    old.rotate_right(n.into()) >> 63 != 0
                };
                let overflow = (n == 1).then_some((result as i64) >= 0);
                assert_eq!(st.flags, RFlags::result(result, cf, overflow));
                assert_eq!(st.flags.eval_cond(Cond::G).is_some(), n == 1);
            }
        }
    }

    #[test]
    fn live_results_survive_division_calls_and_aliased_stack_accesses() {
        // Use pointers for all widths so the same entry signature is valid on
        // all three ABIs. Leave poisoned padding after every narrow output.
        let module = Module::default();
        for width in [1, 8, 16, 32, 64, 128, 160, 256] {
            let ty = IrType::Int(width);
            let mut f =
                Function::new("arithmetic".into(), vec![IrType::Ptr; 3], None, Linkage::Public);
            let entry = f.create_block("entry");
            let [pa, pb, out] = std::array::from_fn(|i| {
                let v = f.push_value_inst(entry, IrType::Ptr, Op::Param(i)).1;
                f.param_values.push(v);
                v
            });
            let a = f.push_value_inst(entry, ty, Op::Load { ptr: pa, align: 1 }).1;
            let b = f.push_value_inst(entry, ty, Op::Load { ptr: pb, align: 1 }).1;
            let ops = [
                Op::Iadd(a, b),
                Op::Isub(a, b),
                Op::Imul(a, b),
                Op::UaddSat(a, b),
                Op::Udiv(a, b),
                Op::Urem(a, b),
                Op::Sdiv(a, b),
                Op::Srem(a, b),
            ];
            f.stack_slots.push(StackSlotData {
                name: "value".into(),
                ty,
                byte_size: ty.byte_size(),
                align: ty.alloc_align(),
            });
            // Keep all results live across the calls used for wide division.
            // Read the slot through its address so forwarding cannot hide a
            // wrong stack offset or a clobbered limb.
            let slot = StackSlotId(0);
            let ptr = f.push_value_inst(entry, IrType::Ptr, Op::StackAddr(slot)).1;
            let results = ops.clone().map(|op| f.push_value_inst(entry, ty, op).1);
            for (i, value) in results.into_iter().enumerate() {
                f.push_void_inst(entry, Op::StackStore(slot, value));
                let val = f.push_value_inst(entry, ty, Op::Load { ptr, align: 1 }).1;
                let index = f.push_value_inst(entry, IrType::Int(64), Op::Const(U256::from(i))).1;
                let ptr =
                    f.push_value_inst(entry, IrType::Ptr, Op::Gep { ptr: out, index, scale: 32 }).1;
                f.push_void_inst(entry, Op::Store { ptr, val, align: 1 });
            }
            f.push_void_inst(entry, Op::Ret(None));
            let x64 = compile_for(Target::X64SysV, &module, &f).unwrap();
            assert!(!x64.is_empty());
            #[cfg(all(unix, target_arch = "x86_64"))]
            let executable = JitAllocation::new(&x64, x64.len()).unwrap();
            let images = [Target::A64Linux, Target::A64Darwin]
                .map(|target| (target, compile_for(target, &module, &f).unwrap()));
            let max = width_mask(width);
            let min = U256::from(1) << (width - 1) as usize;
            let mixed = U256::from_limbs([0x5456_789a_fedc_ba99, 9, 0xaaaa_aaaa, u64::MAX]);
            for (x, y) in [
                (max, U256::ZERO),
                (U256::ZERO, U256::ZERO),
                (min, max),
                (max, U256::from(1)),
                (mixed, U256::from(3)),
                (mixed, min),
                (min, mixed),
            ] {
                let args = [Bv::new(width, x), Bv::new(width, y)];
                let [lhs, rhs] = args.map(|v| v.value.to_le_bytes::<32>());
                let mut expected = vec![0xa5; ops.len() * 32];
                for (op, chunk) in ops.iter().zip(expected.as_chunks_mut::<32>().0) {
                    let value = eval_ir_op(op, ty, &args).unwrap().value.to_le_bytes::<32>();
                    if args[1].value.is_zero()
                        && matches!(op, Op::Udiv(..) | Op::Urem(..) | Op::Sdiv(..) | Op::Srem(..))
                    {
                        assert_eq!(value, [0; 32]);
                    }
                    let n = ty.byte_size() as usize;
                    chunk[..n].copy_from_slice(&value[..n]);
                }
                #[cfg(all(unix, target_arch = "x86_64"))]
                {
                    // SAFETY: the live mapping takes three pointers to disjoint
                    // buffers large enough for all of the above loads/stores.
                    let native: unsafe extern "C" fn(*const u8, *const u8, *mut u8) =
                        unsafe { std::mem::transmute(executable.addr()) };
                    let mut actual = vec![0xa5; expected.len()];
                    unsafe { native(lhs.as_ptr(), rhs.as_ptr(), actual.as_mut_ptr()) };
                    assert_eq!(actual, expected, "x64 i{width} {args:?}");
                }
                for (target, code) in &images {
                    let mut state = Arm64State { pc: 0x10000, sp: 0x200000, ..Default::default() };
                    state.x[..3].copy_from_slice(&[0x1000, 0x2000, 0x3000]);
                    for (addr, bytes) in [(0x1000, lhs), (0x2000, rhs)] {
                        for (i, byte) in bytes.into_iter().enumerate() {
                            state.mem.insert(addr + i as u64, byte);
                        }
                    }
                    for i in 0..expected.len() {
                        state.mem.insert(0x3000 + i as u64, 0xa5);
                    }
                    let end = execute_a64_image(code, code.len(), state, 10_000).unwrap();
                    let actual: Vec<_> =
                        (0..expected.len()).map(|i| end.mem[&(0x3000 + i as u64)]).collect();
                    assert_eq!(actual, expected, "{target:?} i{width} {args:?}");
                    assert_eq!(end.sp, 0x200000);
                }
            }
        }
    }
}
