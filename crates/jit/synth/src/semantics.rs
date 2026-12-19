//! Executable denotational semantics for the SSA IR and target x86-64 ISA.
//!
//! Inspired by JitSynth (CAV 2020) and Chris Fallin's VeriISLE / Crocus (ASPLOS 2024, WAW 2025):
//! every IR operator and every x86-64 machine instruction has an exact bitvector denotation,
//! allowing algebraic rewrite rules (aegraph) and instruction-selection mini-compilers (ISLE)
//! to be mechanically verified for semantic equivalence under a state refinement relation.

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
    debug_assert_eq!(a.width, b.width);
    let sa = a.sign_bit();
    let sb = b.sign_bit();
    if sa != sb { sa } else { a.value < b.value }
}

/// Evaluates an integer comparison condition on two canonical bitvectors.
pub fn eval_icmp(cc: IntCC, a: Bv, b: Bv) -> bool {
    debug_assert_eq!(a.width, b.width);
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
    if b.value.is_zero() {
        return None;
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
    if b.value.is_zero() {
        return None;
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
/// Returns `Some(result)` for every pure arithmetic/bitwise/comparison/cast op.
pub fn eval_ir_op(op: &Op, out_ty: IrType, args: &[Bv]) -> Option<Bv> {
    let w = out_ty.bit_width();
    match op {
        Op::Const(c) => Some(Bv::new(w, *c)),
        Op::Iadd(..) => Some(Bv::new(w, args[0].value.wrapping_add(args[1].value))),
        Op::Isub(..) => Some(Bv::new(w, args[0].value.wrapping_sub(args[1].value))),
        Op::Imul(..) => Some(Bv::new(w, args[0].value.wrapping_mul(args[1].value))),
        Op::Udiv(..) => {
            if args[1].value.is_zero() {
                None
            } else {
                Some(Bv::new(w, args[0].value / args[1].value))
            }
        }
        Op::Urem(..) => {
            if args[1].value.is_zero() {
                None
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

/// x86-64 architectural flags subset modeled by the target denotational semantics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RFlags {
    /// Carry flag.
    pub cf: bool,
    /// Zero flag.
    pub zf: bool,
    /// Sign flag.
    pub sf: bool,
    /// Overflow flag.
    pub of: bool,
}

impl RFlags {
    /// Evaluates an x86-64 condition code against `self`.
    #[inline]
    pub const fn eval_cond(self, cond: Cond) -> bool {
        match cond {
            Cond::E => self.zf,
            Cond::Ne => !self.zf,
            Cond::B => self.cf,
            Cond::Ae => !self.cf,
            Cond::Be => self.cf || self.zf,
            Cond::A => !self.cf && !self.zf,
            Cond::L => self.sf != self.of,
            Cond::Ge => self.sf == self.of,
            Cond::Le => self.zf || (self.sf != self.of),
            Cond::G => !self.zf && (self.sf == self.of),
        }
    }

    const fn set_add64(&mut self, a: u64, b: u64, carry_in: bool) -> u64 {
        let (s1, c1) = a.overflowing_add(b);
        let (res, c2) = s1.overflowing_add(carry_in as u64);
        let cf = c1 || c2;
        let sa = (a as i64) < 0;
        let sb = (b as i64) < 0;
        let sr = (res as i64) < 0;
        let of = (sa == sb) && (sa != sr);
        self.cf = cf;
        self.zf = res == 0;
        self.sf = sr;
        self.of = of;
        res
    }

    const fn set_sub64(&mut self, a: u64, b: u64, borrow_in: bool) -> u64 {
        let (d1, c1) = a.overflowing_sub(b);
        let (res, c2) = d1.overflowing_sub(borrow_in as u64);
        let cf = c1 || c2;
        let sa = (a as i64) < 0;
        let sb = (b as i64) < 0;
        let sr = (res as i64) < 0;
        let of = (sa != sb) && (sa != sr);
        self.cf = cf;
        self.zf = res == 0;
        self.sf = sr;
        self.of = of;
        res
    }

    const fn set_logic64(&mut self, res: u64) {
        self.cf = false;
        self.of = false;
        self.zf = res == 0;
        self.sf = (res as i64) < 0;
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
        let limbs = bv.limbs();
        for (i, &r) in regs.iter().enumerate() {
            self.set(r, limbs[i]);
        }
    }

    /// Reads a multi-limb bitvector from a slice of registers under the refinement relation.
    pub fn read_bv(&self, regs: &[Reg], width: u32) -> Bv {
        let mut limbs = [0u64; 4];
        for (i, &r) in regs.iter().enumerate().take(4) {
            limbs[i] = self.get(r);
        }
        Bv::new(width, U256::from_limbs(limbs))
    }
}

/// Executable denotational semantics of a single x86-64 `MachInst`.
///
/// Returns `true` if the instruction was executed, `false` for control-flow/memory
/// instructions outside the pure straight-line verifier subset.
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
        MachInst::AdcRR { dst, src } => {
            let r = st.flags.set_add64(st.get(dst), st.get(src), st.flags.cf);
            st.set(dst, r);
        }
        MachInst::AdcRI { dst, imm } => {
            let r = st.flags.set_add64(st.get(dst), imm as i64 as u64, st.flags.cf);
            st.set(dst, r);
        }
        MachInst::SubRR { dst, src } => {
            let r = st.flags.set_sub64(st.get(dst), st.get(src), false);
            st.set(dst, r);
        }
        MachInst::SubRI { dst, imm } => {
            let r = st.flags.set_sub64(st.get(dst), imm as i64 as u64, false);
            st.set(dst, r);
        }
        MachInst::SbbRR { dst, src } => {
            let r = st.flags.set_sub64(st.get(dst), st.get(src), st.flags.cf);
            st.set(dst, r);
        }
        MachInst::SbbRI { dst, imm } => {
            let r = st.flags.set_sub64(st.get(dst), imm as i64 as u64, st.flags.cf);
            st.set(dst, r);
        }
        MachInst::ImulRR { dst, src } => {
            let r = st.get(dst).wrapping_mul(st.get(src));
            st.set(dst, r);
        }
        MachInst::MulR { src } => {
            let a = st.get(Reg::Phys(PReg::Rax)) as u128;
            let b = st.get(src) as u128;
            let prod = a * b;
            st.set(Reg::Phys(PReg::Rax), prod as u64);
            st.set(Reg::Phys(PReg::Rdx), (prod >> 64) as u64);
            let hi_nz = (prod >> 64) != 0;
            st.flags.cf = hi_nz;
            st.flags.of = hi_nz;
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
        MachInst::ShlRI { dst, imm } => {
            let c = (imm & 63) as u32;
            let r = st.get(dst).wrapping_shl(c);
            if c != 0 {
                st.flags.zf = r == 0;
                st.flags.sf = (r as i64) < 0;
            }
            st.set(dst, r);
        }
        MachInst::ShrRI { dst, imm } => {
            let c = (imm & 63) as u32;
            let r = st.get(dst).wrapping_shr(c);
            if c != 0 {
                st.flags.zf = r == 0;
                st.flags.sf = (r as i64) < 0;
            }
            st.set(dst, r);
        }
        MachInst::SarRI { dst, imm } => {
            let c = (imm & 63) as u32;
            let r = ((st.get(dst) as i64).wrapping_shr(c)) as u64;
            if c != 0 {
                st.flags.zf = r == 0;
                st.flags.sf = (r as i64) < 0;
            }
            st.set(dst, r);
        }
        MachInst::ShlCl { dst } => {
            let c = (st.get(Reg::Phys(PReg::Rcx)) & 63) as u32;
            let r = st.get(dst).wrapping_shl(c);
            st.set(dst, r);
        }
        MachInst::ShrCl { dst } => {
            let c = (st.get(Reg::Phys(PReg::Rcx)) & 63) as u32;
            let r = st.get(dst).wrapping_shr(c);
            st.set(dst, r);
        }
        MachInst::SarCl { dst } => {
            let c = (st.get(Reg::Phys(PReg::Rcx)) & 63) as u32;
            let r = ((st.get(dst) as i64).wrapping_shr(c)) as u64;
            st.set(dst, r);
        }
        MachInst::ShldRI { dst, src, imm } => {
            let c = (imm & 63) as u32;
            if c != 0 {
                let d = st.get(dst);
                let s = st.get(src);
                st.set(dst, (d << c) | (s >> (64 - c)));
            }
        }
        MachInst::ShrdRI { dst, src, imm } => {
            let c = (imm & 63) as u32;
            if c != 0 {
                let d = st.get(dst);
                let s = st.get(src);
                st.set(dst, (d >> c) | (s << (64 - c)));
            }
        }
        MachInst::ShldCl { dst, src } => {
            let c = (st.get(Reg::Phys(PReg::Rcx)) & 63) as u32;
            if c != 0 {
                let d = st.get(dst);
                let s = st.get(src);
                st.set(dst, (d << c) | (s >> (64 - c)));
            }
        }
        MachInst::ShrdCl { dst, src } => {
            let c = (st.get(Reg::Phys(PReg::Rcx)) & 63) as u32;
            if c != 0 {
                let d = st.get(dst);
                let s = st.get(src);
                st.set(dst, (d >> c) | (s << (64 - c)));
            }
        }
        MachInst::Bswap64 { dst } => {
            st.set(dst, st.get(dst).swap_bytes());
        }
        MachInst::Bswap32 { dst } => {
            st.set(dst, (st.get(dst) as u32).swap_bytes() as u64);
        }
        MachInst::Popcnt64 { dst, src } => {
            let c = st.get(src).count_ones() as u64;
            st.flags.zf = st.get(src) == 0;
            st.set(dst, c);
        }
        MachInst::Bsr64 { dst, src } => {
            let v = st.get(src);
            if v == 0 {
                st.flags.zf = true;
            } else {
                st.flags.zf = false;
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
            let b = st.flags.eval_cond(cond) as u64;
            // Our Setcc always zero-extends (emits xor/movzx or setcc + movzx).
            st.set(dst, b);
        }
        MachInst::Cmovcc { cond, dst, src } => {
            if st.flags.eval_cond(cond) {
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
