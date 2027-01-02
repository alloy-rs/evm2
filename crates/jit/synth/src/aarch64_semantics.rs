//! Operational semantics of the emitted A64 subset. Decoding works on architectural
//! instruction fields, independently of machine IR and encoder. The sparse byte memory
//! is little-endian, with unmapped bytes initially zero; no host memory is dereferenced.

use crate::aarch64_isle::{div_result, divide};
use std::collections::HashMap;

/// Architectural condition flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Nzcv {
    /// Negative.
    pub n: bool,
    /// Zero.
    pub z: bool,
    /// Carry (no borrow following subtraction).
    pub c: bool,
    /// Signed overflow.
    pub v: bool,
}

impl Nzcv {
    /// Evaluate the four-bit condition field, including AL and NV.
    pub fn holds(self, cond: u8) -> bool {
        let base = match (cond >> 1) & 7 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => !self.z && self.n == self.v,
            _ => true,
        };
        if cond & 1 != 0 && cond != 15 { !base } else { base }
    }
}

/// AddWithCarry, with a 65-bit intermediate and the architectural overflow rule.
pub fn add_with_carry(a: u64, b: u64, carry: bool) -> (u64, Nzcv) {
    add(a, b, carry, false)
}

fn add(a: u64, b: u64, carry: bool, w: bool) -> (u64, Nzcv) {
    let bits = if w { 32 } else { 64 };
    let mask = if w { u64::from(u32::MAX) } else { u64::MAX };
    let sign = 1u64 << (bits - 1);
    let sum = u128::from(a & mask) + u128::from(b & mask) + u128::from(carry);
    let r = sum as u64 & mask;
    (
        r,
        Nzcv {
            n: r & sign != 0,
            z: r == 0,
            c: sum >> bits != 0,
            v: ((a ^ r) & (b ^ r) & sign) != 0,
        },
    )
}

/// Integer and memory state before or after a step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Arm64State {
    /// X0..X30.
    pub x: [u64; 31],
    /// Stack pointer (not XZR).
    pub sp: u64,
    /// Address of the instruction to fetch.
    pub pc: u64,
    /// Flags.
    pub nzcv: Nzcv,
    /// Sparse memory.
    pub mem: HashMap<u64, u8>,
}

impl Arm64State {
    /// Read Xn or XZR.
    pub fn read_x(&self, n: u8) -> u64 {
        self.x.get(usize::from(n)).copied().unwrap_or(0)
    }

    /// Write Xn, discarding writes to XZR.
    pub fn write_x(&mut self, n: u8, v: u64) {
        if let Some(r) = self.x.get_mut(usize::from(n)) {
            *r = v;
        }
    }

    /// Write Wn, clearing bits 63..32.
    pub fn write_w(&mut self, n: u8, v: u32) {
        self.write_x(n, u64::from(v));
    }

    fn base(&self, n: u8) -> u64 {
        if n == 31 { self.sp } else { self.read_x(n) }
    }

    /// Read up to eight bytes in little-endian order.
    pub fn load(&self, addr: u64, size: u8) -> u64 {
        let mut v = 0;
        for i in 0..size.min(8) {
            v |=
                u64::from(*self.mem.get(&addr.wrapping_add(u64::from(i))).unwrap_or(&0)) << (8 * i);
        }
        v
    }

    /// Store the low bytes in little-endian order.
    pub fn store(&mut self, addr: u64, size: u8, v: u64) {
        for i in 0..size.min(8) {
            self.mem.insert(addr.wrapping_add(u64::from(i)), (v >> (8 * i)) as u8);
        }
    }
}

/// Instruction classes from the architectural encoding space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodedA64 {
    /// ADD/SUB, including immediate and extended register forms: (subtract, flags, carry-in, SP
    /// operand, immediate).
    Arithmetic(bool, bool, bool, bool, Option<u64>),
    /// AND, ORR, EOR, ANDS (opcode, invert second input).
    Logical(u8, bool),
    /// Logical immediate with a 64-bit element.
    LogicalImm(u8, u64),
    /// MOVZ/MOVK (keep old halfwords, immediate, position).
    Move(bool, u64, u8),
    /// Multiply-add/subtract.
    Multiply(bool),
    /// Unsigned multiply high.
    High,
    /// Divide (signed).
    Divide(bool),
    /// Variable shift: 0 left, 1 logical right, 2 arithmetic right.
    Variable(u8),
    /// Immediate shift (kind, distance).
    Shift(u8, u8),
    /// Extract from concatenated registers.
    Extract(u8),
    /// Leading zero count.
    Clz,
    /// Byte reversal.
    Reverse,
    /// Conditional select, optionally incrementing the false source.
    Select(u8, bool),
    /// Load/store (load, size in bytes, byte displacement).
    Memory(bool, u8, i64),
    /// Load sign-extended word with an X register index scaled by four.
    SignedWord,
    /// Save or restore the FP/LR pair with SP writeback.
    Frame(bool),
    /// Address of PC-relative datum.
    Address(i64),
    /// Relative branch and optional condition.
    Branch(i64, Option<u8>),
    /// Register branch with link.
    Call,
    /// Register branch without link.
    Jump,
    /// Register return.
    Return,
    /// No operation.
    Nop,
    /// Breakpoint.
    Break,
}

fn signed(v: u32, bits: u8) -> i64 {
    ((v << (32 - bits)) as i32 >> (32 - bits)) as i64
}

/// Decode a word. Reject reserved fields and unsupported addressing or shift forms.
pub fn decode_a64(word: u32) -> Result<DecodedA64, String> {
    let bad = || format!("unsupported A64 word {word:#010x}");
    let x = word >> 31 != 0;
    let sf = word & 0x7fffffff;
    let op = match word {
        0xa9bf7bfd => DecodedA64::Frame(false),
        0xa8c17bfd => DecodedA64::Frame(true),
        0xd503201f => DecodedA64::Nop,
        _ if word & 0xffe0001f == 0xd4200000 => DecodedA64::Break,
        _ if word & 0xfffffc1f == 0xd65f0000 => DecodedA64::Return,
        _ if word & 0xfffffc1f == 0xd61f0000 => DecodedA64::Jump,
        _ if word & 0xfffffc1f == 0xd63f0000 => DecodedA64::Call,
        _ if word & 0xfc000000 == 0x14000000 => DecodedA64::Branch(signed(word, 26) * 4, None),
        _ if word & 0xff000010 == 0x54000000 => {
            DecodedA64::Branch(signed(word >> 5, 19) * 4, Some((word & 15) as u8))
        }
        _ if word & 0x9f000000 == 0x10000000 => {
            DecodedA64::Address(signed(((word >> 3) & 0x1ffffc) | ((word >> 29) & 3), 21))
        }
        _ if word & 0xffe0fc00 == 0xb8a07800 => DecodedA64::SignedWord,
        _ if word & 0x3f800000 == 0x39000000 || word & 0x3f800c00 == 0x38000000 => {
            let size = 1u8 << (word >> 30);
            let disp = if word & (1 << 24) != 0 {
                i64::from((word >> 10) & 4095) * i64::from(size)
            } else {
                signed(word >> 12, 9)
            };
            DecodedA64::Memory(word & (1 << 22) != 0, size, disp)
        }
        _ if sf & 0x5f800000 == 0x52800000 => {
            let k = ((word >> 21) & 3) as u8 * 16;
            if !x && k >= 32 {
                return Err(bad());
            }
            DecodedA64::Move(word & (1 << 29) != 0, u64::from((word >> 5) & 65535), k)
        }
        _ if sf & 0x1f800000 == 0x11000000 => {
            let imm = u64::from((word >> 10) & 4095) << ((word >> 22 & 1) * 12);
            DecodedA64::Arithmetic(
                word & (1 << 30) != 0,
                word & (1 << 29) != 0,
                false,
                true,
                Some(imm),
            )
        }
        _ if sf & 0x1fe0fc00 == 0x0b000000
            || sf & 0x1fe0fc00 == 0x1a000000
            || (x && sf & 0x1fe0fc00 == 0x0b206000) =>
        {
            DecodedA64::Arithmetic(
                word & (1 << 30) != 0,
                word & (1 << 29) != 0,
                word & (1 << 28) != 0,
                word & (1 << 21) != 0,
                None,
            )
        }
        _ if word & 0x9fc00000 == 0x92400000 => {
            let ones = ((word >> 10) & 63) + 1;
            if ones == 64 {
                return Err(bad());
            }
            let mask = ((1u64 << ones) - 1).rotate_right((word >> 16) & 63);
            DecodedA64::LogicalImm(((word >> 29) & 3) as u8, mask)
        }
        _ if sf & 0x1fc0fc00 == 0x0a000000 => {
            DecodedA64::Logical(((word >> 29) & 3) as u8, word & (1 << 21) != 0)
        }
        _ if sf & 0x7fe00800 == 0x1a800000 => {
            DecodedA64::Select(((word >> 12) & 15) as u8, word & 1024 != 0)
        }
        _ if sf & 0x7fe00000 == 0x1b000000 => DecodedA64::Multiply(word & 0x8000 != 0),
        _ if word & 0xffe0fc00 == 0x9bc07c00 => DecodedA64::High,
        _ if sf & 0x7fe0f800 == 0x1ac00800 => DecodedA64::Divide(word & 1024 != 0),
        _ if matches!(sf & 0x7fe0fc00, 0x1ac02000 | 0x1ac02400 | 0x1ac02800) => {
            DecodedA64::Variable(((word >> 10) & 3) as u8)
        }
        _ if sf & 0x7ffffc00 == 0x5ac01000 => DecodedA64::Clz,
        _ if matches!(word & 0xfffffc00, 0xdac00c00 | 0x5ac00800) => DecodedA64::Reverse,
        _ if word & 0xffe00000 == 0x93c00000 => DecodedA64::Extract(((word >> 10) & 63) as u8),
        _ if matches!(word & 0xffc00000, 0xd3400000 | 0x93400000) => {
            let r = ((word >> 16) & 63) as u8;
            let s = ((word >> 10) & 63) as u8;
            let unsigned = word & (1 << 30) != 0;
            if s == 63 {
                DecodedA64::Shift(if unsigned { 1 } else { 2 }, r)
            } else if unsigned && s + 1 == r {
                DecodedA64::Shift(0, 64 - r)
            } else {
                return Err(bad());
            }
        }
        _ => return Err(bad()),
    };
    Ok(op)
}

/// A step either advances, transfers control, or traps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepResult {
    /// Ordinary instruction or branch.
    Continue,
    /// BLR with the target address. X30 contains the continuation.
    Call(u64),
    /// RET; PC contains its target.
    Return,
    /// Invalid instruction or breakpoint.
    Trap(String),
}

fn shift(v: u64, k: u8, kind: u8, w: bool) -> u64 {
    let k = k & if w { 31 } else { 63 };
    match kind {
        0 => v << k,
        1 => v >> k,
        _ if w => ((v as i32) >> k) as u64,
        _ => ((v as i64) >> k) as u64,
    }
}

/// Execute one instruction (including PC update). BLR never calls arbitrary host code.
pub fn step_a64(word: u32, state: &mut Arm64State) -> StepResult {
    let op = match decode_a64(word) {
        Ok(op) => op,
        Err(e) => return StepResult::Trap(e),
    };
    let pc = state.pc;
    let rd = (word & 31) as u8;
    let rn = ((word >> 5) & 31) as u8;
    let rm = ((word >> 16) & 31) as u8;
    let ra = ((word >> 10) & 31) as u8;
    let w = word >> 31 == 0;
    let mask = if w { u64::from(u32::MAX) } else { u64::MAX };
    let a = state.read_x(rn) & mask;
    let b = state.read_x(rm) & mask;
    let mut next = pc.wrapping_add(4);
    let mut result = StepResult::Continue;
    let mut write = None;
    match op {
        DecodedA64::Arithmetic(sub, set, carry, sp, imm) => {
            let left = if sp { state.base(rn) } else { a };
            let right = imm.unwrap_or(b);
            let (r, flags) = add(
                left,
                if sub { !right } else { right },
                if carry { state.nzcv.c } else { sub },
                w,
            );
            if set {
                state.nzcv = flags;
            }
            if sp && !set && rd == 31 {
                state.sp = r;
            } else {
                write = Some(r);
            }
        }
        DecodedA64::Logical(kind, _) | DecodedA64::LogicalImm(kind, _) => {
            let b = match op {
                DecodedA64::LogicalImm(_, imm) => imm,
                DecodedA64::Logical(_, true) => !b,
                _ => b,
            };
            let v = match kind {
                1 => a | b,
                2 => a ^ b,
                _ => a & b,
            } & mask;
            if kind == 3 {
                state.nzcv =
                    Nzcv { n: v >> if w { 31 } else { 63 } != 0, z: v == 0, c: false, v: false };
            }
            if matches!(op, DecodedA64::LogicalImm(..)) && rd == 31 && kind != 3 {
                state.sp = v;
            } else {
                write = Some(v);
            }
        }
        DecodedA64::Move(keep, v, k) => {
            let old = if keep { state.read_x(rd) & !(65535u64 << k) } else { 0 };
            write = Some(old | (v << k));
        }
        DecodedA64::Multiply(sub) => {
            let c = state.read_x(ra);
            let p = a.wrapping_mul(b);
            write = Some(if sub { c.wrapping_sub(p) } else { c.wrapping_add(p) });
        }
        DecodedA64::High => write = Some(((u128::from(a) * u128::from(b)) >> 64) as u64),
        DecodedA64::Divide(signed) => {
            write = Some(if b == 0 {
                0
            } else if !signed {
                a / b
            } else if w {
                (a as i32).wrapping_div(b as i32) as u64
            } else {
                (a as i64).wrapping_div(b as i64) as u64
            })
        }
        DecodedA64::Variable(kind) => write = Some(shift(a, b as u8, kind, w)),
        DecodedA64::Shift(kind, k) => write = Some(shift(a, k, kind, w)),
        DecodedA64::Extract(k) => {
            write = Some((((u128::from(a) << 64) | u128::from(b)) >> k) as u64)
        }
        DecodedA64::Clz => {
            write = Some(u64::from(if w { (a as u32).leading_zeros() } else { a.leading_zeros() }))
        }
        DecodedA64::Reverse => {
            write = Some(if w { u64::from((a as u32).swap_bytes()) } else { a.swap_bytes() })
        }
        DecodedA64::Select(c, inc) => {
            write = Some(if state.nzcv.holds(c) { a } else { b.wrapping_add(u64::from(inc)) })
        }
        DecodedA64::Memory(load, size, disp) => {
            let addr = state.base(rn).wrapping_add_signed(disp);
            if load {
                state.write_x(rd, state.load(addr, size));
            } else {
                state.store(addr, size, state.read_x(rd));
            }
        }
        DecodedA64::SignedWord => {
            let addr = state.base(rn).wrapping_add(state.read_x(rm).wrapping_mul(4));
            state.write_x(rd, state.load(addr, 4) as i32 as u64);
        }
        DecodedA64::Frame(restore) => {
            if restore {
                state.x[29] = state.load(state.sp, 8);
                state.x[30] = state.load(state.sp.wrapping_add(8), 8);
                state.sp = state.sp.wrapping_add(16);
            } else {
                state.sp = state.sp.wrapping_sub(16);
                state.store(state.sp, 8, state.x[29]);
                state.store(state.sp.wrapping_add(8), 8, state.x[30]);
            }
        }
        DecodedA64::Address(off) => state.write_x(rd, pc.wrapping_add_signed(off)),
        DecodedA64::Branch(off, c) => {
            if c.is_none_or(|cond| state.nzcv.holds(cond)) {
                next = pc.wrapping_add_signed(off);
            }
        }
        DecodedA64::Call => {
            let target = state.read_x(rn);
            state.x[30] = next;
            next = target;
            result = StepResult::Call(target);
        }
        DecodedA64::Jump => next = state.read_x(rn),
        DecodedA64::Return => {
            next = state.read_x(rn);
            result = StepResult::Return;
        }
        DecodedA64::Nop => {}
        DecodedA64::Break => return StepResult::Trap(format!("BRK at {pc:#x}")),
    }
    if let Some(v) = write {
        state.write_x(rd, v & mask);
    }
    state.pc = next;
    result
}

/// Run an image at the initial PC until RET. Fuel bounds execution and modeled memory copies.
pub fn execute_a64_image(
    bytes: &[u8],
    code_size: usize,
    init: Arm64State,
    fuel: usize,
) -> Result<Arm64State, String> {
    execute_a64_image_with(bytes, code_size, init, fuel, |target, _| {
        Err(format!("unmodeled BLR target {target:#x}"))
    })
}

/// Like [`execute_a64_image`], with an explicit model for imported functions. The callback
/// reads ABI arguments and writes results; the executor resumes at the saved continuation.
pub fn execute_a64_image_with(
    bytes: &[u8],
    code_size: usize,
    mut state: Arm64State,
    mut fuel: usize,
    mut external: impl FnMut(u64, &mut Arm64State) -> Result<(), String>,
) -> Result<Arm64State, String> {
    let base = state.pc;
    if code_size > bytes.len()
        || !code_size.is_multiple_of(4)
        || !base.is_multiple_of(4)
        || base.checked_add(bytes.len() as u64).is_none()
    {
        return Err("invalid A64 image".into());
    }
    for (i, &byte) in bytes.iter().enumerate() {
        state.mem.insert(base + i as u64, byte);
    }
    while fuel > 0 {
        fuel -= 1;
        let offset = state.pc.wrapping_sub(base);
        if offset >= code_size as u64 || !offset.is_multiple_of(4) {
            return Err(format!("PC outside A64 code: {:#x}", state.pc));
        }
        let word = state.load(state.pc, 4) as u32;
        match step_a64(word, &mut state) {
            StepResult::Return => return Ok(state),
            StepResult::Trap(e) => return Err(e),
            StepResult::Continue => {}
            StepResult::Call(target) => {
                let resume = state.x[30];
                if target == divide as *const () as usize as u64 {
                    let p = state.x[0];
                    let limbs = |off: u64| {
                        std::array::from_fn(|j| state.load(p.wrapping_add(off + 8 * j as u64), 8))
                    };
                    let words = div_result(limbs(0), limbs(32), state.x[1]);
                    for (i, r) in words.into_iter().enumerate() {
                        state.store(p.wrapping_add(64 + 8 * i as u64), 8, r);
                    }
                } else if target == libc::memcpy as *const () as usize as u64 {
                    let len = usize::try_from(state.x[2]).map_err(|_| "memcpy length overflow")?;
                    fuel = fuel.checked_sub(len).ok_or("A64 fuel exhausted in memcpy")?;
                    for i in 0..len as u64 {
                        let byte = state.load(state.x[1].wrapping_add(i), 1);
                        state.store(state.x[0].wrapping_add(i), 1, byte);
                    }
                } else {
                    external(target, &mut state)?;
                }
                state.pc = resume;
            }
        }
    }
    Err("A64 fuel exhausted".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        aarch64_emit::{A64EmittedCode, compile_aarch64},
        ir::{
            BlockId, FuncDecl, Function,
            IrType::{self, Int, Ptr},
            Module, Op, StackSlotData, StackSlotId, ValueId,
        },
        semantics::{Bv, eval_ir_op, width_mask},
    };
    use evm2_jit_backend::{CallConv, IntCC, Linkage};
    use ruint::aliases::U256;

    fn function(types: &[IrType], ret: IrType) -> (Function, BlockId, Vec<ValueId>) {
        let mut f = Function::new("test".into(), types.to_vec(), Some(ret), Linkage::Public);
        let entry = f.create_block("entry");
        for (i, &ty) in types.iter().enumerate() {
            let v = f.push_value_inst(entry, ty, Op::Param(i)).1;
            f.param_values.push(v);
        }
        let params = f.param_values.clone();
        (f, entry, params)
    }

    fn initial() -> Arm64State {
        let mut state = Arm64State { pc: 0x10000, sp: 0x100010, ..Arm64State::default() };
        state.x[8] = 0x6000;
        for i in 18..31 {
            state.x[i] = 0xdead0000 + i as u64;
        }
        state
    }

    fn run(code: &A64EmittedCode, state: Arm64State) -> Arm64State {
        let saved = state.x;
        let sp = state.sp;
        let s = execute_a64_image(&code.bytes, code.code_size, state, 100000).unwrap();
        assert_eq!(s.x[18..], saved[18..]);
        assert_eq!(s.sp, sp);
        s
    }

    fn put(s: &mut Arm64State, i: usize, a: Bv) {
        if a.width > 128 {
            let p = 0x5000 + 64 * i as u64;
            s.x[i] = p;
            for (j, v) in a.limbs().into_iter().enumerate() {
                s.store(p + j as u64 * 8, 8, v);
            }
        } else if a.width == 128 {
            s.x[i * 2..i * 2 + 2].copy_from_slice(&a.limbs()[..2]);
        } else {
            s.x[i] = a.limbs()[0] | !width_mask(a.width).as_limbs()[0];
        }
    }

    fn get(s: &Arm64State, w: u32) -> Bv {
        let mut words = [0; 4];
        for (i, r) in words.iter_mut().take(w.div_ceil(64) as usize).enumerate() {
            *r = if w > 128 { s.load(0x6000 + i as u64 * 8, 8) } else { s.x[i] };
        }
        Bv::new(w, U256::from_limbs(words))
    }

    #[test]
    fn emitted_arithmetic_matches_ir() {
        let a = ValueId(0);
        let b = ValueId(1);
        let mut ops = vec![
            Op::Iadd(a, b),
            Op::Isub(a, b),
            Op::Imul(a, b),
            Op::UaddSat(a, b),
            Op::Umin(a, b),
            Op::Umax(a, b),
            Op::Udiv(a, b),
            Op::Sdiv(a, b),
            Op::Urem(a, b),
            Op::Srem(a, b),
            Op::Bitand(a, b),
            Op::Bitor(a, b),
            Op::Bitxor(a, b),
            Op::Bitnot(a),
            Op::Bswap(a),
            Op::Clz(a),
            Op::Popcnt(a),
            Op::Ishl(a, b),
            Op::Sshr(a, b),
            Op::Ushr(a, b),
        ];
        for cc in [
            IntCC::Equal,
            IntCC::NotEqual,
            IntCC::UnsignedLessThan,
            IntCC::UnsignedGreaterThanOrEqual,
            IntCC::UnsignedGreaterThan,
            IntCC::UnsignedLessThanOrEqual,
            IntCC::SignedLessThan,
            IntCC::SignedGreaterThanOrEqual,
            IntCC::SignedGreaterThan,
            IntCC::SignedLessThanOrEqual,
        ] {
            ops.push(Op::Icmp(cc, a, b));
        }
        for w in [1, 8, 16, 32, 64, 128, 160, 256] {
            let max = width_mask(w);
            let min = U256::from(1) << ((w - 1) as usize);
            let mixed = U256::from_limbs([
                0xabcde123456789ab,
                0x1f01020304050600,
                0x8000204080ff00ff,
                0xfee1000000000003,
            ]);
            let cases = [
                (max, max),
                (min, max),
                (max, U256::ZERO),
                (U256::ZERO, U256::ZERO),
                (mixed, min),
                (mixed, !mixed),
                (mixed, mixed),
            ];
            for op in &ops {
                let out = if matches!(op, Op::Icmp(..)) { Int(1) } else { Int(w) };
                let (mut f, entry, _) = function(&[Int(w), Int(w)], out);
                let result = f.push_value_inst(entry, out, op.clone()).1;
                f.push_void_inst(entry, Op::Ret(Some(result)));
                if w == 1 && matches!(op, Op::Bswap(_)) {
                    assert!(compile_aarch64(&Module::default(), &f, false).is_err());
                    continue;
                }
                let (_, code) = compile_aarch64(&Module::default(), &f, false).unwrap();
                for (x, y) in cases.into_iter().chain(
                    [1, 31, 63, 64, 65, 127, 128, 159, 191, 192, 255, 256]
                        .map(|k| (mixed, U256::from(k))),
                ) {
                    let args = [Bv::new(w, x), Bv::new(w, y)];
                    let expected = eval_ir_op(op, out, &args).unwrap_or_else(|| Bv::from_u64(w, 0));
                    let mut state = initial();
                    put(&mut state, 0, args[0]);
                    put(&mut state, 1, args[1]);
                    let s = run(&code, state);
                    assert_eq!(get(&s, out.bit_width()), expected, "{op:?} {args:?}");
                }
            }
        }
    }

    #[test]
    fn loop_parallel_swap_and_probes() {
        let (mut f, e, args) = function(&[Int(64), Int(64), Int(64)], Int(64));
        let body = f.create_block("body");
        let exit = f.create_block("exit");
        f.stack_slots.push(StackSlotData {
            name: String::new(),
            ty: IrType::Array(1, 12345),
            byte_size: 12345,
            align: 32,
        });
        f.push_void_inst(e, Op::Br(body));
        let (ia, a) = f.push_value_inst(body, Int(64), Op::Phi(Vec::new()));
        let (ib, b) = f.push_value_inst(body, Int(64), Op::Phi(Vec::new()));
        let (ic, c) = f.push_value_inst(body, Int(64), Op::Phi(Vec::new()));
        let one = f.push_value_inst(body, Int(64), Op::Const(U256::from(1))).1;
        let next = f.push_value_inst(body, Int(64), Op::Isub(c, one)).1;
        f.insts[ia.0 as usize].op = Op::Phi(vec![(args[0], e), (b, body)]);
        f.insts[ib.0 as usize].op = Op::Phi(vec![(args[1], e), (a, body)]);
        f.insts[ic.0 as usize].op = Op::Phi(vec![(args[2], e), (next, body)]);
        f.push_void_inst(
            body,
            Op::BrIf { cond: next, then_bb: body, else_bb: exit, then_cold: false },
        );
        f.push_void_inst(exit, Op::StackStore(StackSlotId(0), a));
        let load = f.push_value_inst(exit, Int(64), Op::StackLoad(StackSlotId(0))).1;
        f.push_void_inst(exit, Op::Ret(Some(load)));
        let (_, code) = compile_aarch64(&Module::default(), &f, false).unwrap();
        for count in 1..6 {
            let mut s = initial();
            s.x[..3].copy_from_slice(&[11, 22, count]);
            assert_eq!(run(&code, s).x[0], if count % 2 == 0 { 22 } else { 11 });
        }
    }

    #[test]
    fn dense_sparse_and_wide_switch() {
        for (w, keys) in
            [(8, vec![258, 3, 5]), (64, vec![0, 100000, u64::MAX]), (256, vec![1, 4, 8])]
        {
            let (mut f, e, v) = function(&[Int(w)], Int(64));
            let mut targets = Vec::new();
            for (i, k) in keys.into_iter().enumerate() {
                let block = f.create_block("case");
                let r = f.push_value_inst(block, Int(64), Op::Const(U256::from(i + 1))).1;
                f.push_void_inst(block, Op::Ret(Some(r)));
                targets.push((k, block));
            }
            let default_bb = f.create_block("default");
            let r = f.push_value_inst(default_bb, Int(64), Op::Const(U256::ZERO)).1;
            f.push_void_inst(default_bb, Op::Ret(Some(r)));
            f.push_void_inst(e, Op::Switch { index: v[0], default_bb, targets });
            let (_, code) = compile_aarch64(&Module::default(), &f, true).unwrap();
            for (input, want) in match w {
                8 => [(2, 1), (3, 2), (4, 0), (5, 3)],
                64 => [(0, 1), (100000, 2), (u64::MAX, 3), (100001, 0)],
                _ => [(1, 1), (4, 2), (8, 3), (2, 0)],
            } {
                let mut s = initial();
                put(&mut s, 0, Bv::from_u64(w, input));
                assert_eq!(run(&code, s).x[0], want);
            }
            if w == 256 {
                let mut s = initial();
                put(&mut s, 0, Bv::new(w, U256::from_limbs([1, 0, 1, 0])));
                assert_eq!(run(&code, s).x[0], 0);
            }
        }
    }

    #[test]
    fn flags_and_register_views() {
        let mut s = Arm64State::default();
        s.x[0] = u64::MAX;
        s.x[1] = 1;
        assert_eq!(step_a64(0xab010002, &mut s), StepResult::Continue);
        assert!(s.nzcv.z && s.nzcv.c);
        step_a64(0xfa010043, &mut s);
        assert!(!s.nzcv.c);
        assert_eq!(s.x[3], u64::MAX);
        step_a64(0x0b010000, &mut s);
        assert_eq!(s.x[0], 0);
        s.sp = 100;
        step_a64(0xeb01003f, &mut s);
        assert_eq!(s.sp, 100);
        assert!(s.nzcv.c && s.nzcv.z);
        assert_eq!(s.read_x(31), 0);
    }

    #[test]
    fn abi_register_holes_stack_packing_and_narrow_returns() {
        let types = [
            Int(64),
            Int(128),
            Int(64),
            Int(64),
            Int(64),
            Int(64),
            Int(8),
            Int(8),
            Int(16),
            Int(32),
        ];
        for darwin in [false, true] {
            let mut module = Module::default();
            let callee = module.add_decl(FuncDecl {
                name: "external".into(),
                params: types.to_vec(),
                ret: Some(Int(8)),
                address: Some(0x8888),
                linkage: Linkage::Import,
                call_conv: CallConv::Default,
            });
            let (mut f, e, args) = function(&types, Int(64));
            let result =
                f.push_value_inst(e, Int(8), Op::Call { func: callee, args: args.clone() }).1;
            let ext = f.push_value_inst(e, Int(64), Op::Zext(result)).1;
            let sum = f.push_value_inst(e, Int(64), Op::Iadd(ext, args[0])).1;
            f.push_void_inst(e, Op::Ret(Some(sum)));
            let (_, code) = compile_aarch64(&module, &f, darwin).unwrap();
            let mut s = initial();
            s.x[..8].copy_from_slice(if darwin {
                &[1, 2, 3, 4, 5, 6, 7, 8]
            } else {
                &[1, 0, 2, 3, 4, 5, 6, 7]
            });
            let stack = if darwin {
                vec![(0, 1, 9), (2, 2, 10), (4, 4, 11)]
            } else {
                vec![(0, 1, 8), (8, 1, 9), (16, 2, 10), (24, 4, 11)]
            };
            for &(off, size, value) in &stack {
                s.store(s.sp + off, size, value);
            }
            let regs = s.x;
            let out = execute_a64_image_with(&code.bytes, code.code_size, s, 10000, |addr, s| {
                assert_eq!(addr, 0x8888);
                assert_eq!(s.sp % 16, 0);
                for (i, &v) in regs[..8].iter().enumerate() {
                    if darwin || i != 1 {
                        assert_eq!(s.x[i], v);
                    }
                }
                for &(off, size, value) in &stack {
                    assert_eq!(s.load(s.sp + off, size), value);
                }
                s.x[..18].fill(u64::MAX);
                Ok(())
            })
            .unwrap();
            assert_eq!(out.x[0], 256);
        }
    }

    #[test]
    fn signed_gep_and_read_only_data() {
        let mut module = Module::default();
        let data = module.add_data((1..=32).collect(), 16);
        let (mut f, e, params) = function(&[Ptr, Int(8)], Int(160));
        let src = f.push_value_inst(e, Ptr, Op::DataAddr(data)).1;
        let dst =
            f.push_value_inst(e, Ptr, Op::Gep { ptr: params[0], index: params[1], scale: 4 }).1;
        let len = f.push_value_inst(e, Int(64), Op::Const(U256::from(20))).1;
        f.push_void_inst(e, Op::Memcpy { dst, src, len });
        let v = f.push_value_inst(e, Int(160), Op::Load { ptr: dst, align: 1 }).1;
        f.push_void_inst(e, Op::Ret(Some(v)));
        let (_, code) = compile_aarch64(&module, &f, false).unwrap();
        let mut state = initial();
        state.x[0] = 0x4004;
        state.x[1] = 255;
        state.store(0x6000 + 20, 1, 0xff);
        let out = run(&code, state);
        for i in 0..20 {
            assert_eq!(out.load(0x4000 + i, 1), i + 1);
            assert_eq!(out.load(0x6000 + i, 1), i + 1);
        }
        assert_eq!(out.load(0x6000 + 20, 1), 0xff);
    }

    #[test]
    fn wide_constant_shifts_and_sign_extension() {
        for w in [1, 8, 16, 32, 64, 128, 160, 256] {
            for k in [0, 1, 63, 64, 65, 128, 160, 192, 255, 256] {
                let (mut f, e, args) = function(&[Int(w)], Int(256));
                let count = f.push_value_inst(e, Int(256), Op::Const(U256::from(k))).1;
                let op = Op::Sshr(args[0], count);
                let r = f.push_value_inst(e, Int(w), op.clone()).1;
                let result = f.push_value_inst(e, Int(256), Op::Sext(r)).1;
                f.push_void_inst(e, Op::Ret(Some(result)));
                let (_, code) = compile_aarch64(&Module::default(), &f, false).unwrap();
                let mut state = initial();
                let x = Bv::new(
                    w,
                    U256::from_limbs([
                        0xdeadbeefc0ffee81,
                        0x8000010276011000,
                        0x1234567891234567,
                        0x8000000000000003,
                    ]),
                );
                put(&mut state, 0, x);
                let expected =
                    eval_ir_op(&op, Int(w), &[x, Bv::new(256, U256::from(k))]).unwrap().sext(256);
                assert_eq!(get(&run(&code, state), 256), expected, "i{w} >> {k}");
            }
        }
    }
}
