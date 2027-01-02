//! AArch64 machine IR. Operands are X registers unless the opcode selects a W view.
//! Register number 31 never implicitly converts between SP and the zero register.

use crate::ir::{BlockId, DataId, StackSlotId};

/// Architectural integer register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum A64Reg {
    /// X0.
    X0,
    /// X1.
    X1,
    /// X2.
    X2,
    /// X3.
    X3,
    /// X4.
    X4,
    /// X5.
    X5,
    /// X6.
    X6,
    /// X7.
    X7,
    /// X8.
    X8,
    /// X9.
    X9,
    /// X10.
    X10,
    /// X11.
    X11,
    /// X12.
    X12,
    /// X13.
    X13,
    /// X14.
    X14,
    /// X15.
    X15,
    /// X16.
    X16,
    /// X17.
    X17,
    /// X18.
    X18,
    /// X19.
    X19,
    /// X20.
    X20,
    /// X21.
    X21,
    /// X22.
    X22,
    /// X23.
    X23,
    /// X24.
    X24,
    /// X25.
    X25,
    /// X26.
    X26,
    /// X27.
    X27,
    /// X28.
    X28,
    /// X29.
    X29,
    /// X30.
    X30,
    /// Sp.
    Sp,
    /// Xzr.
    Xzr,
}

impl A64Reg {
    /// Integer argument registers.
    pub const ARGS: [Self; 8] =
        [Self::X0, Self::X1, Self::X2, Self::X3, Self::X4, Self::X5, Self::X6, Self::X7];
    /// Integer result registers, low limb first.
    pub const RETURNS: [Self; 2] = [Self::X0, Self::X1];
    /// Call-clobbered cache registers; X8 is the indirect result pointer.
    pub const TEMPS: [Self; 15] = [
        Self::X9,
        Self::X10,
        Self::X11,
        Self::X12,
        Self::X13,
        Self::X14,
        Self::X15,
        Self::X0,
        Self::X1,
        Self::X2,
        Self::X3,
        Self::X4,
        Self::X5,
        Self::X6,
        Self::X7,
    ];
    /// Intra-procedure call scratch registers.
    pub const SCRATCH: [Self; 2] = [Self::X16, Self::X17];
    /// Nonvolatile integer homes.
    pub const CALLEE_SAVED: [Self; 10] = [
        Self::X19,
        Self::X20,
        Self::X21,
        Self::X22,
        Self::X23,
        Self::X24,
        Self::X25,
        Self::X26,
        Self::X27,
        Self::X28,
    ];
    /// Platform, frame, return, stack and zero registers.
    pub const RESERVED: [Self; 5] = [Self::X18, Self::X29, Self::X30, Self::Sp, Self::Xzr];
    /// Instruction bit field. The operand class determines which 31 is legal.
    pub const fn bits(self) -> u32 {
        match self {
            Self::Xzr => 31,
            _ => self as u32,
        }
    }
}

/// A virtual SSA limb or a fixed register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reg {
    /// Dense index into allocator metadata.
    V(usize),
    /// Physical register.
    P(A64Reg),
}

/// Integer condition; discriminants are the architectural encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Cond {
    /// Eq condition.
    Eq,
    /// Ne condition.
    Ne,
    /// Hs condition.
    Hs,
    /// Lo condition.
    Lo,
    /// Mi condition.
    Mi,
    /// Pl condition.
    Pl,
    /// Vs condition.
    Vs,
    /// Vc condition.
    Vc,
    /// Hi condition.
    Hi,
    /// Ls condition.
    Ls,
    /// Ge condition.
    Ge,
    /// Lt condition.
    Lt,
    /// Gt condition.
    Gt,
    /// Le condition.
    Le,
}

/// Access size. Integer loads of less than eight bytes write W and zero the high half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Width {
    /// Byte.
    B1,
    /// Halfword.
    B2,
    /// Word.
    B4,
    /// Doubleword.
    B8,
}

impl Width {
    pub(crate) fn for_bits(bits: u32) -> Result<Self, String> {
        match bits {
            1 | 8 => Ok(Self::B1),
            16 => Ok(Self::B2),
            32 => Ok(Self::B4),
            64 => Ok(Self::B8),
            _ => Err(format!("invalid memory width {bits}")),
        }
    }
}

/// Three-address instructions, with destination first. No implicit flag writes on moves or spills.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum A64Inst {
    /// Materialize a full-width immediate.
    MovImm64(Reg, u64),
    /// Unary operation (destination, source).
    MovRR(Reg, Reg),
    /// Unary operation (destination, source).
    MvnRR(Reg, Reg),
    /// Unary operation (destination, source).
    ClzR(Reg, Reg),
    /// Unary operation (destination, source).
    Rev64R(Reg, Reg),
    /// Unary operation (destination, source).
    Rev32R(Reg, Reg),
    /// Unary operation (destination, source).
    Popcnt64R(Reg, Reg),
    /// Binary operation (destination, left, right).
    AddRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    AddsRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    AdcRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    AdcsRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    SubRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    SubsRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    SbcRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    SbcsRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    MulRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    UmulhRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    UdivRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    SdivRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    AndRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    OrrRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    EorRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    LslRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    LsrRR(Reg, Reg, Reg),
    /// Binary operation (destination, left, right).
    AsrRR(Reg, Reg, Reg),
    /// Immediate operation (destination, source, constant).
    AddRI(Reg, Reg, u64),
    /// Immediate operation (destination, source, constant).
    SubRI(Reg, Reg, u64),
    /// Immediate operation (destination, source, constant).
    AndRI(Reg, Reg, u64),
    /// Immediate operation (destination, source, constant).
    OrrRI(Reg, Reg, u64),
    /// Immediate operation (destination, source, constant).
    EorRI(Reg, Reg, u64),
    /// Immediate shift (destination, source, amount).
    LslRI(Reg, Reg, u8),
    /// Immediate shift (destination, source, amount).
    LsrRI(Reg, Reg, u8),
    /// Immediate shift (destination, source, amount).
    AsrRI(Reg, Reg, u8),
    /// Multiply-subtract: d = c - a * b.
    MsubRRR(Reg, Reg, Reg, Reg),
    /// Extract from the concatenation high:low.
    ExtrRRI(Reg, Reg, Reg, u8),
    /// Set flags from both operands.
    CmpRR(Reg, Reg),
    /// Set flags from both operands.
    TstRR(Reg, Reg),
    /// Compare against a constant.
    CmpRI(Reg, u64),
    /// Choose the first source when the condition holds.
    CselRRR(Reg, Reg, Reg, Cond),
    /// Materialize a condition as zero or one.
    CsetR(Reg, Cond),
    /// Load from base plus signed byte displacement.
    Load(Reg, Reg, i64, Width),
    /// Store value to base plus signed byte displacement.
    Store(Reg, Reg, i64, Width),
    /// Take the address of a local.
    StackSlotAddr(Reg, StackSlotId),
    /// Take a PC-relative constant address.
    DataAddr(Reg, DataId),
    /// Store to an allocator slot.
    Spill(Reg, u32),
    /// Read an allocator slot.
    Reload(Reg, u32),
    /// Block label or unconditional branch.
    B(BlockId),
    /// Block label or unconditional branch.
    Label(BlockId),
    /// Branch when condition holds.
    Bcond(Cond, BlockId),
    /// Indirect branch on a bounds-checked zero-based index.
    JumpTable(Reg, Vec<BlockId>),
    /// Unreachable instruction.
    Brk,
    /// Simultaneous destination/source assignments, including parameter transfers.
    Parallel(Vec<(Reg, Reg)>),
    /// Call with argument and result limbs paired with their ABI registers.
    CallAbs {
        /// Resolved entry point.
        addr: usize,
        /// Arguments in registers (stack arguments are explicit stores).
        args: Vec<(A64Reg, Reg)>,
        /// Return limbs.
        ret: Vec<(A64Reg, Reg)>,
    },
    /// Function return with zero, one or two register results.
    Ret(Vec<Reg>),
}

impl A64Inst {
    /// Visit each register, marking definitions with true. A register may appear in both roles.
    pub(crate) fn regs(&mut self, mut f: impl FnMut(&mut Reg, bool)) {
        match self {
            Self::MovImm64(d, _) => {
                f(d, true);
            }
            Self::MovRR(d, a)
            | Self::MvnRR(d, a)
            | Self::ClzR(d, a)
            | Self::Rev64R(d, a)
            | Self::Rev32R(d, a)
            | Self::Popcnt64R(d, a) => {
                f(d, true);
                f(a, false);
            }
            Self::AddRR(d, a, b)
            | Self::AddsRR(d, a, b)
            | Self::AdcRR(d, a, b)
            | Self::AdcsRR(d, a, b)
            | Self::SubRR(d, a, b)
            | Self::SubsRR(d, a, b)
            | Self::SbcRR(d, a, b)
            | Self::SbcsRR(d, a, b)
            | Self::MulRR(d, a, b)
            | Self::UmulhRR(d, a, b)
            | Self::UdivRR(d, a, b)
            | Self::SdivRR(d, a, b)
            | Self::AndRR(d, a, b)
            | Self::OrrRR(d, a, b)
            | Self::EorRR(d, a, b)
            | Self::LslRR(d, a, b)
            | Self::LsrRR(d, a, b)
            | Self::AsrRR(d, a, b) => {
                f(d, true);
                f(a, false);
                f(b, false);
            }
            Self::AddRI(d, a, _)
            | Self::SubRI(d, a, _)
            | Self::AndRI(d, a, _)
            | Self::OrrRI(d, a, _)
            | Self::EorRI(d, a, _) => {
                f(d, true);
                f(a, false);
            }
            Self::LslRI(d, a, _) | Self::LsrRI(d, a, _) | Self::AsrRI(d, a, _) => {
                f(d, true);
                f(a, false);
            }
            Self::MsubRRR(d, a, b, c) => {
                f(d, true);
                f(a, false);
                f(b, false);
                f(c, false);
            }
            Self::ExtrRRI(d, a, b, _) => {
                f(d, true);
                f(a, false);
                f(b, false);
            }
            Self::CmpRR(a, b) | Self::TstRR(a, b) => {
                f(a, false);
                f(b, false);
            }
            Self::CmpRI(a, _) => {
                f(a, false);
            }
            Self::CselRRR(d, a, b, _) => {
                f(d, true);
                f(a, false);
                f(b, false);
            }
            Self::CsetR(d, _) => {
                f(d, true);
            }
            Self::Load(d, a, _, _) => {
                f(d, true);
                f(a, false);
            }
            Self::Store(a, b, _, _) => {
                f(a, false);
                f(b, false);
            }
            Self::StackSlotAddr(d, _) => {
                f(d, true);
            }
            Self::DataAddr(d, _) => {
                f(d, true);
            }
            Self::Spill(a, _) => {
                f(a, false);
            }
            Self::Reload(d, _) => {
                f(d, true);
            }
            Self::B(_) | Self::Label(_) => {}
            Self::Bcond(_, _) => {}
            Self::JumpTable(a, _) => {
                f(a, false);
            }
            Self::Brk => {}
            Self::Parallel(moves) => {
                for (d, s) in moves {
                    f(s, false);
                    f(d, true);
                }
            }
            Self::CallAbs { args, ret, .. } => {
                for (_, s) in args {
                    f(s, false);
                }
                for (_, d) in ret {
                    f(d, true);
                }
            }
            Self::Ret(vals) => {
                for s in vals {
                    f(s, false);
                }
            }
        }
    }
}

/// A single function before or after register allocation.
#[derive(Clone, Debug, Default)]
pub struct A64Func {
    /// Instructions in layout order, including labels.
    pub insts: Vec<A64Inst>,
    /// Number of virtual registers before allocation.
    pub num_vregs: usize,
    /// Bytes reserved at SP for outgoing arguments.
    pub outgoing: u32,
    /// Local sizes and alignments, including helper temporaries.
    pub slots: Vec<(u32, u32)>,
    /// Nonvolatile registers to preserve.
    pub saved: Vec<A64Reg>,
    /// Number of allocator slots, including parallel-copy scratch.
    pub spills: u32,
    /// Checked frame layout.
    pub frame: Frame,
}

/// SP-relative storage below the saved FP/LR pair.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    /// Total fixed bytes below FP.
    pub size: u32,
    /// Optional dynamic stack alignment.
    pub align: u32,
    /// Saved register base.
    pub save_base: u32,
    /// First eight-byte allocator slot.
    pub spill_base: u32,
    /// Local offsets indexed by stack slot.
    pub offsets: Vec<u32>,
}

pub(crate) fn align_up(n: u32, a: u32) -> Result<u32, String> {
    n.checked_next_multiple_of(a)
        .filter(|v| *v <= 65536)
        .ok_or_else(|| "AArch64 frame exceeds 64 KiB".into())
}

impl A64Func {
    /// Compute layout including worst-case dynamic padding, with no unchecked size arithmetic.
    pub fn layout(&self) -> Result<Frame, String> {
        let mut size = align_up(self.outgoing, 16)?;
        let save_base = size;
        if self.saved.len() > 10 {
            return Err("too many saved registers".into());
        }
        size += self.saved.len() as u32 * 8;
        let spill_base = size;
        size = self
            .spills
            .checked_mul(8)
            .and_then(|n| size.checked_add(n))
            .ok_or("spill area overflow")?;
        let mut align = 16;
        let mut offsets = Vec::with_capacity(self.slots.len());
        for &(len, a) in &self.slots {
            let a = a
                .max(1)
                .checked_next_power_of_two()
                .filter(|&x| x <= 4096)
                .ok_or("invalid stack alignment")?;
            align = align.max(a);
            size = align_up(size, a)?;
            offsets.push(size);
            size = size.checked_add(len).ok_or("stack slot overflow")?;
        }
        size = align_up(size, 16)?;
        if size + align > 65536 {
            return Err("AArch64 frame exceeds 64 KiB including frame record".into());
        }
        Ok(Frame { size, align, save_base, spill_base, offsets })
    }
}
