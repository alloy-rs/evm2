//! x86-64 machine IR (`MachInst`, `VReg`, `PReg`, `MachFunc`).

use crate::ir::{BlockId, DataId, StackSlotId};
use std::fmt::{self, Write};

/// Physical x86-64 general-purpose register (hardware encoding 0..=15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum PReg {
    /// RAX (0)
    Rax = 0,
    /// RCX (1)
    Rcx = 1,
    /// RDX (2)
    Rdx = 2,
    /// RBX (3, callee-saved)
    Rbx = 3,
    /// RSP (4, stack pointer)
    Rsp = 4,
    /// RBP (5, frame pointer)
    Rbp = 5,
    /// RSI (6)
    Rsi = 6,
    /// RDI (7)
    Rdi = 7,
    /// R8 (8)
    R8 = 8,
    /// R9 (9)
    R9 = 9,
    /// R10 (10)
    R10 = 10,
    /// R11 (11, reserved scratch)
    R11 = 11,
    /// R12 (12, callee-saved)
    R12 = 12,
    /// R13 (13, callee-saved)
    R13 = 13,
    /// R14 (14, callee-saved)
    R14 = 14,
    /// R15 (15, callee-saved)
    R15 = 15,
}

impl PReg {
    /// Returns the 4-bit x86-64 hardware register encoding.
    #[inline]
    pub const fn hw_enc(self) -> u8 {
        self as u8
    }

    /// Converts a hardware encoding (0..=15) to a `PReg`.
    #[inline]
    pub const fn from_hw(enc: u8) -> Self {
        match enc {
            0 => Self::Rax,
            1 => Self::Rcx,
            2 => Self::Rdx,
            3 => Self::Rbx,
            4 => Self::Rsp,
            5 => Self::Rbp,
            6 => Self::Rsi,
            7 => Self::Rdi,
            8 => Self::R8,
            9 => Self::R9,
            10 => Self::R10,
            11 => Self::R11,
            12 => Self::R12,
            13 => Self::R13,
            14 => Self::R14,
            _ => Self::R15,
        }
    }

    /// SysV AMD64 integer argument registers.
    pub const SYSV_ARGS: [Self; 6] =
        [Self::Rdi, Self::Rsi, Self::Rdx, Self::Rcx, Self::R8, Self::R9];

    /// Caller-saved GPRs clobbered by C calls (excluding `rsp`, `rbp`).
    pub const CALLER_SAVED: [Self; 9] = [
        Self::Rax,
        Self::Rcx,
        Self::Rdx,
        Self::Rsi,
        Self::Rdi,
        Self::R8,
        Self::R9,
        Self::R10,
        Self::R11,
    ];

    /// Callee-saved GPRs available for pinning hot cross-block values.
    pub const CALLEE_SAVED: [Self; 5] = [Self::Rbx, Self::R12, Self::R13, Self::R14, Self::R15];

    /// Scratch register reserved for spill/reload and parallel-copy cycle breaking.
    pub const SCRATCH: Self = Self::R11;
    /// Second scratch register for 2-operand spill-to-spill helpers.
    pub const SCRATCH2: Self = Self::R10;

    /// Allocatable caller-saved GPRs for intra-block fastalloc (R11 reserved as scratch).
    /// Ordered with non-fixed registers first so `rax`/`rdx` (`mul`/`div`) and `rcx` (shifts)
    /// suffer minimal eviction spills.
    pub const ALLOCATABLE_TEMP: [Self; 8] =
        [Self::R8, Self::R9, Self::R10, Self::Rsi, Self::Rdi, Self::Rcx, Self::Rdx, Self::Rax];

    /// Register name for disassembly.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rax => "rax",
            Self::Rcx => "rcx",
            Self::Rdx => "rdx",
            Self::Rbx => "rbx",
            Self::Rsp => "rsp",
            Self::Rbp => "rbp",
            Self::Rsi => "rsi",
            Self::Rdi => "rdi",
            Self::R8 => "r8",
            Self::R9 => "r9",
            Self::R10 => "r10",
            Self::R11 => "r11",
            Self::R12 => "r12",
            Self::R13 => "r13",
            Self::R14 => "r14",
            Self::R15 => "r15",
        }
    }
}

impl fmt::Display for PReg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Virtual 64-bit register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VReg(pub u32);

/// Either a virtual or physical register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reg {
    /// Virtual register (before regalloc).
    Virt(VReg),
    /// Physical register (fixed constraint or after regalloc).
    Phys(PReg),
}

impl Reg {
    /// Unwraps a physical register (panics if virtual).
    #[inline]
    pub const fn as_phys(self) -> PReg {
        match self {
            Self::Phys(p) => p,
            Self::Virt(_) => panic!("expected physical register after regalloc"),
        }
    }

    /// Returns `Some(vreg)` if virtual.
    #[inline]
    pub const fn as_virt(self) -> Option<VReg> {
        match self {
            Self::Virt(v) => Some(v),
            Self::Phys(_) => None,
        }
    }
}

impl fmt::Display for Reg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Virt(v) => write!(f, "r{}", v.0),
            Self::Phys(p) => write!(f, "{p}"),
        }
    }
}

/// x86-64 condition code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cond {
    /// Equal (ZF=1)
    E,
    /// Not equal (ZF=0)
    Ne,
    /// Unsigned below (CF=1)
    B,
    /// Unsigned above or equal (CF=0)
    Ae,
    /// Unsigned below or equal (CF=1 or ZF=1)
    Be,
    /// Unsigned above (CF=0 and ZF=0)
    A,
    /// Signed less (SF!=OF)
    L,
    /// Signed greater or equal (SF==OF)
    Ge,
    /// Signed less or equal (ZF=1 or SF!=OF)
    Le,
    /// Signed greater (ZF=0 and SF==OF)
    G,
}

impl Cond {
    /// Returns the x86-64 4-bit condition code encoding.
    #[inline]
    pub const fn cc_enc(self) -> u8 {
        match self {
            Self::B => 0x2,
            Self::Ae => 0x3,
            Self::E => 0x4,
            Self::Ne => 0x5,
            Self::Be => 0x6,
            Self::A => 0x7,
            Self::L => 0xc,
            Self::Ge => 0xd,
            Self::Le => 0xe,
            Self::G => 0xf,
        }
    }

    /// Returns the inverted condition code.
    #[inline]
    pub const fn invert(self) -> Self {
        match self {
            Self::E => Self::Ne,
            Self::Ne => Self::E,
            Self::B => Self::Ae,
            Self::Ae => Self::B,
            Self::Be => Self::A,
            Self::A => Self::Be,
            Self::L => Self::Ge,
            Self::Ge => Self::L,
            Self::Le => Self::G,
            Self::G => Self::Le,
        }
    }

    /// Condition mnemonic suffix.
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::E => "e",
            Self::Ne => "ne",
            Self::B => "b",
            Self::Ae => "ae",
            Self::Be => "be",
            Self::A => "a",
            Self::L => "l",
            Self::Ge => "ge",
            Self::Le => "le",
            Self::G => "g",
        }
    }
}

/// Memory access width in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemWidth {
    /// 1 byte (zero-extended on load).
    B1,
    /// 2 bytes (zero-extended on load).
    B2,
    /// 4 bytes (zero-extended on load).
    B4,
    /// 8 bytes.
    B8,
}

/// Location of one INTEGER-class eightbyte at a SysV call boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArgLoc {
    /// One of the six integer argument registers.
    Reg(PReg),
    /// Byte offset above the caller's pre-call RSP (callee's RBP + 16).
    Stack(i32),
}

/// A single argument limb, in little-endian order. Both halves of an i128
/// retain the original width and are assigned together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamLoc {
    /// Virtual register before allocation, physical register after allocation.
    pub reg: Reg,
    /// Width of the source value, not the ABI container.
    pub bit_width: u32,
    /// Where this limb crosses the call boundary.
    pub loc: ArgLoc,
}

/// Includes spills, callee saves, outgoing arguments, IR slots and padding.
pub const MAX_FRAME_SIZE: u32 = 64 * 1024;

/// x86-64 machine instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MachInst {
    /// No-op.
    Nop,
    /// `mov dst, imm64`
    MovImm64 {
        /// Destination register.
        dst: Reg,
        /// 64-bit immediate.
        imm: u64,
    },
    /// `mov dst, src`
    MovRR {
        /// Destination register.
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// Load from `[base + disp]`.
    Load {
        /// Destination register.
        dst: Reg,
        /// Base address register.
        base: Reg,
        /// Signed 32-bit displacement.
        disp: i32,
        /// Access width.
        width: MemWidth,
    },
    /// Store to `[base + disp]`.
    Store {
        /// Value register.
        src: Reg,
        /// Base address register.
        base: Reg,
        /// Signed 32-bit displacement.
        disp: i32,
        /// Access width.
        width: MemWidth,
    },
    /// Load from a regalloc spill slot `[rbp - slot_offset]` (emitted by regalloc).
    Reload {
        /// Destination physical register.
        dst: PReg,
        /// Spill slot index.
        slot: u32,
    },
    /// Store to a regalloc spill slot `[rbp - slot_offset]` (emitted by regalloc).
    Spill {
        /// Source physical register.
        src: PReg,
        /// Spill slot index.
        slot: u32,
    },
    /// `lea dst, [rbp - stack_slot_offset]`
    StackSlotAddr {
        /// Destination register.
        dst: Reg,
        /// IR stack slot ID.
        slot: StackSlotId,
    },
    /// `lea dst, [rip + data_blob]`
    DataAddr {
        /// Destination register.
        dst: Reg,
        /// Module data blob ID.
        data: DataId,
    },
    /// `lea dst, [base + disp]`
    Lea {
        /// Destination register.
        dst: Reg,
        /// Base register.
        base: Reg,
        /// Signed displacement.
        disp: i32,
    },
    /// `add dst, src`
    AddRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `add dst, imm32`
    AddRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `adc dst, src`
    AdcRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `adc dst, imm32`
    AdcRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `sub dst, src`
    SubRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `sub dst, imm32`
    SubRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `sbb dst, src`
    SbbRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `sbb dst, imm32`
    SbbRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `imul dst, src` (64-bit low product).
    ImulRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `mul src` (unsigned 64x64->128: `rdx:rax = rax * src`).
    MulR {
        /// Multiplier register.
        src: Reg,
    },
    /// `div src` (unsigned 128/64: `rax = rdx:rax / src, rdx = rem`).
    DivR {
        /// Divisor register.
        src: Reg,
    },
    /// `idiv src` (signed 128/64: `rax = rdx:rax / src, rdx = rem`).
    IdivR {
        /// Divisor register.
        src: Reg,
    },
    /// `cqo` (sign-extend `rax` into `rdx:rax`).
    Cqo,
    /// `and dst, src`
    AndRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `and dst, imm32`
    AndRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `or dst, src`
    OrRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `or dst, imm32`
    OrRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `xor dst, src`
    XorRR {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `xor dst, imm32`
    XorRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Sign-extended 32-bit immediate.
        imm: i32,
    },
    /// `not dst`
    NotR {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `neg dst`
    NegR {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `shl dst, imm8`
    ShlRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Shift count.
        imm: u8,
    },
    /// `shr dst, imm8`
    ShrRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Shift count.
        imm: u8,
    },
    /// `sar dst, imm8`
    SarRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Shift count.
        imm: u8,
    },
    /// `shl dst, cl` (uses `rcx`).
    ShlCl {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `shr dst, cl` (uses `rcx`).
    ShrCl {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `sar dst, cl` (uses `rcx`).
    SarCl {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `shld dst, src, imm8`
    ShldRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register shifted in from right.
        src: Reg,
        /// Shift count.
        imm: u8,
    },
    /// `shrd dst, src, imm8`
    ShrdRI {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register shifted in from left.
        src: Reg,
        /// Shift count.
        imm: u8,
    },
    /// `shld dst, src, cl` (uses `rcx`).
    ShldCl {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `shrd dst, src, cl` (uses `rcx`).
    ShrdCl {
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `bswap dst` (64-bit).
    Bswap64 {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `bswap dst32` (32-bit, zero-extends to 64).
    Bswap32 {
        /// Destination (read-modify-write).
        dst: Reg,
    },
    /// `popcnt dst, src` (64-bit).
    Popcnt64 {
        /// Destination register.
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `bsr dst, src` (64-bit; sets ZF=1 if src==0).
    Bsr64 {
        /// Destination register.
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `cmp lhs, rhs`
    CmpRR {
        /// Left operand.
        lhs: Reg,
        /// Right operand.
        rhs: Reg,
    },
    /// `cmp lhs, imm32`
    CmpRI {
        /// Left operand.
        lhs: Reg,
        /// Immediate operand.
        imm: i32,
    },
    /// `test lhs, rhs`
    TestRR {
        /// Left operand.
        lhs: Reg,
        /// Right operand.
        rhs: Reg,
    },
    /// `setcc dst8; movzx dst, dst8` (produces 0 or 1 in `dst`).
    Setcc {
        /// Condition code.
        cond: Cond,
        /// Destination register.
        dst: Reg,
    },
    /// `cmovcc dst, src`
    Cmovcc {
        /// Condition code.
        cond: Cond,
        /// Destination (read-modify-write).
        dst: Reg,
        /// Source register.
        src: Reg,
    },
    /// `movzx dst, src8`
    Movzx8 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `movzx dst, src16`
    Movzx16 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `mov dst32, src32` (zero-extends 32->64).
    Movzx32 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `movsx dst, src8`
    Movsx8 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `movsx dst, src16`
    Movsx16 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `movsxd dst, src32`
    Movsx32 {
        /// Destination.
        dst: Reg,
        /// Source.
        src: Reg,
    },
    /// `rep movsb` (copies `rcx` bytes from `[rsi]` to `[rdi]`; clobbers `rdi, rsi, rcx`).
    RepMovsb,
    /// Indirect call to an absolute 64-bit runtime address (SysV AMD64 ABI).
    CallAbs {
        /// Target function address.
        addr: usize,
        /// Symbol name for disassembly.
        name: String,
        /// INTEGER-class limbs (stack arguments are stored explicitly after allocation).
        args: Vec<ParamLoc>,
        /// SysV variadic call: AL is the number of vector arguments (always zero here).
        variadic: bool,
        /// Result limbs in RAX, then RDX.
        ret: Vec<Reg>,
        /// Declared return width, or zero for void.
        ret_bits: u32,
    },
    /// Unconditional jump to `target`.
    Jmp {
        /// Target block.
        target: BlockId,
    },
    /// Conditional jump to `target` on `cond`, else fallthrough.
    Jcc {
        /// Condition code.
        cond: Cond,
        /// Target block.
        target: BlockId,
    },
    /// O(1) RIP-relative jump table dispatch: if `idx < targets.len()`, jumps to `targets[idx]`,
    /// otherwise jumps to `default_bb`.
    JumpTable {
        /// Unsigned 0-based index register.
        idx: Reg,
        /// Default target if out of bounds.
        default_bb: BlockId,
        /// Dense table of target basic blocks.
        targets: Vec<BlockId>,
    },
    /// Return from function.
    Ret {
        /// Zero to two limbs, low first (RAX, RDX).
        vals: Vec<Reg>,
    },
    /// Trap (`ud2`).
    Ud2,
}

/// Operand role for register allocation and symbolic regalloc checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegRole {
    /// Read before the instruction executes.
    Use,
    /// Written by the instruction (does not read old value).
    Def,
    /// Both read and written by the instruction (x86-64 2-address operand).
    UseDef,
}

impl MachInst {
    /// Visits all register operands of this instruction with their role.
    pub fn visit_regs(&self, mut f: impl FnMut(Reg, RegRole)) {
        match self {
            Self::Reload { dst, .. } => f(Reg::Phys(*dst), RegRole::Def),
            Self::Spill { src, .. } => f(Reg::Phys(*src), RegRole::Use),
            Self::Nop | Self::Jmp { .. } | Self::Jcc { .. } | Self::Ud2 => {}
            Self::MovImm64 { dst, .. }
            | Self::StackSlotAddr { dst, .. }
            | Self::DataAddr { dst, .. }
            | Self::Setcc { dst, .. } => f(*dst, RegRole::Def),
            Self::MovRR { dst, src }
            | Self::Popcnt64 { dst, src }
            | Self::Bsr64 { dst, src }
            | Self::Movzx8 { dst, src }
            | Self::Movzx16 { dst, src }
            | Self::Movzx32 { dst, src }
            | Self::Movsx8 { dst, src }
            | Self::Movsx16 { dst, src }
            | Self::Movsx32 { dst, src } => {
                f(*src, RegRole::Use);
                f(*dst, RegRole::Def);
            }
            Self::Load { dst, base, .. } | Self::Lea { dst, base, .. } => {
                f(*base, RegRole::Use);
                f(*dst, RegRole::Def);
            }
            Self::Store { src, base, .. } => {
                f(*src, RegRole::Use);
                f(*base, RegRole::Use);
            }
            Self::AddRR { dst, src }
            | Self::AdcRR { dst, src }
            | Self::SubRR { dst, src }
            | Self::SbbRR { dst, src }
            | Self::ImulRR { dst, src }
            | Self::AndRR { dst, src }
            | Self::OrRR { dst, src }
            | Self::XorRR { dst, src }
            | Self::ShldRI { dst, src, .. }
            | Self::ShrdRI { dst, src, .. }
            | Self::Cmovcc { dst, src, .. } => {
                f(*src, RegRole::Use);
                f(*dst, RegRole::UseDef);
            }
            Self::ShldCl { dst, src } | Self::ShrdCl { dst, src } => {
                f(Reg::Phys(PReg::Rcx), RegRole::Use);
                f(*src, RegRole::Use);
                f(*dst, RegRole::UseDef);
            }
            Self::AddRI { dst, .. }
            | Self::AdcRI { dst, .. }
            | Self::SubRI { dst, .. }
            | Self::SbbRI { dst, .. }
            | Self::AndRI { dst, .. }
            | Self::OrRI { dst, .. }
            | Self::XorRI { dst, .. }
            | Self::NotR { dst }
            | Self::NegR { dst }
            | Self::ShlRI { dst, .. }
            | Self::ShrRI { dst, .. }
            | Self::SarRI { dst, .. }
            | Self::Bswap64 { dst }
            | Self::Bswap32 { dst } => {
                f(*dst, RegRole::UseDef);
            }
            Self::ShlCl { dst } | Self::ShrCl { dst } | Self::SarCl { dst } => {
                f(Reg::Phys(PReg::Rcx), RegRole::Use);
                f(*dst, RegRole::UseDef);
            }
            Self::MulR { src } => {
                f(Reg::Phys(PReg::Rax), RegRole::UseDef);
                f(*src, RegRole::Use);
                f(Reg::Phys(PReg::Rdx), RegRole::Def);
            }
            Self::DivR { src } | Self::IdivR { src } => {
                f(Reg::Phys(PReg::Rax), RegRole::UseDef);
                f(Reg::Phys(PReg::Rdx), RegRole::UseDef);
                f(*src, RegRole::Use);
            }
            Self::Cqo => {
                f(Reg::Phys(PReg::Rax), RegRole::Use);
                f(Reg::Phys(PReg::Rdx), RegRole::Def);
            }
            Self::CmpRR { lhs, rhs } | Self::TestRR { lhs, rhs } => {
                f(*lhs, RegRole::Use);
                f(*rhs, RegRole::Use);
            }
            Self::CmpRI { lhs, .. } => {
                f(*lhs, RegRole::Use);
            }
            Self::RepMovsb => {
                f(Reg::Phys(PReg::Rdi), RegRole::UseDef);
                f(Reg::Phys(PReg::Rsi), RegRole::UseDef);
                f(Reg::Phys(PReg::Rcx), RegRole::UseDef);
            }
            Self::CallAbs { args, ret, .. } => {
                for a in args {
                    f(a.reg, RegRole::Use);
                }
                for &r in ret {
                    f(r, RegRole::Def);
                }
            }
            Self::JumpTable { idx, .. } => {
                f(*idx, RegRole::Use);
            }
            Self::Ret { vals } => {
                for &v in vals {
                    f(v, RegRole::Use);
                }
            }
        }
    }

    /// Returns true if this instruction clobbers all caller-saved registers.
    #[inline]
    pub const fn is_call(&self) -> bool {
        matches!(self, Self::CallAbs { .. })
    }
}

/// Edge parallel-copy move for phi resolution: `dst = src` on edge `from -> to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EdgeMove {
    /// Destination virtual register (phi result).
    pub dst: VReg,
    /// Source virtual register (incoming value).
    pub src: VReg,
}

/// Machine basic block.
#[derive(Clone, Debug)]
pub struct MachBlock {
    /// Corresponding IR block ID.
    pub id: BlockId,
    /// Block name.
    pub name: String,
    /// Machine instructions in program order.
    pub insts: Vec<MachInst>,
    /// Successor block IDs.
    pub succs: Vec<BlockId>,
    /// Parallel phi-resolution moves to perform before jumping to each successor `(target,
    /// moves)`.
    pub edge_moves: Vec<(BlockId, Vec<EdgeMove>)>,
}

/// Machine function (both pre-regalloc with `VReg`s and post-regalloc with `PReg`s).
#[derive(Clone, Debug)]
pub struct MachFunc {
    /// Function name.
    pub name: String,
    /// Parameter virtual registers (in SysV argument order).
    pub params: Vec<ParamLoc>,
    /// Maximum stack argument area needed by any call, starting at RSP.
    pub outgoing_bytes: u32,
    /// Total number of virtual registers allocated during ISLE lowering.
    pub num_vregs: u32,
    /// Stack slot offsets relative to `rbp` (negative offsets, e.g., `-32`).
    pub stack_slot_offsets: Vec<i32>,
    /// Total bytes reserved for IR stack slots.
    pub ir_stack_bytes: u32,
    /// Number of 8-byte regalloc spill slots allocated.
    pub num_spill_slots: u32,
    /// Callee-saved registers used and saved in prologue/epilogue.
    pub used_callee_saved: Vec<PReg>,
    /// Machine basic blocks in layout order.
    pub blocks: Vec<MachBlock>,
}

impl MachFunc {
    /// Computes the byte offset from `rbp` for regalloc spill slot `slot`.
    #[inline]
    pub fn spill_offset(&self, slot: u32) -> Result<i32, String> {
        if slot >= self.num_spill_slots {
            return Err(format!("invalid spill slot {slot}"));
        }
        slot.checked_add(1)
            .and_then(|n| n.checked_mul(8))
            .and_then(|n| n.checked_add(self.ir_stack_bytes))
            .and_then(|n| i32::try_from(n).ok())
            .map(|n| -n)
            .ok_or_else(|| "spill displacement overflow".into())
    }

    /// Total aligned bytes below RBP, including saved registers and outgoing arguments.
    #[inline]
    pub fn frame_size(&self) -> Result<u32, String> {
        let saved = u32::try_from(self.used_callee_saved.len()).map_err(|_| "too many saves")?;
        let size = self
            .num_spill_slots
            .checked_add(saved)
            .and_then(|n| n.checked_mul(8))
            .and_then(|n| n.checked_add(self.ir_stack_bytes))
            .and_then(|n| n.checked_add(self.outgoing_bytes))
            .and_then(|n| n.checked_next_multiple_of(16))
            .ok_or("stack frame size overflow")?;
        if size > MAX_FRAME_SIZE {
            return Err(format!("stack frame {size} exceeds {MAX_FRAME_SIZE} bytes"));
        }
        Ok(size)
    }

    /// Formats the machine function as human-readable x86-64 disassembly.
    pub fn dump(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "; fn @{} (vregs={}, ir_stack={}B, spills={}, frame={}B)",
            self.name,
            self.num_vregs,
            self.ir_stack_bytes,
            self.num_spill_slots,
            self.frame_size().map_or_else(|e| e, |n| n.to_string())
        );
        for b in &self.blocks {
            let _ = writeln!(out, ".Lbb{}_{}:", b.id.0, b.name);
            for inst in &b.insts {
                let _ = writeln!(out, "  {inst:?}");
            }
        }
        out
    }
}
