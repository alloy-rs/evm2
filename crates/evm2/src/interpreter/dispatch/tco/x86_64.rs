//! Hand-written x86-64 handlers that keep the top stack word in registers.
//!
//! The handlers use the registers of the Rust handlers' `rust-preserve-none` arguments: `r12` holds
//! the program counter, `r13` the stack base, `r14` the stack length in bytes, `r15` the remaining
//! gas, `rdi` the interpreter state and `rsi` the [`s0`](TailInstrTable::s0) section of the table.
//! The table has three sections of 256 entries: the Rust handlers, then the handlers entered with
//! the whole stack in memory (state s0), then the handlers entered with the top word in `r8` (low
//! limb) to `r11` (state s1). In s1 the length counts the top word and its slot holds a stale
//! value. A handler picks its exit state by the section it dispatches through, so `rsi` never
//! changes, and the Rust handlers, which see s0, run unchanged.
//!
//! A handler covers only the common case. On any error or other case, it restores its entry state,
//! writes the top word back to its slot in s1, and jumps to the Rust handler of the same opcode,
//! which repeats the instruction with the exact error or behavior. The handlers never call or
//! touch `rsp`, so the frames stay those of the Rust handlers for unwinding.

use super::{TailInstrFn, dispatch};
use crate::{
    BaseEvmConfigSelector, EvmConfig, EvmTypesHost,
    bytecode::JumpTableRef,
    constants::STACK_LIMIT,
    evm::config::SelectorOpcodeConfig,
    interpreter::{
        BytecodeRef, Gas, Interpreter, InterpreterState, Memory, Pc, RawStack,
        dispatch::InspectMode,
        gas::{self, RemainingGas},
        op,
    },
};
use alloc::vec::Vec;
use core::{arch::naked_asm, marker::PhantomData, mem::offset_of, ptr};

/// Tail instruction dispatch table: the Rust handlers, then the entries of states s0 and s1.
#[repr(C)]
pub(crate) struct TailInstrTable<T: EvmTypesHost> {
    rust: [TailInstrFn<T>; 256],
    s0: [TailInstrFn<T>; 256],
    s1: [TailInstrFn<T>; 256],
}

impl<T: EvmTypesHost> Clone for TailInstrTable<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: EvmTypesHost> Copy for TailInstrTable<T> {}

impl<T: EvmTypesHost> TailInstrTable<T> {
    /// Returns the s0 entry of `opcode` and the table pointer the handlers take, which points to
    /// s0 and may reach the whole table.
    #[inline(always)]
    pub(super) fn entry(&self, opcode: u8) -> (TailInstrFn<T>, *const ()) {
        let s0 = ptr::from_ref(self).cast::<u8>().wrapping_add(offset_of!(Self, s0));
        (self.s0[opcode as usize], s0.cast())
    }
}

/// Size of a table section in bytes.
const SECTION: usize = 256 * size_of::<usize>();

// `next_s1!` and `spill_any` hard-code the section size.
const _: () = assert!(SECTION == 2048);

/// Returns a table that runs every opcode as `INVALID`.
pub(in crate::interpreter) const fn new_table<
    T: EvmTypesHost,
    C: EvmConfig<T>,
    M: InspectMode<T>,
>() -> TailInstrTable<T> {
    let invalid = dispatch::<T, C, M, { op::INVALID }> as TailInstrFn<T>;
    TailInstrTable { rust: [invalid; 256], s0: [invalid; 256], s1: [spill_any::<T>; 256] }
}

/// Sets the entries of `OP` to its instruction in `C`. The hand-written handlers run it when `C`
/// has the base instruction and static gas for it, and nothing inspects it.
pub(in crate::interpreter) const fn set_entry<
    T: EvmTypesHost,
    C: EvmConfig<T>,
    M: InspectMode<T>,
    const OP: u8,
>(
    table: &mut TailInstrTable<T>,
) {
    let config = C::OPCODE_CONFIG;
    let base = SelectorOpcodeConfig::<T, BaseEvmConfigSelector, { u32::MAX }>::OPCODE_CONFIG
        [config.origin_spec() as usize];
    let rust = dispatch::<T, C, M, OP> as TailInstrFn<T>;
    let (s0, s1) = match handlers::<T, OP>() {
        Some(handlers)
            if !M::INSPECT
                && !config.is_overridden(base, OP)
                && config.static_gas(OP) == static_gas(OP) =>
        {
            handlers
        }
        _ => (rust, spill::<T, OP> as TailInstrFn<T>),
    };
    table.rust[OP as usize] = rust;
    table.s0[OP as usize] = s0;
    table.s1[OP as usize] = s1;
}

/// Copies the entries of `op` from `src` to `dst`.
pub(in crate::interpreter) const fn copy_entry<T: EvmTypesHost>(
    dst: &mut TailInstrTable<T>,
    src: &TailInstrTable<T>,
    op: u8,
) {
    let op = op as usize;
    dst.rust[op] = src.rust[op];
    dst.s0[op] = src.s0[op];
    dst.s1[op] = src.s1[op];
}

/// Returns the s0 and s1 handlers of `OP`, if it has hand-written ones.
const fn handlers<T: EvmTypesHost, const OP: u8>() -> Option<(TailInstrFn<T>, TailInstrFn<T>)> {
    Some(match OP {
        op::ADD => (add_s0::<T, OP>, add_s1::<T, OP>),
        op::SUB => (sub_s0::<T, OP>, sub_s1::<T, OP>),
        op::LT => (lt_s0::<T, OP>, lt_s1::<T, OP>),
        op::GT => (gt_s0::<T, OP>, gt_s1::<T, OP>),
        op::SLT => (slt_s0::<T, OP>, slt_s1::<T, OP>),
        op::SGT => (sgt_s0::<T, OP>, sgt_s1::<T, OP>),
        op::EQ => (eq_s0::<T, OP>, eq_s1::<T, OP>),
        op::ISZERO => (iszero_s0::<T, OP>, iszero_s1::<T, OP>),
        op::AND => (and_s0::<T, OP>, and_s1::<T, OP>),
        op::OR => (or_s0::<T, OP>, or_s1::<T, OP>),
        op::XOR => (xor_s0::<T, OP>, xor_s1::<T, OP>),
        op::NOT => (not_s0::<T, OP>, not_s1::<T, OP>),
        op::SHL => (shl_s0::<T, OP>, shl_s1::<T, OP>),
        op::SHR => (shr_s0::<T, OP>, shr_s1::<T, OP>),
        op::CALLDATALOAD => (calldataload_s0::<T, OP>, calldataload_s1::<T, OP>),
        op::CALLDATASIZE => (calldatasize_s0::<T, OP>, calldatasize_s1::<T, OP>),
        op::POP => (pop_s0::<T, OP>, pop_s1::<T, OP>),
        op::MLOAD => (mload_s0::<T, OP>, mload_s1::<T, OP>),
        op::MSTORE => (mstore_s0::<T, OP>, mstore_s1::<T, OP>),
        op::JUMP => (jump_s0::<T, OP>, jump_s1::<T, OP>),
        op::JUMPI => (jumpi_s0::<T, OP>, jumpi_s1::<T, OP>),
        op::GAS => (gas_s0::<T, OP>, gas_s1::<T, OP>),
        op::JUMPDEST => (jumpdest_s0::<T, OP>, jumpdest_s1::<T, OP>),
        op::PUSH0 => (push0_s0::<T, OP>, push0_s1::<T, OP>),
        op::PUSH1..=op::PUSH32 => (push_s0::<T, OP>, push_s1::<T, OP>),
        op::DUP1..=op::DUP16 => (dup_s0::<T, OP>, dup_s1::<T, OP>),
        op::SWAP1..=op::SWAP16 => (swap_s0::<T, OP>, swap_s1::<T, OP>),
        _ => return None,
    })
}

/// Returns the static gas the handler of `opcode` charges.
const fn static_gas(opcode: u8) -> u16 {
    (match opcode {
        op::JUMPDEST => gas::JUMPDEST,
        op::CALLDATASIZE | op::POP | op::GAS | op::PUSH0 => gas::BASE,
        op::JUMP => gas::MID,
        op::JUMPI => gas::HIGH,
        _ => gas::VERYLOW,
    }) as u16
}

/// Returns the distance from the s0 section back to the Rust handler of `opcode`.
const fn rust(opcode: u8) -> usize {
    SECTION - opcode as usize * size_of::<usize>()
}

/// Returns the offset of the only word of `words`, a value's layout, that holds `value`.
const fn word_offset<const N: usize>(words: [usize; N], value: usize) -> usize {
    let mut found = None;
    let mut i = 0;
    while i < N {
        if words[i] == value {
            assert!(found.is_none());
            found = Some(i);
        }
        i += 1;
    }
    found.unwrap() * size_of::<usize>()
}

/// Offset of the pointer in a `Vec<u8>`, whose layout std does not specify. An empty vector holds
/// a dangling pointer of address 1 and zero capacity and length.
const VEC_PTR: usize = word_offset(
    // SAFETY: A vector is three words, which hold no pointer with provenance when it is empty.
    unsafe { core::mem::transmute::<Vec<u8>, [usize; 3]>(Vec::new()) },
    1,
);

/// The layout of a slice of length 7 at a dangling address of 1, whose order Rust does not
/// specify.
// SAFETY: A slice pointer is two words, and this one has no provenance.
const SLICE: [usize; 2] = unsafe {
    core::mem::transmute::<*const [u8], [usize; 2]>(ptr::slice_from_raw_parts(
        ptr::dangling::<u8>(),
        7,
    ))
};

/// Offsets of the interpreter fields that the handlers read.
struct Offsets<T>(PhantomData<T>);

impl<T: EvmTypesHost> Offsets<T> {
    const MEMORY: usize =
        offset_of!(Interpreter<'static, 'static, T>, memory) + Memory::DATA_OFFSET + VEC_PTR;
    const MEMORY_WORDS: usize =
        offset_of!(Interpreter<'static, 'static, T>, gas) + Gas::MEMORY_WORDS_OFFSET;
    const INPUT: usize =
        offset_of!(Interpreter<'static, 'static, T>, input) + word_offset(SLICE, 1);
    const INPUT_LEN: usize =
        offset_of!(Interpreter<'static, 'static, T>, input) + word_offset(SLICE, 7);
    const VIEW: usize = Interpreter::<'static, 'static, T>::BYTECODE_REF_OFFSET;
    const CODE: usize = Self::VIEW + BytecodeRef::BASE_OFFSET;
    const JUMP_TABLE: usize =
        Self::VIEW + BytecodeRef::JUMP_TABLE_OFFSET + JumpTableRef::BASE_OFFSET;
    const BIT_LEN: usize =
        Self::VIEW + BytecodeRef::JUMP_TABLE_OFFSET + JumpTableRef::BIT_LEN_OFFSET;
}

/// Defines a handler of `OP` with the signature of the Rust handlers.
macro_rules! handler {
    ($name:ident { $($asm:expr),* $(,)? } $(, $k:ident = $v:expr)* $(,)?) => {
        #[unsafe(naked)]
        #[rustc_align(64)]
        extern "rust-preserve-none" fn $name<T: EvmTypesHost, const OP: u8>(
            _pc: Pc,
            _stack: RawStack<'_>,
            _remaining_gas: RemainingGas,
            _state: &mut InterpreterState<'_, '_, T>,
            _instructions: *const (),
        ) {
            naked_asm!(
                ".cfi_startproc",
                $($asm,)*
                ".cfi_endproc",
                gas = const static_gas(OP),
                rust = const rust(OP),
                $($k = const $v,)*
            )
        }
    };
}

/// Dispatches the instruction `$k` bytes on, in s0.
macro_rules! next_s0 {
    ($k:expr) => {
        concat!(
            "movzx eax, byte ptr [r12 + ",
            $k,
            "]\n",
            "add r12, ",
            $k,
            "\n",
            "jmp qword ptr [rsi + 8 * rax]",
        )
    };
}

/// Dispatches the instruction `$k` bytes on, in s1.
macro_rules! next_s1 {
    ($k:expr) => {
        concat!(
            "movzx eax, byte ptr [r12 + ",
            $k,
            "]\n",
            "add r12, ",
            $k,
            "\n",
            "jmp qword ptr [rsi + 8 * rax + 2048]",
        )
    };
}

/// Dispatches the instruction at the program counter, in s0.
macro_rules! dispatch_s0 {
    () => {
        "movzx eax, byte ptr [r12]
        jmp qword ptr [rsi + 8 * rax]"
    };
}

/// Writes the top word back to its slot.
macro_rules! spill {
    () => {
        "mov qword ptr [r13 + r14 - 32], r8
        mov qword ptr [r13 + r14 - 24], r9
        mov qword ptr [r13 + r14 - 16], r10
        mov qword ptr [r13 + r14 - 8], r11"
    };
}

/// Loads the top word from its slot.
macro_rules! fill {
    () => {
        "mov r8, qword ptr [r13 + r14 - 32]
        mov r9, qword ptr [r13 + r14 - 24]
        mov r10, qword ptr [r13 + r14 - 16]
        mov r11, qword ptr [r13 + r14 - 8]"
    };
}

/// Sets the high limbs of the top word to zero.
macro_rules! zero_high {
    () => {
        "xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d"
    };
}

/// Sets the top word to zero.
macro_rules! zero {
    () => {
        concat!("xor r8d, r8d\n", zero_high!())
    };
}

/// Fallback of an s0 handler at label 2: refunds the static gas and runs the Rust handler.
macro_rules! slow_s0 {
    () => {
        "2:
        add r15, {gas}
        jmp qword ptr [rsi - {rust}]"
    };
}

/// Fallback of an s1 handler at label 2: refunds the static gas, writes the top word back and
/// runs the Rust handler.
macro_rules! slow_s1 {
    () => {
        concat!("2:\nadd r15, {gas}\n", spill!(), "\njmp qword ptr [rsi - {rust}]")
    };
}

/// Charges the static gas.
macro_rules! charge {
    () => {
        "sub r15, {gas}
        jb 2f"
    };
}

/// Defines the s0 and s1 handlers of an instruction that reads the top `$depth` words. Both check
/// that the stack holds them, s0 loads the top word into registers, and both run `$body`, which
/// ends in a dispatch.
macro_rules! consume {
    ($s0:ident, $s1:ident, $depth:literal, [$($k:ident = $v:expr),*], $($body:expr),+ $(,)?) => {
        handler!($s0 {
            charge!(),
            "cmp r14, 32 * {depth}",
            "jb 2f",
            fill!(),
            $($body,)+
            slow_s0!(),
        }, depth = $depth $(, $k = $v)*);

        handler!($s1 {
            charge!(),
            ".if {depth} > 1",
            "cmp r14, 32 * {depth}",
            "jb 2f",
            ".endif",
            $($body,)+
            slow_s1!(),
        }, depth = $depth $(, $k = $v)*);
    };
}

/// Defines the s0 and s1 handlers of an instruction that pushes a word: `$value` sets the new top
/// word, and the handlers dispatch the instruction `$next` bytes on in s1. s1 writes the old top
/// word back first.
macro_rules! produce {
    ($s0:ident, $s1:ident, $next:expr, [$($k:ident = $v:expr),*], $($value:expr),+ $(,)?) => {
        handler!($s0 {
            charge!(),
            "cmp r14, {limit}",
            "jae 2f",
            $($value,)+
            "add r14, 32",
            next_s1!($next),
            slow_s0!(),
        }, limit = STACK_LIMIT * 32 $(, $k = $v)*);

        handler!($s1 {
            charge!(),
            "cmp r14, {limit}",
            "jae 2f",
            spill!(),
            $($value,)+
            "add r14, 32",
            next_s1!($next),
            slow_s1!(),
        }, limit = STACK_LIMIT * 32 $(, $k = $v)*);
    };
}

/// Combines the top word with the next limb by limb, the top word being the left operand, and
/// pops the next word.
macro_rules! limbs {
    ($i0:literal, $i1:literal, $i2:literal, $i3:literal) => {
        concat!(
            $i0,
            " r8, qword ptr [r13 + r14 - 64]\n",
            $i1,
            " r9, qword ptr [r13 + r14 - 56]\n",
            $i2,
            " r10, qword ptr [r13 + r14 - 48]\n",
            $i3,
            " r11, qword ptr [r13 + r14 - 40]\n",
            "sub r14, 32",
        )
    };
}

consume!(add_s0, add_s1, 2, [], limbs!("add", "adc", "adc", "adc"), next_s1!(1));
consume!(sub_s0, sub_s1, 2, [], limbs!("sub", "sbb", "sbb", "sbb"), next_s1!(1));
consume!(and_s0, and_s1, 2, [], limbs!("and", "and", "and", "and"), next_s1!(1));
consume!(or_s0, or_s1, 2, [], limbs!("or", "or", "or", "or"), next_s1!(1));
consume!(xor_s0, xor_s1, 2, [], limbs!("xor", "xor", "xor", "xor"), next_s1!(1));

/// Sets the top word to the flag condition `$cc`.
macro_rules! set_bool {
    ($cc:literal) => {
        concat!("set", $cc, " al\n", "movzx r8d, al\n", zero_high!())
    };
}

/// Subtracts the next word from the top word, keeping the flags of the last limb.
macro_rules! top_minus_next {
    () => {
        "cmp r8, qword ptr [r13 + r14 - 64]
        sbb r9, qword ptr [r13 + r14 - 56]
        sbb r10, qword ptr [r13 + r14 - 48]
        sbb r11, qword ptr [r13 + r14 - 40]"
    };
}

/// Subtracts the top word from the next word, keeping the flags of the last limb.
macro_rules! next_minus_top {
    () => {
        "mov rax, qword ptr [r13 + r14 - 64]
        cmp rax, r8
        mov rax, qword ptr [r13 + r14 - 56]
        sbb rax, r9
        mov rax, qword ptr [r13 + r14 - 48]
        sbb rax, r10
        mov rax, qword ptr [r13 + r14 - 40]
        sbb rax, r11"
    };
}

/// Compares the next word with the top word, the comparison being true when it leaves `$cc` set,
/// and replaces both with the result.
macro_rules! compare {
    ($s0:ident, $s1:ident, $cc:literal, $flags:expr) => {
        consume!($s0, $s1, 2, [], $flags, set_bool!($cc), "sub r14, 32", next_s1!(1));
    };
}

compare!(lt_s0, lt_s1, "b", top_minus_next!());
compare!(gt_s0, gt_s1, "b", next_minus_top!());
compare!(slt_s0, slt_s1, "l", top_minus_next!());
compare!(sgt_s0, sgt_s1, "l", next_minus_top!());
compare!(
    eq_s0,
    eq_s1,
    "e",
    "xor r8, qword ptr [r13 + r14 - 64]
    xor r9, qword ptr [r13 + r14 - 56]
    xor r10, qword ptr [r13 + r14 - 48]
    xor r11, qword ptr [r13 + r14 - 40]
    or r8, r9
    or r10, r11
    or r8, r10"
);

consume!(
    iszero_s0,
    iszero_s1,
    1,
    [],
    "or r8, r9
    or r10, r11
    or r8, r10",
    set_bool!("e"),
    next_s1!(1),
);

/// Shifts the next word by the top word and pops the top word: `$words` moves the limbs in `r8`
/// to `r11` by 128 bits when `ZF` is clear and then by 64 bits, with `rdx` zero, and `$bits`
/// shifts them by `cl`. A shift of 256 or more sets the result to zero at label 3.
macro_rules! shift {
    ($s0:ident, $s1:ident, $words:expr, $bits:expr) => {
        consume!(
            $s0,
            $s1,
            2,
            [],
            "mov rax, r9
            or rax, r10
            or rax, r11
            jnz 3f
            mov rcx, r8
            cmp rcx, 256
            jae 3f
            mov r8, qword ptr [r13 + r14 - 64]
            mov r9, qword ptr [r13 + r14 - 56]
            mov r10, qword ptr [r13 + r14 - 48]
            mov r11, qword ptr [r13 + r14 - 40]
            xor edx, edx
            test cl, 128",
            $words,
            $bits,
            "sub r14, 32",
            next_s1!(1),
            "3:",
            zero!(),
            "sub r14, 32",
            next_s1!(1),
        );
    };
}

shift!(
    shl_s0,
    shl_s1,
    "cmovnz r11, r9
    cmovnz r10, r8
    cmovnz r9, rdx
    cmovnz r8, rdx
    test cl, 64
    cmovnz r11, r10
    cmovnz r10, r9
    cmovnz r9, r8
    cmovnz r8, rdx",
    "shld r11, r10, cl
    shld r10, r9, cl
    shld r9, r8, cl
    shl r8, cl"
);

shift!(
    shr_s0,
    shr_s1,
    "cmovnz r8, r10
    cmovnz r9, r11
    cmovnz r10, rdx
    cmovnz r11, rdx
    test cl, 64
    cmovnz r8, r9
    cmovnz r9, r10
    cmovnz r10, r11
    cmovnz r11, rdx",
    "shrd r8, r9, cl
    shrd r9, r10, cl
    shrd r10, r11, cl
    shr r11, cl"
);

consume!(
    not_s0,
    not_s1,
    1,
    [],
    "not r8
    not r9
    not r10
    not r11",
    next_s1!(1),
);

handler!(pop_s0 {
    charge!(),
    "test r14, r14",
    "jz 2f",
    "sub r14, 32",
    next_s0!(1),
    slow_s0!(),
});

handler!(pop_s1 {
    charge!(),
    "sub r14, 32",
    next_s0!(1),
    slow_s1!(),
});

handler!(jumpdest_s0 {
    charge!(),
    next_s0!(1),
    slow_s0!(),
});

handler!(jumpdest_s1 {
    charge!(),
    next_s1!(1),
    slow_s1!(),
});

/// Checks that the high limbs of the top word are zero.
macro_rules! check_low {
    () => {
        "mov rax, r9
        or rax, r10
        or rax, r11
        jnz 2f"
    };
}

/// Checks that the low limb of the jump target in `r8` is a jump destination, and points the
/// program counter at it. The caller checks the other limbs.
macro_rules! jump_to_r8 {
    () => {
        "cmp r8, qword ptr [rdi + {bit_len}]
        jae 2f
        mov rax, qword ptr [rdi + {jump_table}]
        mov rcx, r8
        shr rcx, 3
        movzx eax, byte ptr [rax + rcx]
        mov ecx, r8d
        and ecx, 7
        bt eax, ecx
        jnc 2f
        mov r12, qword ptr [rdi + {code}]
        add r12, r8"
    };
}

consume!(
    jump_s0,
    jump_s1,
    1,
    [
        code = Offsets::<T>::CODE,
        jump_table = Offsets::<T>::JUMP_TABLE,
        bit_len = Offsets::<T>::BIT_LEN
    ],
    check_low!(),
    jump_to_r8!(),
    "sub r14, 32",
    dispatch_s0!(),
);

consume!(
    jumpi_s0,
    jumpi_s1,
    2,
    [
        code = Offsets::<T>::CODE,
        jump_table = Offsets::<T>::JUMP_TABLE,
        bit_len = Offsets::<T>::BIT_LEN
    ],
    // Whether the condition is zero.
    "mov rax, qword ptr [r13 + r14 - 64]
    or rax, qword ptr [r13 + r14 - 56]
    or rax, qword ptr [r13 + r14 - 48]
    or rax, qword ptr [r13 + r14 - 40]
    jz 3f",
    check_low!(),
    jump_to_r8!(),
    "sub r14, 64",
    dispatch_s0!(),
    "3:",
    "sub r14, 64",
    next_s0!(1),
);

/// Checks that `r8` to `r8 + 32` is in the memory the frame paid for, and loads the memory
/// pointer into `rcx`.
macro_rules! memory_word {
    () => {
        "mov rax, r8
        add rax, 32
        jc 2f
        mov rcx, qword ptr [rdi + {memory_words}]
        shl rcx, 5
        cmp rax, rcx
        ja 2f
        mov rcx, qword ptr [rdi + {memory}]"
    };
}

/// Loads the big-endian word at `rcx + r8` into the top word.
macro_rules! load_be_word {
    () => {
        "mov r11, qword ptr [rcx + r8]
        mov r10, qword ptr [rcx + r8 + 8]
        mov r9, qword ptr [rcx + r8 + 16]
        mov r8, qword ptr [rcx + r8 + 24]
        bswap r11
        bswap r10
        bswap r9
        bswap r8"
    };
}

consume!(
    mload_s0,
    mload_s1,
    1,
    [memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS],
    check_low!(),
    memory_word!(),
    load_be_word!(),
    next_s1!(1),
);

consume!(
    mstore_s0,
    mstore_s1,
    2,
    [memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS],
    check_low!(),
    memory_word!(),
    // Stores the second word big-endian at `rcx + r8` and pops both words.
    "mov rax, qword ptr [r13 + r14 - 40]
    bswap rax
    mov qword ptr [rcx + r8], rax
    mov rax, qword ptr [r13 + r14 - 48]
    bswap rax
    mov qword ptr [rcx + r8 + 8], rax
    mov rax, qword ptr [r13 + r14 - 56]
    bswap rax
    mov qword ptr [rcx + r8 + 16], rax
    mov rax, qword ptr [r13 + r14 - 64]
    bswap rax
    mov qword ptr [rcx + r8 + 24], rax
    sub r14, 64",
    next_s0!(1),
);

consume!(
    calldataload_s0,
    calldataload_s1,
    1,
    [input = Offsets::<T>::INPUT, input_len = Offsets::<T>::INPUT_LEN],
    check_low!(),
    // Checks that `r8` to `r8 + 32` is in the input.
    "mov rax, r8
    add rax, 32
    jc 2f
    cmp rax, qword ptr [rdi + {input_len}]
    ja 2f
    mov rcx, qword ptr [rdi + {input}]",
    load_be_word!(),
    next_s1!(1),
);

produce!(
    calldatasize_s0,
    calldatasize_s1,
    1,
    [input_len = Offsets::<T>::INPUT_LEN],
    "mov r8, qword ptr [rdi + {input_len}]",
    zero_high!(),
);
produce!(gas_s0, gas_s1, 1, [], "mov r8, r15", zero_high!());
produce!(push0_s0, push0_s1, 1, [], zero!());

/// Loads the `{n}`-byte big-endian immediate into the top word. Reads only the immediate.
macro_rules! load_immediate {
    () => {
        concat!(
            // The low limb holds the last 8 bytes, or all of them when there are fewer.
            ".if {n} >= 8
            mov r8, qword ptr [r12 + 1 + {n} - 8]
            bswap r8
            .elseif {n} == 1
            movzx r8d, byte ptr [r12 + 1]
            .elseif {n} == 2
            movzx r8d, word ptr [r12 + 1]
            rol r8w, 8
            .elseif {n} == 3
            movzx r8d, byte ptr [r12 + 1]
            shl r8d, 16
            movzx eax, word ptr [r12 + 2]
            rol ax, 8
            or r8d, eax
            .elseif {n} == 4
            mov r8d, dword ptr [r12 + 1]
            bswap r8d
            .else
            mov eax, dword ptr [r12 + 1]
            bswap eax
            shr eax, 8 * (8 - {n})
            mov r8d, dword ptr [r12 + 1 + {n} - 4]
            bswap r8d
            shl rax, 32
            or r8, rax
            .endif\n",
            load_immediate!(@limb 1, "r9", "r9d"), "\n",
            load_immediate!(@limb 2, "r10", "r10d"), "\n",
            load_immediate!(@limb 3, "r11", "r11d"),
        )
    };
    // A higher limb holds 8 bytes, the first `{n} % 8` bytes when it is the top partial one, or
    // none. A partial limb has at least 8 immediate bytes after its start.
    (@limb $i:literal, $r:literal, $rd:literal) => {
        concat!(
            ".if {n} >= 8 * (", $i, " + 1)\n",
            "mov ", $r, ", qword ptr [r12 + 1 + {n} - 8 * (", $i, " + 1)]\n",
            "bswap ", $r, "\n",
            ".elseif {n} > 8 * ", $i, "\n",
            "mov ", $r, ", qword ptr [r12 + 1]\n",
            "bswap ", $r, "\n",
            "shr ", $r, ", 64 - 8 * ({n} - 8 * ", $i, ")\n",
            ".else\n",
            "xor ", $rd, ", ", $rd, "\n",
            ".endif",
        )
    };
}

produce!(push_s0, push_s1, "{n} + 1", [n = OP - op::PUSH1 + 1], load_immediate!());

/// Loads the `{n}`th word from the top, counting the top word as the first, into the top word.
macro_rules! load_nth {
    () => {
        "mov r8, qword ptr [r13 + r14 - 32 * {n}]
        mov r9, qword ptr [r13 + r14 - 32 * {n} + 8]
        mov r10, qword ptr [r13 + r14 - 32 * {n} + 16]
        mov r11, qword ptr [r13 + r14 - 32 * {n} + 24]"
    };
}

handler!(dup_s0 {
    charge!(),
    "cmp r14, 32 * {n}",
    "jb 2f",
    "cmp r14, {limit}",
    "jae 2f",
    load_nth!(),
    "add r14, 32",
    next_s1!(1),
    slow_s0!(),
}, limit = STACK_LIMIT * 32, n = OP - op::DUP1 + 1);

handler!(dup_s1 {
    charge!(),
    ".if {n} > 1",
    "cmp r14, 32 * {n}",
    "jb 2f",
    ".endif",
    "cmp r14, {limit}",
    "jae 2f",
    spill!(),
    // The top word is the first word now.
    ".if {n} > 1",
    load_nth!(),
    ".endif",
    "add r14, 32",
    next_s1!(1),
    slow_s1!(),
}, limit = STACK_LIMIT * 32, n = OP - op::DUP1 + 1);

handler!(swap_s0 {
    charge!(),
    "cmp r14, 32 * {n} + 32",
    "jb 2f",
    "mov r8, qword ptr [r13 + r14 - 32 * {n} - 32]",
    "mov rax, qword ptr [r13 + r14 - 32]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 32], rax",
    "mov r9, qword ptr [r13 + r14 - 32 * {n} - 24]",
    "mov rax, qword ptr [r13 + r14 - 24]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 24], rax",
    "mov r10, qword ptr [r13 + r14 - 32 * {n} - 16]",
    "mov rax, qword ptr [r13 + r14 - 16]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 16], rax",
    "mov r11, qword ptr [r13 + r14 - 32 * {n} - 8]",
    "mov rax, qword ptr [r13 + r14 - 8]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 8], rax",
    next_s1!(1),
    slow_s0!(),
}, n = OP - op::SWAP1 + 1);

handler!(swap_s1 {
    charge!(),
    "cmp r14, 32 * {n} + 32",
    "jb 2f",
    "mov rax, qword ptr [r13 + r14 - 32 * {n} - 32]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 32], r8",
    "mov r8, rax",
    "mov rax, qword ptr [r13 + r14 - 32 * {n} - 24]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 24], r9",
    "mov r9, rax",
    "mov rax, qword ptr [r13 + r14 - 32 * {n} - 16]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 16], r10",
    "mov r10, rax",
    "mov rax, qword ptr [r13 + r14 - 32 * {n} - 8]",
    "mov qword ptr [r13 + r14 - 32 * {n} - 8], r11",
    "mov r11, rax",
    next_s1!(1),
    slow_s1!(),
}, n = OP - op::SWAP1 + 1);

/// The s1 entry of a defined opcode without hand-written handlers: writes the top word back and
/// runs the Rust handler. One copy per opcode gives each indirect jump a single target.
#[unsafe(naked)]
#[rustc_align(16)]
extern "rust-preserve-none" fn spill<T: EvmTypesHost, const OP: u8>(
    _pc: Pc,
    _stack: RawStack<'_>,
    _remaining_gas: RemainingGas,
    _state: &mut InterpreterState<'_, '_, T>,
    _instructions: *const (),
) {
    naked_asm!(
        ".cfi_startproc",
        spill!(),
        "jmp qword ptr [rsi - {rust}]",
        ".cfi_endproc",
        rust = const rust(OP),
    )
}

/// The s1 entry of an undefined opcode: writes the top word back and runs the Rust handler of the
/// opcode at the program counter.
#[unsafe(naked)]
#[rustc_align(16)]
extern "rust-preserve-none" fn spill_any<T: EvmTypesHost>(
    _pc: Pc,
    _stack: RawStack<'_>,
    _remaining_gas: RemainingGas,
    _state: &mut InterpreterState<'_, '_, T>,
    _instructions: *const (),
) {
    naked_asm!(
        ".cfi_startproc",
        spill!(),
        "movzx eax, byte ptr [r12]",
        "jmp qword ptr [rsi + 8 * rax - 2048]",
        ".cfi_endproc",
    )
}
