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

use super::TailInstrFn;
use crate::{
    EvmTypesHost,
    bytecode::JumpTableRef,
    constants::STACK_LIMIT,
    interpreter::{
        BytecodeRef, Gas, Interpreter, InterpreterState, Memory, Pc, RawStack, gas::RemainingGas,
        op,
    },
};
use alloc::vec::Vec;
use core::{arch::naked_asm, marker::PhantomData, mem::offset_of, ptr};

/// Size of a table section in bytes.
const SECTION: usize = 256 * size_of::<usize>();

/// Returns the s0 and s1 handlers of `opcode` and their static gas, if it has hand-written ones.
pub(super) const fn handlers<T: EvmTypesHost>(
    opcode: u8,
) -> Option<(TailInstrFn<T>, TailInstrFn<T>, u16)> {
    macro_rules! family {
        ($s0:ident, $s1:ident, $first:expr, $($n:literal)*) => {
            match opcode - $first + 1 {
                $($n => Some(($s0::<T, $n>, $s1::<T, $n>)),)*
                _ => unreachable!(),
            }
        };
    }

    let handlers: Option<(TailInstrFn<T>, TailInstrFn<T>)> = match opcode {
        op::ADD => Some((add_s0::<T>, add_s1::<T>)),
        op::SUB => Some((sub_s0::<T>, sub_s1::<T>)),
        op::LT => Some((lt_s0::<T>, lt_s1::<T>)),
        op::GT => Some((gt_s0::<T>, gt_s1::<T>)),
        op::SLT => Some((slt_s0::<T>, slt_s1::<T>)),
        op::SGT => Some((sgt_s0::<T>, sgt_s1::<T>)),
        op::EQ => Some((eq_s0::<T>, eq_s1::<T>)),
        op::ISZERO => Some((iszero_s0::<T>, iszero_s1::<T>)),
        op::AND => Some((and_s0::<T>, and_s1::<T>)),
        op::OR => Some((or_s0::<T>, or_s1::<T>)),
        op::XOR => Some((xor_s0::<T>, xor_s1::<T>)),
        op::NOT => Some((not_s0::<T>, not_s1::<T>)),
        op::SHL => Some((shl_s0::<T>, shl_s1::<T>)),
        op::SHR => Some((shr_s0::<T>, shr_s1::<T>)),
        op::CALLDATALOAD => Some((calldataload_s0::<T>, calldataload_s1::<T>)),
        op::CALLDATASIZE => Some((calldatasize_s0::<T>, calldatasize_s1::<T>)),
        op::POP => Some((pop_s0::<T>, pop_s1::<T>)),
        op::MLOAD => Some((mload_s0::<T>, mload_s1::<T>)),
        op::MSTORE => Some((mstore_s0::<T>, mstore_s1::<T>)),
        op::JUMP => Some((jump_s0::<T>, jump_s1::<T>)),
        op::JUMPI => Some((jumpi_s0::<T>, jumpi_s1::<T>)),
        op::GAS => Some((gas_s0::<T>, gas_s1::<T>)),
        op::JUMPDEST => Some((jumpdest_s0::<T>, jumpdest_s1::<T>)),
        op::PUSH0 => Some((push0_s0::<T>, push0_s1::<T>)),
        op::PUSH1..=op::PUSH32 => family!(
            push_s0, push_s1, op::PUSH1,
            1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32
        ),
        op::DUP1..=op::DUP16 => {
            family!(dup_s0, dup_s1, op::DUP1, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)
        }
        op::SWAP1..=op::SWAP16 => {
            family!(swap_s0, swap_s1, op::SWAP1, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)
        }
        _ => None,
    };
    match handlers {
        Some((s0, s1)) => Some((s0, s1, static_gas(opcode))),
        None => None,
    }
}

/// Returns the static gas the handler of `opcode` charges.
const fn static_gas(opcode: u8) -> u16 {
    match opcode {
        op::JUMPDEST => 1,
        op::CALLDATASIZE | op::POP | op::GAS | op::PUSH0 => 2,
        op::JUMP => 8,
        op::JUMPI => 10,
        _ => 3,
    }
}

/// Returns the distance from the s0 section back to the Rust handler of `opcode`.
const fn rust(opcode: u8) -> usize {
    SECTION - opcode as usize * size_of::<usize>()
}

/// Returns the offset of the word that holds `value` in `words`, a value's layout. Fails to compile
/// unless exactly one word holds it and the others hold zero or `other`.
const fn word_offset<const N: usize>(words: [usize; N], value: usize, other: usize) -> usize {
    let mut found = None;
    let mut i = 0;
    while i < N {
        if words[i] == value {
            assert!(found.is_none());
            found = Some(i);
        } else {
            assert!(words[i] == 0 || words[i] == other);
        }
        i += 1;
    }
    found.unwrap() * size_of::<usize>()
}

/// Offset of the pointer in a `Vec<u8>`, whose layout std does not specify. An empty vector holds
/// a dangling pointer of address 1 and zero capacity and length.
const VEC_PTR: usize = word_offset::<3>(
    // SAFETY: A vector is three words, which hold no pointer with provenance when it is empty.
    unsafe { core::mem::transmute::<Vec<u8>, [usize; 3]>(Vec::new()) },
    1,
    0,
);

/// A slice of length 7 at a dangling address of 1.
const SLICE: *const [u8] = ptr::slice_from_raw_parts(ptr::dangling::<u8>(), 7);

/// Offset of the pointer in a `&[u8]`, whose layout Rust does not specify.
// SAFETY: A slice pointer is two words, and this one has no provenance.
const SLICE_PTR: usize =
    word_offset::<2>(unsafe { core::mem::transmute::<*const [u8], [usize; 2]>(SLICE) }, 1, 7);

/// Offset of the length in a `&[u8]`.
// SAFETY: As above.
const SLICE_LEN: usize =
    word_offset::<2>(unsafe { core::mem::transmute::<*const [u8], [usize; 2]>(SLICE) }, 7, 1);

/// Offsets of the interpreter fields that the handlers read.
struct Offsets<T>(PhantomData<T>);

impl<T: EvmTypesHost> Offsets<T> {
    const MEMORY: usize =
        offset_of!(Interpreter<'static, 'static, T>, memory) + Memory::DATA_OFFSET + VEC_PTR;
    const MEMORY_WORDS: usize =
        offset_of!(Interpreter<'static, 'static, T>, gas) + Gas::MEMORY_WORDS_OFFSET;
    const INPUT: usize = Interpreter::<'static, 'static, T>::input_offset() + SLICE_PTR;
    const INPUT_LEN: usize = Interpreter::<'static, 'static, T>::input_offset() + SLICE_LEN;
    const VIEW: usize = Interpreter::<'static, 'static, T>::bytecode_ref_offset();
    const CODE: usize = Self::VIEW + BytecodeRef::BASE_OFFSET;
    const JUMP_TABLE: usize =
        Self::VIEW + BytecodeRef::JUMP_TABLE_OFFSET + JumpTableRef::BASE_OFFSET;
    const BIT_LEN: usize =
        Self::VIEW + BytecodeRef::JUMP_TABLE_OFFSET + JumpTableRef::BIT_LEN_OFFSET;
}

/// Defines a handler with the signature of the Rust handlers.
macro_rules! handler {
    (
        $(#[$attr:meta])*
        $name:ident $(<const $c:ident: $ct:ty>)? [$align:literal] { $($asm:expr),* $(,)? }
        $(, $k:ident = $v:expr)* $(,)?
    ) => {
        $(#[$attr])*
        #[unsafe(naked)]
        #[rustc_align($align)]
        pub(super) extern "rust-preserve-none" fn $name<T: EvmTypesHost $(, const $c: $ct)?>(
            _pc: Pc,
            _stack: RawStack<'_>,
            _remaining_gas: RemainingGas,
            _state: &mut InterpreterState<'_, '_, T>,
            _instructions: *const (),
        ) {
            naked_asm!(".cfi_startproc", $($asm,)* ".cfi_endproc", $($k = const $v,)*)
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
            "jmp qword ptr [rsi + 8 * rax + {section}]",
        )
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

/// Sets the top word to zero.
macro_rules! zero {
    () => {
        "xor r8d, r8d
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d"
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

/// Defines the s0 and s1 handlers of a binary operation that combines the top word with the next
/// limb by limb, the top word being the left operand.
macro_rules! binary {
    ($s0:ident, $s1:ident, $op:expr, $i0:literal, $i1:literal, $i2:literal, $i3:literal) => {
        handler!($s0 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            fill!(),
            binary!(@body $i0, $i1, $i2, $i3),
            next_s1!(1),
            slow_s0!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);

        handler!($s1 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            binary!(@body $i0, $i1, $i2, $i3),
            next_s1!(1),
            slow_s1!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);
    };
    (@body $i0:literal, $i1:literal, $i2:literal, $i3:literal) => {
        concat!(
            $i0, " r8, qword ptr [r13 + r14 - 64]\n",
            $i1, " r9, qword ptr [r13 + r14 - 56]\n",
            $i2, " r10, qword ptr [r13 + r14 - 48]\n",
            $i3, " r11, qword ptr [r13 + r14 - 40]\n",
            "sub r14, 32",
        )
    };
}

binary!(add_s0, add_s1, op::ADD, "add", "adc", "adc", "adc");
binary!(sub_s0, sub_s1, op::SUB, "sub", "sbb", "sbb", "sbb");
binary!(and_s0, and_s1, op::AND, "and", "and", "and", "and");
binary!(or_s0, or_s1, op::OR, "or", "or", "or", "or");
binary!(xor_s0, xor_s1, op::XOR, "xor", "xor", "xor", "xor");

/// Sets the top word to the flag condition `$cc` and pops the next word.
macro_rules! set_bool {
    ($cc:literal) => {
        concat!(
            "set",
            $cc,
            " al\n",
            "movzx r8d, al\n",
            "xor r9d, r9d\n",
            "xor r10d, r10d\n",
            "xor r11d, r11d\n",
            "sub r14, 32",
        )
    };
}

/// Defines the s0 and s1 handlers of a comparison: `$body` sets the flags from the top word and
/// the next one, and `$cc` is the condition that makes the result 1.
macro_rules! compare {
    ($s0:ident, $s1:ident, $op:expr, $cc:literal, $body:expr) => {
        handler!($s0 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            fill!(),
            $body,
            set_bool!($cc),
            next_s1!(1),
            slow_s0!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);

        handler!($s1 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            $body,
            set_bool!($cc),
            next_s1!(1),
            slow_s1!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);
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

compare!(lt_s0, lt_s1, op::LT, "b", top_minus_next!());
compare!(gt_s0, gt_s1, op::GT, "b", next_minus_top!());
compare!(slt_s0, slt_s1, op::SLT, "l", top_minus_next!());
compare!(sgt_s0, sgt_s1, op::SGT, "l", next_minus_top!());
compare!(
    eq_s0,
    eq_s1,
    op::EQ,
    "e",
    "xor r8, qword ptr [r13 + r14 - 64]
    xor r9, qword ptr [r13 + r14 - 56]
    xor r10, qword ptr [r13 + r14 - 48]
    xor r11, qword ptr [r13 + r14 - 40]
    or r8, r9
    or r10, r11
    or r8, r10"
);

/// Sets the top word to whether it is zero.
macro_rules! iszero {
    () => {
        "or r8, r9
        or r10, r11
        or r8, r10
        sete al
        movzx r8d, al
        xor r9d, r9d
        xor r10d, r10d
        xor r11d, r11d"
    };
}

handler!(iszero_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    fill!(),
    iszero!(),
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::ISZERO), rust = rust(op::ISZERO), section = SECTION);

handler!(iszero_s1 [64] {
    charge!(),
    iszero!(),
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::ISZERO), rust = rust(op::ISZERO), section = SECTION);

/// Defines the s0 and s1 handlers of a shift of the next word by the top word: `$words` moves the
/// limbs in `r8` to `r11` by 128 bits when `ZF` is clear and then by 64 bits, with `rdx` zero, and
/// `$bits` shifts them by `cl`.
macro_rules! shift {
    ($s0:ident, $s1:ident, $op:expr, $words:expr, $bits:expr) => {
        handler!($s0 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            "mov rax, qword ptr [r13 + r14 - 24]",
            "or rax, qword ptr [r13 + r14 - 16]",
            "or rax, qword ptr [r13 + r14 - 8]",
            "jnz 3f",
            "mov rcx, qword ptr [r13 + r14 - 32]",
            "cmp rcx, 256",
            "jae 3f",
            shift!(@body $words, $bits),
            slow_s0!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);

        handler!($s1 [64] {
            charge!(),
            "cmp r14, 64",
            "jb 2f",
            "mov rax, r9",
            "or rax, r10",
            "or rax, r11",
            "jnz 3f",
            "mov rcx, r8",
            "cmp rcx, 256",
            "jae 3f",
            shift!(@body $words, $bits),
            slow_s1!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION);
    };
    // Shifts by `rcx` below 256, or sets the result to zero at label 3.
    (@body $words:expr, $bits:expr) => {
        concat!(
            "mov r8, qword ptr [r13 + r14 - 64]
            mov r9, qword ptr [r13 + r14 - 56]
            mov r10, qword ptr [r13 + r14 - 48]
            mov r11, qword ptr [r13 + r14 - 40]
            xor edx, edx
            test cl, 128\n",
            $words, "\n",
            $bits, "\n",
            "sub r14, 32\n",
            next_s1!(1), "\n",
            "3:\n",
            zero!(), "\n",
            "sub r14, 32\n",
            next_s1!(1),
        )
    };
}

shift!(
    shl_s0,
    shl_s1,
    op::SHL,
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
    op::SHR,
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

/// Inverts the top word.
macro_rules! not {
    () => {
        "not r8
        not r9
        not r10
        not r11"
    };
}

handler!(not_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    fill!(),
    not!(),
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::NOT), rust = rust(op::NOT), section = SECTION);

handler!(not_s1 [64] {
    charge!(),
    not!(),
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::NOT), rust = rust(op::NOT), section = SECTION);

handler!(pop_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    "sub r14, 32",
    next_s0!(1),
    slow_s0!(),
}, gas = static_gas(op::POP), rust = rust(op::POP));

handler!(pop_s1 [64] {
    charge!(),
    "sub r14, 32",
    next_s0!(1),
    slow_s1!(),
}, gas = static_gas(op::POP), rust = rust(op::POP));

handler!(jumpdest_s0 [64] {
    charge!(),
    next_s0!(1),
    slow_s0!(),
}, gas = static_gas(op::JUMPDEST), rust = rust(op::JUMPDEST));

handler!(jumpdest_s1 [64] {
    charge!(),
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::JUMPDEST), rust = rust(op::JUMPDEST), section = SECTION);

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

/// Checks that the high limbs of the top word in memory are zero, and loads its low limb into
/// `r8`.
macro_rules! load_target {
    () => {
        "mov rax, qword ptr [r13 + r14 - 24]
        or rax, qword ptr [r13 + r14 - 16]
        or rax, qword ptr [r13 + r14 - 8]
        jnz 2f
        mov r8, qword ptr [r13 + r14 - 32]"
    };
}

/// Checks that the high limbs of the top word in registers are zero.
macro_rules! check_target {
    () => {
        "mov rax, r9
        or rax, r10
        or rax, r11
        jnz 2f"
    };
}

/// Sets the flags from whether the second word is zero.
macro_rules! test_cond {
    () => {
        "mov rax, qword ptr [r13 + r14 - 64]
        or rax, qword ptr [r13 + r14 - 56]
        or rax, qword ptr [r13 + r14 - 48]
        or rax, qword ptr [r13 + r14 - 40]"
    };
}

/// Dispatches the instruction at the program counter, in s0.
macro_rules! jump_s0 {
    () => {
        "movzx eax, byte ptr [r12]
        jmp qword ptr [rsi + 8 * rax]"
    };
}

handler!(jump_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    load_target!(),
    jump_to_r8!(),
    "sub r14, 32",
    jump_s0!(),
    slow_s0!(),
}, gas = static_gas(op::JUMP), rust = rust(op::JUMP), code = Offsets::<T>::CODE,
    jump_table = Offsets::<T>::JUMP_TABLE, bit_len = Offsets::<T>::BIT_LEN);

handler!(jump_s1 [64] {
    charge!(),
    check_target!(),
    jump_to_r8!(),
    "sub r14, 32",
    jump_s0!(),
    slow_s1!(),
}, gas = static_gas(op::JUMP), rust = rust(op::JUMP), code = Offsets::<T>::CODE,
    jump_table = Offsets::<T>::JUMP_TABLE, bit_len = Offsets::<T>::BIT_LEN);

handler!(jumpi_s0 [64] {
    charge!(),
    "cmp r14, 64",
    "jb 2f",
    test_cond!(),
    "jz 3f",
    load_target!(),
    jump_to_r8!(),
    "sub r14, 64",
    jump_s0!(),
    "3:",
    "sub r14, 64",
    next_s0!(1),
    slow_s0!(),
}, gas = static_gas(op::JUMPI), rust = rust(op::JUMPI), code = Offsets::<T>::CODE,
    jump_table = Offsets::<T>::JUMP_TABLE, bit_len = Offsets::<T>::BIT_LEN);

handler!(jumpi_s1 [64] {
    charge!(),
    "cmp r14, 64",
    "jb 2f",
    test_cond!(),
    "jz 3f",
    check_target!(),
    jump_to_r8!(),
    "sub r14, 64",
    jump_s0!(),
    "3:",
    "sub r14, 64",
    next_s0!(1),
    slow_s1!(),
}, gas = static_gas(op::JUMPI), rust = rust(op::JUMPI), code = Offsets::<T>::CODE,
    jump_table = Offsets::<T>::JUMP_TABLE, bit_len = Offsets::<T>::BIT_LEN);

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

/// Stores the second word big-endian at `rcx + r8` and pops both words.
macro_rules! store_be_word {
    () => {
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
        sub r14, 64"
    };
}

handler!(mload_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    load_target!(),
    memory_word!(),
    load_be_word!(),
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::MLOAD), rust = rust(op::MLOAD), section = SECTION,
    memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS);

handler!(mload_s1 [64] {
    charge!(),
    check_target!(),
    memory_word!(),
    load_be_word!(),
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::MLOAD), rust = rust(op::MLOAD), section = SECTION,
    memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS);

handler!(mstore_s0 [64] {
    charge!(),
    "cmp r14, 64",
    "jb 2f",
    load_target!(),
    memory_word!(),
    store_be_word!(),
    next_s0!(1),
    slow_s0!(),
}, gas = static_gas(op::MSTORE), rust = rust(op::MSTORE),
    memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS);

handler!(mstore_s1 [64] {
    charge!(),
    "cmp r14, 64",
    "jb 2f",
    check_target!(),
    memory_word!(),
    store_be_word!(),
    next_s0!(1),
    slow_s1!(),
}, gas = static_gas(op::MSTORE), rust = rust(op::MSTORE),
    memory = Offsets::<T>::MEMORY, memory_words = Offsets::<T>::MEMORY_WORDS);

/// Checks that `r8` to `r8 + 32` is in the input, and loads the input pointer into `rcx`.
macro_rules! input_word {
    () => {
        "mov rax, r8
        add rax, 32
        jc 2f
        cmp rax, qword ptr [rdi + {input_len}]
        ja 2f
        mov rcx, qword ptr [rdi + {input}]"
    };
}

handler!(calldataload_s0 [64] {
    charge!(),
    "test r14, r14",
    "jz 2f",
    load_target!(),
    input_word!(),
    load_be_word!(),
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::CALLDATALOAD), rust = rust(op::CALLDATALOAD), section = SECTION,
    input = Offsets::<T>::INPUT, input_len = Offsets::<T>::INPUT_LEN);

handler!(calldataload_s1 [64] {
    charge!(),
    check_target!(),
    input_word!(),
    load_be_word!(),
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::CALLDATALOAD), rust = rust(op::CALLDATALOAD), section = SECTION,
    input = Offsets::<T>::INPUT, input_len = Offsets::<T>::INPUT_LEN);

/// Defines the s0 and s1 handlers of an instruction that pushes `$value`, which sets the low
/// limb `r8`.
macro_rules! push_value {
    ($s0:ident, $s1:ident, $op:expr, $value:expr $(, $k:ident = $v:expr)*) => {
        handler!($s0 [64] {
            charge!(),
            "cmp r14, {limit}",
            "jae 2f",
            $value,
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "add r14, 32",
            next_s1!(1),
            slow_s0!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION, limit = STACK_LIMIT * 32
            $(, $k = $v)*);

        handler!($s1 [64] {
            charge!(),
            "cmp r14, {limit}",
            "jae 2f",
            spill!(),
            $value,
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "add r14, 32",
            next_s1!(1),
            slow_s1!(),
        }, gas = static_gas($op), rust = rust($op), section = SECTION, limit = STACK_LIMIT * 32
            $(, $k = $v)*);
    };
}

push_value!(
    calldatasize_s0,
    calldatasize_s1,
    op::CALLDATASIZE,
    "mov r8, qword ptr [rdi + {input_len}]",
    input_len = Offsets::<T>::INPUT_LEN
);
push_value!(gas_s0, gas_s1, op::GAS, "mov r8, r15");

handler!(push0_s0 [64] {
    charge!(),
    "cmp r14, {limit}",
    "jae 2f",
    zero!(),
    "add r14, 32",
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::PUSH0), rust = rust(op::PUSH0), section = SECTION,
    limit = STACK_LIMIT * 32);

handler!(push0_s1 [64] {
    charge!(),
    "cmp r14, {limit}",
    "jae 2f",
    spill!(),
    zero!(),
    "add r14, 32",
    next_s1!(1),
    slow_s1!(),
}, gas = static_gas(op::PUSH0), rust = rust(op::PUSH0), section = SECTION,
    limit = STACK_LIMIT * 32);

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

handler!(push_s0<const N: usize> [64] {
    charge!(),
    "cmp r14, {limit}",
    "jae 2f",
    load_immediate!(),
    "add r14, 32",
    next_s1!("{n} + 1"),
    slow_s0!(),
}, gas = static_gas(op::PUSH1), rust = rust(op::PUSH1 + N as u8 - 1), section = SECTION,
    limit = STACK_LIMIT * 32, n = N);

handler!(push_s1<const N: usize> [64] {
    charge!(),
    "cmp r14, {limit}",
    "jae 2f",
    spill!(),
    load_immediate!(),
    "add r14, 32",
    next_s1!("{n} + 1"),
    slow_s1!(),
}, gas = static_gas(op::PUSH1), rust = rust(op::PUSH1 + N as u8 - 1), section = SECTION,
    limit = STACK_LIMIT * 32, n = N);

/// Loads the `{n}`th word from the top, counting the top word as the first, into the top word.
macro_rules! load_nth {
    () => {
        "mov r8, qword ptr [r13 + r14 - 32 * {n}]
        mov r9, qword ptr [r13 + r14 - 32 * {n} + 8]
        mov r10, qword ptr [r13 + r14 - 32 * {n} + 16]
        mov r11, qword ptr [r13 + r14 - 32 * {n} + 24]"
    };
}

handler!(dup_s0<const N: usize> [64] {
    charge!(),
    "cmp r14, 32 * {n}",
    "jb 2f",
    "cmp r14, {limit}",
    "jae 2f",
    load_nth!(),
    "add r14, 32",
    next_s1!(1),
    slow_s0!(),
}, gas = static_gas(op::DUP1), rust = rust(op::DUP1 + N as u8 - 1), section = SECTION,
    limit = STACK_LIMIT * 32, n = N);

handler!(dup_s1<const N: usize> [64] {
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
}, gas = static_gas(op::DUP1), rust = rust(op::DUP1 + N as u8 - 1), section = SECTION,
    limit = STACK_LIMIT * 32, n = N);

handler!(swap_s0<const N: usize> [64] {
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
}, gas = static_gas(op::SWAP1), rust = rust(op::SWAP1 + N as u8 - 1), section = SECTION, n = N);

handler!(swap_s1<const N: usize> [64] {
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
}, gas = static_gas(op::SWAP1), rust = rust(op::SWAP1 + N as u8 - 1), section = SECTION, n = N);

handler!(
    /// The s1 entry of an opcode without hand-written handlers: writes the top word back and runs
    /// the Rust handler.
    spill<const OP: u8> [16] {
        spill!(),
        "jmp qword ptr [rsi - {rust}]",
    }, rust = rust(OP)
);
