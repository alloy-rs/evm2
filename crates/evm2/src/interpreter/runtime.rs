use super::{
    BytecodeRef, Gas, Host, InstrStop, Memory, Message, MessageInput, Pc, Result, StackBacking,
    StackMut, StackRef, Word,
};
use crate::{
    EvmTypesHost, ExecutionConfig, ExecutionError, HostError, SpecId, Version,
    bytecode::Bytecode,
    evm::inspector::{Inspector, OpcodeSet},
    interpreter::{
        dispatch::{self, InstrTable},
        opcode::OpCode,
        private::HookToken,
    },
    tier, trustme,
    version::{EvmFeatures, GasParams},
};
use alloc::{boxed::Box, format, vec::Vec};
use alloy_primitives::{Address, B256, Bytes};
use core::{fmt, hint::cold_path, mem::DropGuard, ops::Range, ptr::NonNull};
use derive_where::derive_where;

/// Instruction table for a sparse set of stepped opcodes.
#[cfg(tco)]
struct SparseTable<T: EvmTypesHost> {
    /// The stepped opcodes.
    steps: OpcodeSet,
    /// The config's inspect table the entries at `steps` came from.
    source: *const InstrTable<T>,
    instructions: InstrTable<T>,
}

/// EVM interpreter.
#[derive_where(Debug)]
pub struct Interpreter<'frame, 'host, T: EvmTypesHost> {
    // Borrowed from the frame's message rather than cloned: a per-frame `Arc` clone writes the
    // shared refcount next to the read-mostly bytecode, which bounces between last-level caches
    // when threads on several of them run the same contracts.
    pub(in crate::interpreter) bytecode: &'frame Bytecode,
    // Borrows the immutable allocations of `bytecode`. Cleared before replacing it; accessors
    // must shorten the erased lifetime to the borrow of this interpreter.
    bytecode_ref: Option<BytecodeRef<'static>>,
    pub(in crate::interpreter) memory: Memory,
    pub(in crate::interpreter) return_data: Bytes,

    pub(in crate::interpreter) pc: *const u8,
    output: Range<u32>,
    #[derive_where(skip)]
    message: Option<&'frame Message<T>>,
    /// The bytes of the message's input: the message's own bytes, or the caller's memory for an
    /// input that is a range of it, with the lifetime erased. The suspended caller does not change
    /// its memory until this frame returns.
    pub(in crate::interpreter) input: &'frame [u8],
    /// The number [`Evm`](crate::Evm) gave this frame when it entered it, which tells a range of
    /// this frame's memory from one of another frame. Zero for a frame that `Evm` does not run.
    frame: u64,
    /// The frame that ran when [`Evm`](crate::Evm) entered this frame, which is suspended until
    /// this frame returns. `None` for the outermost frame and for a frame that `Evm` does not run.
    #[derive_where(skip)]
    parent: Option<NonNull<Interpreter<'static, 'static, T>>>,
    pub(in crate::interpreter) host: Option<NonNull<T::Host<'host>>>,
    inspector: Option<NonNull<dyn Inspector<T> + 'host>>,
    /// Opcodes the inspector steps on the table this frame runs on.
    steps: OpcodeSet,
    /// Whether the inspector's config changed while the last `hooked` instruction ran. The frame
    /// leaves the dispatch after the instruction and continues on the table for the new config.
    reload: bool,
    /// Whether `pc` points into the copy of the bytecode with superinstructions, which holds
    /// opcodes that the dispatch runs as the sequences they stand for. `bytecode_ref` goes on
    /// showing the bytecode.
    superinstructions: bool,
    /// Whether a hook took the host from this frame and marked it as running a hook, which the
    /// frame clears when the hook returns or unwinds out of `run_inspect`.
    lent_host: bool,
    /// The last sparse inspected run's step set, the config table it was built from, and the
    /// table.
    #[cfg(tco)]
    #[derive_where(skip)]
    inspect_table: Option<Box<SparseTable<T>>>,
    pub(in crate::interpreter) stack_len: usize,
    #[derive_where(skip)]
    pub(in crate::interpreter) stack: Box<StackBacking>,

    pub(in crate::interpreter) gas: Gas,
    pub(in crate::interpreter) result: Result,
    error: Option<ExecutionError>,
    spec: SpecId,
    features: EvmFeatures,
    is_static: bool,
    /// Whether [`Self::call_input`] returns a range of memory. Set only for frames that
    /// [`Evm`](crate::Evm) runs, which resolves the range against this frame's memory.
    lends_memory: bool,
}

// SAFETY: The interpreter's internal pointers are always valid. `pc` and `bytecode_ref` point into
// the frame's immutable bytecode and its jump table. Frame-local references are cleared before
// pooling, and host/inspector pointers are installed for
// execution and not used after the owning execution context is gone. The `Sync` bounds make the
// retained shared frame references safe to transfer between threads.
unsafe impl<T> Send for Interpreter<'_, '_, T>
where
    T: EvmTypesHost,
    T::MessageExt: Sync,
{
}

impl<'frame, 'host, T: EvmTypesHost> Interpreter<'frame, 'host, T> {
    /// Creates an interpreter from a frame-local message, which carries the bytecode to run.
    pub fn new(message: &'frame Message<T>) -> Self {
        // SAFETY: `MaybeUninit<Word>` does not need initialization.
        let stack = unsafe { Box::new_uninit().assume_init() };
        Self::with_buffers(message, stack, Memory::new())
    }

    /// Creates an interpreter for `message` that runs on the given operand stack and memory.
    fn with_buffers(message: &'frame Message<T>, stack: Box<StackBacking>, memory: Memory) -> Self {
        // SAFETY: Calling init right after.
        let mut interp = unsafe { Self::uninit(stack, memory) };
        interp.init(message);
        interp
    }

    /// # Safety
    ///
    /// Must call `init` before use.
    unsafe fn uninit(stack: Box<StackBacking>, memory: Memory) -> Self {
        let bytecode = <&Bytecode>::default();
        Self {
            pc: bytecode.original_byte_slice().as_ptr(),
            bytecode,
            bytecode_ref: None,
            stack_len: 0,
            gas: Gas::new(0),
            memory,
            result: Ok(()),
            error: None,
            output: 0..0,
            message: None,
            input: &[],
            frame: 0,
            parent: None,
            is_static: false,
            lends_memory: false,
            return_data: Bytes::new(),
            host: None,
            inspector: None,
            steps: OpcodeSet::EMPTY,
            reload: false,
            superinstructions: false,
            lent_host: false,
            #[cfg(tco)]
            inspect_table: None,
            spec: SpecId::DEFAULT,
            features: EvmFeatures::empty(),
            stack,
        }
    }

    /// Initializes this interpreter for a new frame, retaining reusable allocations.
    fn init(&mut self, message: &'frame Message<T>) {
        let gas_limit = message.gas_limit;
        let is_static = message.is_static();
        self.set_bytecode(&message.code);
        self.stack_len = 0;
        self.gas = Gas::new_with_execution_gas_and_reservoir(gas_limit, message.reservoir);
        self.memory.clear();
        self.result = Ok(());
        self.error = None;
        self.output = 0..0;
        self.message = Some(message);
        self.input = message.input.as_owned().map_or(&[][..], |input| &input[..]);
        self.is_static = is_static;
        self.lends_memory = false;
        self.frame = 0;
        self.return_data = Bytes::new();
    }

    /// Points the interpreter at `bytecode` and resets the program counter and the cached view.
    pub(crate) fn set_bytecode(&mut self, bytecode: &'frame Bytecode) {
        self.pc = bytecode.bytes_slice().as_ptr();
        self.bytecode_ref = None;
        self.superinstructions = false;
        self.bytecode = bytecode;
    }

    pub(crate) fn clear_frame_refs(&mut self) {
        self.bytecode = Default::default();
        self.bytecode_ref = None;
        self.superinstructions = false;
        self.message = None;
        self.input = &[];
        self.parent = None;
        self.host = None;
        self.inspector = None;
    }

    #[cfg(test)]
    pub(crate) fn into_parts(self) -> (Box<StackBacking>, usize, Gas, Memory, Range<u32>) {
        (self.stack, self.stack_len, self.gas, self.memory, self.output)
    }

    /// Returns output produced by `RETURN` or `REVERT`.
    #[inline]
    pub fn output(&self) -> &[u8] {
        let start = self.output.start as usize;
        self.memory.slice(start, self.output.len())
    }

    /// Returns the current frame output memory range.
    #[inline]
    pub const fn output_range(&self) -> &Range<u32> {
        &self.output
    }

    /// Sets the current frame output memory range.
    #[inline]
    pub const fn set_output(&mut self, output: Range<u32>) {
        self.output = output;
    }

    /// Returns the current bytecode-relative program counter.
    #[inline]
    pub fn pc(&self) -> usize {
        // SAFETY: `pc` is always in bounds of the bytes that `base` starts.
        unsafe { self.pc.offset_from(self.base()) as usize }
    }

    /// Returns the start of the bytes that `pc` points into: those of the bytecode, or of its copy
    /// with superinstructions.
    #[inline]
    fn base(&self) -> *const u8 {
        match &self.bytecode_ref {
            Some(bytecode) => bytecode.pc_base(),
            None => self.bytecode.bytes_slice().as_ptr(),
        }
    }

    /// Sets the current bytecode-relative program counter.
    ///
    /// # Panics
    ///
    /// Panics if `pc` is out of bounds of the active bytecode.
    #[inline]
    pub fn set_pc(&mut self, pc: usize) {
        assert!(pc < self.bytecode.bytes_slice().len());
        // SAFETY: `pc` is in bounds of the bytes that `base` starts, which are as long as the
        // bytecode's.
        self.pc = unsafe { self.base().add(pc) };
    }

    /// Returns the current opcode.
    #[inline]
    pub fn opcode(&self) -> u8 {
        if self.superinstructions {
            return self.bytecode.bytes_slice()[self.pc()];
        }
        // SAFETY: `pc` is always in bounds of `bytecode`.
        unsafe { *self.pc }
    }

    /// Returns the active bytecode.
    #[inline]
    pub fn bytecode(&self) -> BytecodeRef<'_> {
        self.bytecode_ref.unwrap_or_else(|| BytecodeRef::new(self.bytecode))
    }

    /// Returns the original active bytecode bytes.
    #[inline]
    pub fn original_bytecode(&self) -> Bytes {
        self.bytecode.original_bytes()
    }

    /// Returns the original active bytecode as a byte slice.
    #[inline]
    pub fn original_bytecode_slice(&self) -> &'frame [u8] {
        self.bytecode.original_byte_slice()
    }

    /// Returns the frame's active bytecode, padded and analyzed, which outlives the borrow of the
    /// interpreter.
    #[inline]
    pub const fn active_bytecode(&self) -> &'frame Bytecode {
        self.bytecode
    }

    /// Calculates or returns the cached hash of the original active bytecode.
    #[inline]
    pub fn original_bytecode_hash(&self) -> B256 {
        self.bytecode.hash_slow()
    }

    /// Returns the current operand stack.
    #[inline]
    pub const fn stack(&self) -> StackRef<'_> {
        StackRef::new(&self.stack, self.stack_len)
    }

    /// Returns the current mutable operand stack.
    #[inline]
    pub const fn stack_mut(&mut self) -> StackMut<'_> {
        StackMut { stack: &mut self.stack, len: &mut self.stack_len }
    }

    /// Returns the current gas state.
    #[inline]
    pub const fn gas(&self) -> Gas {
        self.gas
    }

    /// Returns a reference to the current gas state.
    #[inline]
    pub const fn gas_mut(&mut self) -> &mut Gas {
        &mut self.gas
    }

    /// Sets the current interpreter gas state.
    #[inline]
    pub const fn set_gas(&mut self, gas: Gas) {
        self.gas = gas;
    }

    /// Returns the current linear memory.
    #[inline]
    pub const fn memory(&self) -> &Memory {
        &self.memory
    }

    /// Returns the current mutable linear memory.
    #[inline]
    pub const fn memory_mut(&mut self) -> &mut Memory {
        &mut self.memory
    }

    /// Returns the range of memory at `offset` of `len` bytes as the input of a call message: a
    /// range of this frame's memory when this frame is run by [`Evm`](crate::Evm), and a copy
    /// otherwise.
    ///
    /// The range is only meaningful for the host that runs this frame, which reads it from this
    /// frame's memory when it executes the message, so it must be in bounds of memory.
    #[inline]
    #[doc(hidden)]
    pub fn call_input(&self, offset: usize, len: usize) -> MessageInput {
        if len == 0 {
            return MessageInput::default();
        }
        if !self.lends_memory {
            return Bytes::copy_from_slice(self.memory.slice(offset, len)).into();
        }
        MessageInput::borrowed(offset..offset + len, self.frame)
    }

    /// Returns the bytes of the active message's input.
    #[inline]
    pub const fn input(&self) -> &[u8] {
        self.input
    }

    /// Returns the number [`Evm`](crate::Evm) gave this frame when it entered it.
    #[inline]
    pub(crate) const fn frame(&self) -> u64 {
        self.frame
    }

    /// Sets the number [`Evm`](crate::Evm) gave this frame when it entered it.
    #[inline]
    pub(crate) const fn set_frame(&mut self, frame: u64) {
        self.frame = frame;
    }

    /// Returns the frame that ran when [`Evm`](crate::Evm) entered this frame.
    #[inline]
    pub(crate) const fn parent(&self) -> Option<NonNull<Interpreter<'static, 'static, T>>> {
        self.parent
    }

    /// Sets the frame that ran when [`Evm`](crate::Evm) entered this frame.
    #[inline]
    pub(crate) const fn set_parent(
        &mut self,
        parent: Option<NonNull<Interpreter<'static, 'static, T>>>,
    ) {
        self.parent = parent;
    }

    /// Sets the bytes of the active message's input.
    #[inline]
    pub(crate) const fn set_input(&mut self, input: &'frame [u8]) {
        self.input = input;
    }

    /// Lets [`Self::call_input`] return ranges of this frame's memory for the rest of this frame.
    #[inline]
    pub(crate) const fn lend_memory(&mut self) {
        self.lends_memory = true;
    }

    /// Returns whether the frame runs the copy of its bytecode with superinstructions.
    #[cfg(test)]
    pub(crate) const fn has_superinstructions(&self) -> bool {
        self.superinstructions
    }

    /// Returns the current interpreter result.
    #[inline]
    pub const fn result(&self) -> Result {
        self.result
    }

    /// Sets the interpreter result.
    #[inline]
    pub const fn set_result(&mut self, result: Result) {
        self.result = result;
    }

    /// Sets the current instruction result to `stop`.
    #[inline]
    pub const fn set_stop(&mut self, stop: InstrStop) {
        self.set_result(Err(stop));
    }

    /// Returns the active frame-local call/create message.
    #[inline]
    pub const fn message(&self) -> &'frame Message<T> {
        // SAFETY: `message` is initialized before inspected execution starts.
        unsafe { self.message.unwrap_unchecked() }
    }

    #[inline]
    #[doc(hidden)]
    pub const fn message_field_offset_for_jit() -> usize {
        core::mem::offset_of!(Self, message)
    }

    /// Returns return data from the last call-like operation.
    #[inline]
    pub const fn return_data(&self) -> &Bytes {
        &self.return_data
    }

    /// Returns a mutable reference to return data from the last call-like operation.
    #[inline]
    pub const fn return_data_mut(&mut self) -> &mut Bytes {
        &mut self.return_data
    }

    /// Borrows the operand stack, linear memory, and host independently for inspection.
    #[inline]
    pub fn stack_memory_host(&mut self) -> (StackRef<'_>, &[u8], &mut T::Host<'host>) {
        // SAFETY: As in `host`, the host pointer is initialized during execution and points
        // outside the interpreter's owned stack and memory.
        let host = unsafe { self.lend_host().as_mut() };
        (self.stack(), self.memory.as_slice(), host)
    }

    /// Borrows linear memory and the host independently, so memory can be passed to the host
    /// without copying.
    #[inline]
    pub fn memory_host(&mut self) -> (&Memory, &mut T::Host<'host>) {
        // SAFETY: As in `host`, the host pointer is initialized during execution and points
        // outside the interpreter's owned memory.
        let host = unsafe { self.lend_host().as_mut() };
        (&self.memory, host)
    }

    /// Returns the host implementation.
    #[inline]
    pub fn host(&mut self) -> &mut T::Host<'host> {
        // SAFETY: `host` is initialized at the beginning of inspected execution.
        unsafe { self.lend_host().as_mut() }
    }

    /// Returns the host pointer for code outside the instructions, which under an inspector is a
    /// hook: the host then runs the messages it sends uninspected.
    ///
    /// Marks the host only if no hook already runs on it, such as an outer hook that runs this
    /// frame, so that the frame later clears only its own mark.
    #[inline]
    fn lend_host(&mut self) -> NonNull<T::Host<'host>> {
        // SAFETY: `host` is initialized at the beginning of inspected execution.
        let mut host = unsafe { self.host.unwrap_unchecked() };
        if self.inspector.is_some() && !self.lent_host {
            // SAFETY: As above.
            let was_running =
                unsafe { host.as_mut() }.replace_inspector_hook_running(true, HookToken(()));
            self.lent_host = !was_running;
        }
        host
    }

    /// Clears the mark that [`Self::lend_host`] set, after the hook that took the host returned.
    #[inline]
    fn return_lent_host(&mut self) {
        if self.lent_host {
            cold_path();
            self.lent_host = false;
            // SAFETY: `lent_host` is only set while `host` is initialized.
            unsafe { self.host.unwrap_unchecked().as_mut() }
                .replace_inspector_hook_running(false, HookToken(()));
        }
    }

    /// Returns the active base specification ID.
    #[inline]
    pub const fn spec(&self) -> SpecId {
        self.spec
    }

    /// Returns the active runtime version data.
    #[inline]
    pub fn version(&self) -> &Version {
        // SAFETY: The result is tied to `&self`, which excludes host calls through `self`.
        unsafe { self.version_detached() }
    }

    /// Returns the active runtime version data without borrowing the interpreter.
    ///
    /// # Safety
    ///
    /// The host must be initialized, and the result must not be used after the host is borrowed
    /// mutably.
    #[inline]
    unsafe fn version_detached(&self) -> &'host Version {
        unsafe { self.execution_config_detached() }.version()
    }

    /// Returns the active execution config without borrowing the interpreter.
    ///
    /// # Safety
    ///
    /// Same as [`Self::version_detached`].
    #[inline]
    unsafe fn execution_config_detached(&self) -> &'host ExecutionConfig<T> {
        unsafe { self.host.unwrap_unchecked().as_ref() }.execution_config()
    }

    /// Returns whether the active frame forbids state-changing operations.
    #[inline]
    pub const fn is_static(&self) -> bool {
        self.is_static
    }

    /// Sets the static-call flag for external execution adapters.
    #[inline]
    pub const fn set_static(&mut self, is_static: bool) {
        self.is_static = is_static;
    }

    /// Converts a host failure into an instruction stop, retaining external errors only in this
    /// frame.
    #[inline]
    pub fn fail(&mut self, error: impl Into<HostError>) -> InstrStop {
        match error.into() {
            HostError::Halt(stop) => stop,
            HostError::Execution(error) => {
                self.error = Some(error);
                InstrStop::FatalExternalError
            }
        }
    }

    /// Finishes a backend run, returning its owned error and clearing execution references.
    pub(crate) fn finish_run(&mut self, stop: InstrStop) -> Result<InstrStop, ExecutionError> {
        self.host = None;
        self.inspector = None;
        if let Some(error) = self.take_error() {
            return Err(error);
        }
        if stop.is_fatal() {
            return Err(ExecutionError::Fatal(
                "interpreter returned a fatal stop without an error".into(),
            ));
        }
        Ok(stop)
    }

    /// Runs the interpreter until it stops.
    #[inline]
    pub fn run(&mut self, host: &mut T::Host<'host>) -> Result<InstrStop, ExecutionError> {
        self.run_inner(host, None)
    }

    /// Runs the interpreter until it stops with an execution inspector.
    #[inline]
    pub fn run_inspect(
        &mut self,
        host: &mut T::Host<'host>,
        inspector: &mut (dyn Inspector<T> + 'host),
    ) -> Result<InstrStop, ExecutionError> {
        let this: *mut Self = self;
        // Clears the host's hook mark of a hook that unwinds out of the run. A hook that returns
        // clears it itself.
        // SAFETY: The run's borrow of the frame ends before the guard runs.
        let _return = DropGuard::new(this, |this| unsafe { (*this).return_lent_host() });
        // SAFETY: `this` comes from `self`, which outlives this call.
        unsafe { (*this).run_inner(host, Some(NonNull::from(inspector))) }
    }

    /// Prepares this interpreter for external execution.
    #[inline]
    #[doc(hidden)]
    pub fn prepare_run(&mut self, host: &mut T::Host<'host>) {
        if self.superinstructions {
            self.leave_superinstructions();
        }
        self.lent_host = false;
        if self.bytecode_ref.is_none() {
            // SAFETY: The view borrows immutable allocations of the frame's `Bytecode`, which
            // outlives the interpreter's `'frame` borrow, so moving the interpreter does not
            // invalidate it. `init` and `clear_frame_refs` clear the view before replacing the
            // borrow, and accessors tie the returned view to `&self`.
            let bytecode = unsafe { trustme::decouple_lt(self.bytecode) };
            self.bytecode_ref = Some(BytecodeRef::new(bytecode));
        }
        let config = host.execution_config();
        let version = config.version();
        self.memory.set_memory_limit(version.memory_limit);
        self.spec = config.base_spec_id();
        self.features = version.features;
        self.host = Some(NonNull::from(host));
        self.inspector = None;
        self.reload = false;
    }

    /// Runs the host's instruction implementation for the opcode at `pc` on the interpreter
    /// stack, which holds `stack_len` words, and returns the new stack length.
    ///
    /// Gas is read from and written to this interpreter, so the caller must keep it current.
    ///
    /// # Safety
    ///
    /// The first `stack_len` words of the stack must be initialized.
    ///
    /// # Panics
    ///
    /// Panics if [`prepare_run`](Self::prepare_run) has not run, or if `pc` or `stack_len` is out
    /// of bounds.
    #[doc(hidden)]
    pub unsafe fn run_external_instruction(
        &mut self,
        pc: usize,
        stack_len: usize,
    ) -> core::result::Result<usize, InstrStop> {
        let bytecode = self.bytecode_ref.expect("`prepare_run` must precede external instructions");
        assert!(pc < self.bytecode.original_byte_slice().len(), "pc out of bounds");
        assert!(stack_len <= StackMut::CAPACITY, "stack length out of bounds");
        let host = self.host.expect("`prepare_run` must precede external instructions");
        // SAFETY: `prepare_run` installed the host, which outlives the run.
        let config = unsafe { host.as_ref() }.execution_config();
        // SAFETY: `pc` is in bounds.
        let offset = pc;
        let mut pc = Pc::new(unsafe { bytecode.as_ptr().add(offset) });
        let instr = config.opcode_config().instruction(pc.op()).instr;
        self.stack_len = stack_len;
        let this: *mut Self = self;
        // SAFETY: Instructions must not access the stack through `InterpreterState` while the
        // separate stack view is live, as in the dispatch loop.
        let (state, mut stack) = unsafe {
            (
                InterpreterState::wrap_mut(&mut *this),
                StackMut { stack: &mut (*this).stack, len: &mut (*this).stack_len },
            )
        };
        let start = pc.as_ptr();
        instr(&mut pc, stack.reborrow(), state)?;
        // Compiled code continues at the next instruction.
        if pc.as_ptr() != start {
            return Err(self.fail_host_instruction(
                offset,
                format_args!("moved the program counter, which compiled code cannot follow"),
            ));
        }
        Ok(self.stack_len)
    }

    /// Records a fatal error for the host instruction at `pc` that compiled code cannot continue
    /// after.
    ///
    /// # Panics
    ///
    /// Panics if `pc` is out of bounds.
    #[doc(hidden)]
    pub fn fail_host_instruction(&mut self, pc: usize, detail: fmt::Arguments<'_>) -> InstrStop {
        let opcode = OpCode::new_or_unknown(self.original_bytecode_slice()[pc]);
        self.fail(ExecutionError::Fatal(
            format!(
                "host instruction {} (0x{:02x}) at pc {pc} {detail}",
                opcode.as_str(),
                opcode.get()
            )
            .into(),
        ))
    }

    #[inline(never)]
    fn run_inner(
        &mut self,
        host: &mut T::Host<'host>,
        inspector: Option<NonNull<dyn Inspector<T> + 'host>>,
    ) -> Result<InstrStop, ExecutionError> {
        self.prepare_run(host);
        self.inspector = inspector;

        let stop = if self.error.is_some() {
            InstrStop::FatalExternalError
        } else {
            // Load the table only after setup: passing it in keeps it in a callee-saved register
            // across setup, which makes the dispatch loop spill the stack pointer.
            match inspector {
                Some(_) => self.run_inspected(),
                None => {
                    // SAFETY: `prepare_run` initialized the host, and the config is only read
                    // here.
                    let config = unsafe { self.execution_config_detached() };
                    // The copy is translated along the instructions that start at the first byte,
                    // so a frame that starts elsewhere, in what may be data, runs the original.
                    let table = config.sx_table();
                    if let Some(table) = table
                        && let Some(copy) = tier::enter(self.bytecode, &config.tier, &table.matcher)
                        && self.pc() == 0
                    {
                        self.enter_superinstructions(copy.as_ptr());
                    }
                    let stop = match table {
                        #[cfg_attr(dispatch_match, allow(unused_variables))]
                        Some(table) if self.superinstructions => core::cfg_select! {
                            // SAFETY: `prepare_run` prepared the interpreter, and the config is the
                            // one of its message, with the superinstructions it translated for.
                            dispatch_match => unsafe { (config.sx_match_loop)(self) },
                            _ => dispatch::run(self, &table.instructions),
                        },
                        _ => self.run_without_steps(),
                    };
                    // The opcodes may have borrowed the host mutably, which owns the config.
                    // SAFETY: As above.
                    let config = unsafe { self.execution_config_detached() };
                    tier::exit(self.bytecode, &config.tier, &self.gas);
                    stop
                }
            }
        };
        self.finish_run(stop)
    }

    /// Points the frame at the copy of its bytecode with superinstructions, which starts at `base`.
    #[inline(never)]
    fn enter_superinstructions(&mut self, base: *const u8) {
        let pc = self.pc();
        if let Some(bytecode) = &mut self.bytecode_ref {
            bytecode.set_pc_base(base);
        }
        // SAFETY: `pc` is in bounds of the copy, which is as long as the bytecode.
        self.pc = unsafe { base.add(pc) };
        self.superinstructions = true;
    }

    /// Points the frame back at the original bytes of its bytecode.
    #[inline(never)]
    fn leave_superinstructions(&mut self) {
        let pc = self.pc();
        self.superinstructions = false;
        self.bytecode_ref = None;
        // SAFETY: `pc` is in bounds of the bytecode, which is as long as its copy.
        self.pc = unsafe { self.bytecode.bytes_slice().as_ptr().add(pc) };
    }

    /// Runs the frame on the loop for the inspector's current step set, and again after each
    /// reload, which a child message can cause by changing the set. An empty set runs
    /// [`Self::run_without_steps`], any other set a table.
    ///
    /// Only `self` is live across the dispatch call, which recurses once per nested frame.
    #[inline(always)]
    fn run_inspected(&mut self) -> InstrStop {
        loop {
            // A hook before the run, such as `initialize_interp`, may have stopped the frame.
            if let Err(stop) = self.result {
                cold_path();
                return stop;
            }
            // SAFETY: `run_inner` installed the inspector for the duration of this run.
            let inspector = unsafe { self.inspector.unwrap_unchecked().as_ref() };
            self.steps = inspector.inspector_config().steps();
            let stop = if self.steps == OpcodeSet::EMPTY {
                self.run_without_steps()
            } else {
                let instructions = self.select_inspect_table();
                // SAFETY: The table is static or held by `self` until the next selection.
                let instructions = unsafe { &*instructions };
                if self.steps == OpcodeSet::ALL {
                    dispatch::run(self, instructions)
                } else {
                    self.run_inspected_table(instructions)
                }
            };
            if stop != InstrStop::Reload {
                return stop;
            }
            cold_path();
            self.result = Ok(());
            self.reload = false;
        }
    }

    /// Runs the backend's plain dispatch loop until the frame stops or an inspector changes steps.
    #[inline(always)]
    fn run_without_steps(&mut self) -> InstrStop {
        // SAFETY: `prepare_run` installed the host and the config of this frame's message.
        let config = unsafe { self.execution_config_detached() };
        core::cfg_select! {
            // SAFETY: The frame is prepared and does not require opcode step hooks.
            dispatch_match => unsafe { (config.match_loop)(self) },
            _ => dispatch::run(self, config.instructions),
        }
    }

    /// Runs a frame that steps a sparse set of opcodes.
    #[inline(always)]
    fn run_inspected_table(&mut self, instructions: &InstrTable<T>) -> InstrStop {
        dispatch::run(self, instructions)
    }

    /// Returns the table for a nonempty step set. Without tco that is the plain table, and the
    /// dispatch loop calls the step hooks.
    #[cfg(not(tco))]
    #[inline]
    fn select_inspect_table(&mut self) -> *const InstrTable<T> {
        // SAFETY: `prepare_run` initialized the host. Only the static table escapes.
        unsafe { self.execution_config_detached().instructions }
    }

    /// Returns the table for the nonempty step set in `self.steps`. Not inlined, so that its
    /// temporaries stay out of the frame of `run_inspected`.
    #[cfg(tco)]
    #[inline(never)]
    fn select_inspect_table(&mut self) -> *const InstrTable<T> {
        // SAFETY: `prepare_run` initialized the host. The config is read again on each reload and
        // only its static tables are used, so nothing outlives a replaced config.
        let config = unsafe { self.execution_config_detached() };
        if self.steps == OpcodeSet::ALL {
            return config.inspect_instructions;
        }
        // A sparse set runs the plain handlers, with the inspect table's at the opcodes in the
        // set. The table lives in this interpreter and is rebuilt when the set or the config
        // differs from the previous run's, so the pooled interpreters of a deep call stack mostly
        // reuse theirs.
        let source = core::ptr::from_ref(config.inspect_instructions);
        let table = self.inspect_table.get_or_insert_with(|| {
            Box::new(SparseTable {
                steps: OpcodeSet::EMPTY,
                source: core::ptr::null(),
                instructions: *config.instructions,
            })
        });
        if table.steps != self.steps || table.source != source {
            table.steps = self.steps;
            table.source = source;
            table.instructions = *config.instructions;
            for op in 0..=u8::MAX {
                if self.steps.contains(op) {
                    table.instructions[op as usize] = config.inspect_instructions[op as usize];
                }
            }
        }
        &raw const table.instructions
    }

    /// Takes an owned error recorded by an instruction or inspector hook.
    pub(crate) const fn take_error(&mut self) -> Option<ExecutionError> {
        self.error.take()
    }
}

/// Interpreter state exposed to instruction implementations.
#[repr(transparent)]
pub struct InterpreterState<'frame, 'host, T: EvmTypesHost>(
    pub(crate) Interpreter<'frame, 'host, T>,
);

impl<T: EvmTypesHost> fmt::Debug for InterpreterState<'_, '_, T> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<'frame, 'host, T: EvmTypesHost> InterpreterState<'frame, 'host, T> {
    /// Converts a host failure into an instruction stop in this frame.
    #[inline]
    pub fn fail(&mut self, error: impl Into<HostError>) -> InstrStop {
        self.0.fail(error)
    }

    #[inline]
    pub(crate) const fn wrap_mut<'a>(
        interp: &'a mut Interpreter<'frame, 'host, T>,
    ) -> &'a mut Self {
        // SAFETY: `InterpreterState` is a transparent wrapper over `Interpreter`.
        unsafe { core::mem::transmute::<&mut Interpreter<'frame, 'host, T>, &mut Self>(interp) }
    }

    #[inline]
    pub(in crate::interpreter) const unsafe fn gas_from_state_ptr(state: *mut Self) -> *mut Gas {
        // SAFETY: The caller upholds that `state` points to a valid interpreter state.
        unsafe { &raw mut (*state).0.gas }
    }

    #[inline]
    pub(crate) const fn gas_mut(&mut self) -> &mut Gas {
        &mut self.0.gas
    }

    #[inline(always)]
    pub(crate) const fn set_result(&mut self, result: Result) {
        self.0.result = result;
    }

    #[inline]
    pub(crate) const fn result(&self) -> Result {
        self.0.result
    }

    #[inline]
    #[cfg(not(tco))]
    pub(crate) const fn is_inspecting(&self) -> bool {
        self.0.inspector.is_some()
    }

    /// Returns the opcodes the inspector steps in this frame.
    #[inline]
    #[cfg(not(tco))]
    pub(crate) const fn steps(&self) -> OpcodeSet {
        self.0.steps
    }

    /// Requests a reload if the inspector's config no longer matches the table this frame runs on.
    /// The dispatch calls it after each `hooked` instruction returns, and leaves for the reload.
    #[inline(always)]
    pub(crate) fn note_inspector_config_change(&mut self) {
        if self.0.inspector.is_some() {
            self.reload_if_config_changed();
        }
    }

    #[inline(never)]
    fn reload_if_config_changed(&mut self) {
        if let Some(inspector) = self.0.inspector
            // SAFETY: The inspector pointer is valid while the frame executes.
            && unsafe { inspector.as_ref() }.inspector_config().steps() != self.0.steps
        {
            self.0.reload = true;
        }
    }

    /// Returns whether the running instruction requested a reload.
    #[inline]
    pub(crate) const fn reload_requested(&self) -> bool {
        self.0.reload
    }

    #[inline]
    pub(crate) const fn set_pc_stack_len(&mut self, pc: *const u8, stack_len: usize) {
        self.0.pc = pc;
        self.0.stack_len = stack_len;
    }

    /// Returns the active base specification ID.
    #[inline]
    pub const fn spec(&self) -> SpecId {
        self.0.spec
    }

    /// Returns the active bytecode.
    #[inline]
    pub const fn bytecode(&self) -> BytecodeRef<'_> {
        // SAFETY: `prepare_run` initializes the view before instruction execution. It remains
        // valid across call/resume cycles and is only cleared when initializing a new frame.
        unsafe { self.0.bytecode_ref.unwrap_unchecked() }
    }

    /// Returns the host implementation.
    #[inline]
    pub const fn host(&mut self) -> &mut T::Host<'host> {
        // SAFETY: `host` is initialized at the beginning of execution.
        unsafe { self.0.host.unwrap_unchecked().as_mut() }
    }

    /// Returns the active runtime version data.
    #[inline]
    pub fn version(&self) -> &Version {
        self.0.version()
    }

    /// Returns the active frame-local call/create message.
    #[inline]
    pub const fn message(&self) -> &'frame Message<T> {
        // SAFETY: `message` is initialized at the beginning of `run` and remains set for
        // instruction execution.
        unsafe { self.0.message.unwrap_unchecked() }
    }

    /// Returns the bytes of the active message's input.
    #[inline]
    pub const fn input(&self) -> &[u8] {
        self.0.input()
    }

    /// Returns whether the active frame forbids state-changing operations.
    #[inline]
    pub const fn is_static(&self) -> bool {
        self.0.is_static
    }

    /// Returns `true` if the active feature set contains `feature`.
    #[inline]
    pub const fn feature(&self, feature: EvmFeatures) -> bool {
        self.0.features.contains(feature)
    }

    /// Returns the active dynamic gas parameters.
    #[inline]
    pub fn gas_params(&self) -> &GasParams {
        &self.version().gas_params
    }

    /// Returns the active dynamic gas parameters without borrowing the interpreter state.
    ///
    /// # Safety
    ///
    /// The result must not be used after the host is borrowed mutably.
    #[inline]
    pub(in crate::interpreter) unsafe fn gas_params_detached(&self) -> &'host GasParams {
        unsafe { &self.0.version_detached().gas_params }
    }

    /// Returns linear memory.
    #[inline]
    pub const fn memory(&mut self) -> &mut Memory {
        &mut self.0.memory
    }

    /// Resizes linear memory using the active runtime gas parameters.
    #[inline]
    pub fn resize_memory(&mut self, gas: &mut Gas, offset: usize, len: usize) -> Result {
        // SAFETY: Resizing memory makes no host calls.
        let gas_params = unsafe { self.gas_params_detached() };
        self.0.memory.resize_evm(gas, gas_params, offset, len)
    }

    /// Returns return data from the last call-like operation.
    #[inline]
    pub const fn return_data(&self) -> &Bytes {
        &self.0.return_data
    }

    /// Returns a mutable reference to return data from the last call-like operation.
    #[inline]
    pub const fn return_data_mut(&mut self) -> &mut Bytes {
        &mut self.0.return_data
    }

    /// Clears return data from the last call-like operation.
    #[inline]
    pub fn clear_return_data(&mut self) {
        self.0.return_data.clear();
    }

    /// Swaps return data from the last call-like operation.
    #[inline]
    pub(crate) const fn swap_return_data(&mut self, return_data: &mut Bytes) {
        core::mem::swap(&mut self.0.return_data, return_data);
    }

    /// Returns the current frame output memory range.
    #[inline]
    pub const fn output_range(&self) -> &Range<u32> {
        &self.0.output
    }

    /// Sets the current frame output memory range.
    #[inline]
    pub const fn set_output(&mut self, output: Range<u32>) {
        self.0.output = output;
    }

    #[inline]
    pub(crate) fn inspect_step(&mut self, pc: Pc, stack_len: usize) {
        self.set_pc_stack_len(pc.as_ptr(), stack_len);
        unsafe {
            let mut inspector = self.0.inspector.unwrap_unchecked();
            inspector.as_mut().step(&mut self.0);
        }
        self.0.return_lent_host();
    }

    #[inline]
    pub(crate) fn inspect_step_end(&mut self, pc: Pc, stack_len: usize) {
        self.set_pc_stack_len(pc.as_ptr(), stack_len);
        if self.0.result.is_err() {
            cold_path();
            if self.0.result.is_err_and(InstrStop::is_out_of_gas) {
                // An out-of-gas frame has burned all its gas, so 0 is the real remaining gas.
                self.0.gas.set_remaining(0);
            }
        }
        unsafe {
            let mut inspector = self.0.inspector.unwrap_unchecked();
            inspector.as_mut().step_end(&mut self.0);
        }
        self.0.return_lent_host();
        // A stop the hook set wins over the reload.
        if self.0.reload && self.0.result.is_ok() {
            cold_path();
            self.set_result(Err(InstrStop::Reload));
        }
    }

    #[inline]
    pub(crate) fn inspect_selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &Word,
    ) {
        if let Some(mut inspector) = self.0.inspector {
            // SAFETY: The inspector and host are valid while the frame executes.
            unsafe {
                let mut host = self.0.lend_host();
                inspector.as_mut().selfdestruct(contract, target, value, host.as_mut());
            }
            self.0.return_lent_host();
        }
    }
}

/// The most memory capacity in bytes that each frame of a pool keeps when trimmed.
const MAX_IDLE_MEMORY: usize = 64 * 1024;

/// The operand stacks and memories of idle frames, which new frames run on instead of allocating
/// their own.
///
/// An [`Evm`](crate::Evm) keeps the frames it ran for its next messages, but a new `Evm` starts
/// without any, and allocates the operand stack of each frame. Hosts that create many short-lived
/// `Evm`s, such as one per transaction, can carry the buffers from one to the next with
/// [`Evm::take_frame_buffers`](crate::Evm::take_frame_buffers) and
/// [`Evm::frame_buffers_mut`](crate::Evm::frame_buffers_mut).
#[derive(Default)]
pub struct FrameBuffers {
    buffers: Vec<(Box<StackBacking>, Memory)>,
}

impl fmt::Debug for FrameBuffers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBuffers").field("len", &self.len()).finish()
    }
}

impl FrameBuffers {
    /// Creates an empty set of buffers.
    pub const fn new() -> Self {
        Self { buffers: Vec::new() }
    }

    /// Returns the number of frames these buffers can run.
    pub const fn len(&self) -> usize {
        self.buffers.len()
    }

    /// Returns whether there are no buffers.
    pub const fn is_empty(&self) -> bool {
        self.buffers.is_empty()
    }

    /// Moves the buffers of `other` into these.
    pub fn append(&mut self, other: &mut Self) {
        self.buffers.append(&mut other.buffers);
    }

    /// Drops the buffers beyond the first `len`.
    pub fn truncate(&mut self, len: usize) {
        self.buffers.truncate(len);
    }

    /// Keeps the stack and memory of a frame, with the memory emptied, trimmed and without a
    /// limit, as a new frame's.
    fn push(&mut self, stack: Box<StackBacking>, mut memory: Memory) {
        memory.clear();
        memory.shrink_to(MAX_IDLE_MEMORY);
        memory.set_memory_limit(u64::MAX);
        self.buffers.push((stack, memory));
    }

    fn pop(&mut self) -> Option<(Box<StackBacking>, Memory)> {
        self.buffers.pop()
    }
}

#[derive(Default)]
pub(crate) struct InterpreterPool<T: EvmTypesHost> {
    frames: Vec<Box<Interpreter<'static, 'static, T>>>,
    /// Buffers that new frames run on before allocating their own.
    pub(crate) spare: FrameBuffers,
}

impl<T: EvmTypesHost> InterpreterPool<T> {
    pub(crate) const fn new() -> Self {
        Self { frames: Vec::new(), spare: FrameBuffers::new() }
    }

    /// Returns the buffers of the pooled frames and the spare ones, leaving the pool empty.
    ///
    /// Call it when no frame is running, as for [`Self::trim`].
    pub(crate) fn take_buffers(&mut self) -> FrameBuffers {
        let mut buffers = core::mem::take(&mut self.spare);
        for frame in self.frames.drain(..) {
            let Interpreter { stack, memory, .. } = *frame;
            buffers.push(stack, memory);
        }
        buffers
    }

    pub(crate) fn pop<'frame, 'host>(
        &mut self,
        message: &'frame Message<T>,
    ) -> Box<Interpreter<'frame, 'host, T>> {
        let frame = match self.frames.pop() {
            Some(mut frame) => {
                frame.init(message);
                frame
            }
            None => Box::new(match self.spare.pop() {
                Some((stack, memory)) => Interpreter::with_buffers(message, stack, memory),
                None => Interpreter::new(message),
            }),
        };
        // SAFETY: Frames stored in the pool have their frame-local references cleared before they
        // are erased to `'static`. Rebinding the lifetime is only used to initialize the next
        // frame.
        unsafe { trustme::decouple_lt_box(frame) }
    }

    pub(crate) fn push<'pool, 'frame, 'host>(
        &'pool mut self,
        mut frame: Box<Interpreter<'frame, 'host, T>>,
    ) -> &'pool mut Interpreter<'frame, 'host, T> {
        frame.clear_frame_refs();
        // SAFETY: `clear_frame_refs` removes every reference carrying `'frame`, so the boxed
        // interpreter can be stored in the pool with the erased `'static` lifetime.
        let frame = unsafe { trustme::decouple_lt_box(frame) };
        let frame = self.frames.push_mut(frame);
        // SAFETY: The returned borrow is tied to `&mut self`; the erased frame references are
        // empty.
        unsafe { trustme::decouple_interpreter_lt_mut(frame) }
    }

    /// Bounds what idle frames keep, so deep or memory-heavy transactions do not add up in a
    /// long-lived pool. Frames stay pooled, as in revm's frame stack, so deep transactions do not
    /// allocate them again.
    ///
    /// Call it when no frame is running, such as before the first frame of a top-level message. A
    /// frame's caller reads its output after it returns to the pool, so trimming then is too
    /// early. The next top-level message takes the last frame, so it keeps its buffers, as revm
    /// keeps its shared memory.
    #[inline(never)]
    pub(crate) fn trim(&mut self) {
        let Some((_, rest)) = self.frames.split_last_mut() else { return };
        for frame in rest {
            frame.memory.clear();
            frame.memory.shrink_to(MAX_IDLE_MEMORY);
            // Replaced rather than cleared, which would keep the buffer.
            frame.return_data = Bytes::new();
        }
    }

    pub(crate) fn last_mut<'frame, 'host>(&mut self) -> Option<&mut Interpreter<'frame, 'host, T>> {
        let frame = self.frames.last_mut()?.as_mut();
        // SAFETY: Frames stored in the pool have had their frame-local references cleared by
        // `push`, and this borrow is tied to the pool borrow.
        Some(unsafe { trustme::decouple_interpreter_lt_mut(frame) })
    }
}

#[cfg(test)]
mod owned_error_tests {
    use super::*;
    use crate::{DatabaseError, interpreter::MessageExt, test_utils::TestTypes};

    #[test]
    fn owned_error_is_taken_on_exit() {
        let message = MessageExt::default();
        let mut interpreter = Interpreter::<TestTypes>::new(&message);
        let error = DatabaseError::new(core::fmt::Error, false);
        let stop = interpreter.fail(error.clone());
        let result = interpreter.finish_run(stop);
        assert_eq!(result, Err(ExecutionError::Database(error)));
        assert!(interpreter.error.is_none());
        assert_eq!(interpreter.finish_run(InstrStop::Stop), Ok(InstrStop::Stop));
    }
}

#[cfg(test)]
mod bytecode_padding_tests {
    use super::*;
    use crate::{
        interpreter::op,
        test_utils::{RunConfig, run},
    };

    #[test]
    fn empty_code_reads_padding_stop() {
        let interp = run(RunConfig::default());
        assert_eq!(interp.err, InstrStop::Stop);
    }

    #[test]
    fn push_past_end_reads_zero_padding() {
        let interp = run(RunConfig::new([op::PUSH2, 0x01]));
        assert_eq!(interp.err, InstrStop::Stop);
        assert_eq!(interp.stack(), [Word::from(0x0100)]);
    }

    #[test]
    fn jump_to_final_jumpdest_reads_padding_stop() {
        let interp = run(RunConfig::new([op::PUSH1, 3, op::JUMP, op::JUMPDEST]));
        assert_eq!(interp.err, InstrStop::Stop);
        assert!(interp.stack().is_empty());
    }
}

#[cfg(test)]
mod frame_buffer_tests {
    use super::*;

    #[test]
    fn frame_buffers_reset_memory_like_a_new_frame() {
        // SAFETY: `MaybeUninit<Word>` does not need initialization.
        let stack: Box<StackBacking> = unsafe { Box::new_uninit().assume_init() };
        let stack_ptr = &raw const *stack;
        let mut memory = Memory::with_capacity(4 * MAX_IDLE_MEMORY);
        memory.resize(0, 64).unwrap();
        memory.set_memory_limit(64);
        let mut buffers = FrameBuffers::new();
        buffers.push(stack, memory);

        let mut other = FrameBuffers::new();
        other.append(&mut buffers);
        assert!(buffers.is_empty());
        let (stack, memory) = other.pop().unwrap();
        assert_eq!(&raw const *stack, stack_ptr);
        assert!(memory.is_empty());
        assert!(memory.as_slice().is_empty());
        assert_eq!(memory.memory_limit(), u64::MAX);
    }
}
