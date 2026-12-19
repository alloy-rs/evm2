#![allow(clippy::needless_range_loop, clippy::missing_const_for_fn)]
//! `evm2-jit-synth`: a fast, correct-by-construction x86-64 JIT backend for `evm2-jit`.
//!
//! Combines:
//! - Executable **denotational semantics** for SSA IR and x86-64 (`semantics`),
//! - Chris Fallin's **Acyclic E-Graph (aegraph)** linear-time mid-end optimizer (`aegraph`),
//! - **JitSynth + ISLE** verified per-instruction mini-compilers (`isle`, `jitsynth`),
//! - `regalloc2::fastalloc`-inspired linear-time register allocation with callee-saved pinning
//!   and a **Symbolic Register Allocation Checker** (`regalloc`, `regalloc_checker`),
//! - Direct zero-LLVM x86-64 machine code emission (`x64_emit`, `jit_mem`).

use evm2_jit_backend::{
    Attribute, Backend, BackendConfig, BackendTypes, Builder, CallConv, FunctionAttributeLocation,
    IntCC, Linkage, OptimizationLevel, Result, TailCallKind, TypeMethods, eyre,
};
use ruint::aliases::U256;
use std::{collections::HashMap, fs, path::Path};

pub mod aegraph;
pub mod ir;
pub mod isle;
pub mod jit_mem;
pub mod jitsynth;
pub mod mach;
pub mod regalloc;
pub mod regalloc_checker;
pub mod semantics;
pub mod x64_emit;

use ir::{BlockId, FuncDecl, FuncRef, Function, InstId, IrType, Module, Op, StackSlotId, ValueId};
use jit_mem::JitAllocation;

/// Compiled function identifier in `EvmSynthBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SynthFuncId(pub u32);

/// Correct-by-construction x86-64 JIT backend implementing `evm2_jit_backend::Backend`.
#[derive(Debug)]
pub struct EvmSynthBackend {
    aot: bool,
    config: BackendConfig,
    module: Module,
    /// JIT-compiled allocations indexed by `SynthFuncId`.
    jit_allocs: HashMap<SynthFuncId, (String, JitAllocation)>,
    /// Last compiled machine functions (kept for `dump_disasm` and `function_sizes`).
    last_mach: Vec<(String, mach::MachFunc, usize)>,
    /// Monotonic ID counter across `clear_ir` calls so old `SynthFuncId`s remain unique.
    next_func_id: u32,
    /// Maps `SynthFuncId` to index in `module.functions` (for current IR module).
    id_to_ir: HashMap<SynthFuncId, usize>,
    /// Most recently JIT-compiled function ID (for ownership transfer to `evm2-jit-runtime`).
    last_jit_id: Option<SynthFuncId>,
}

impl EvmSynthBackend {
    /// Creates a new `EvmSynthBackend` instance.
    pub fn new(aot: bool) -> Result<Self> {
        if aot {
            return Err(eyre::eyre!("evm2-jit-synth currently supports JIT mode only"));
        }
        Ok(Self {
            aot,
            config: BackendConfig::default(),
            module: Module::default(),
            jit_allocs: HashMap::new(),
            last_mach: Vec::new(),
            next_func_id: 0,
            id_to_ir: HashMap::new(),
            last_jit_id: None,
        })
    }

    /// Transfers ownership of the most recently JIT-compiled `JitAllocation` out of the backend,
    /// enabling per-entry eviction in `evm2-jit-runtime`.
    pub fn take_last_allocation(&mut self) -> Option<JitAllocation> {
        let id = self.last_jit_id.take()?;
        self.jit_allocs.remove(&id).map(|(_, alloc)| alloc)
    }
}

impl BackendTypes for EvmSynthBackend {
    type Type = IrType;
    type Value = ValueId;
    type StackSlot = StackSlotId;
    type BasicBlock = BlockId;
    type Function = FuncRef;
    type Inst = InstId;
}

impl TypeMethods for EvmSynthBackend {
    fn type_ptr(&self) -> Self::Type {
        IrType::Ptr
    }

    fn type_ptr_sized_int(&self) -> Self::Type {
        IrType::Int(64)
    }

    fn type_int(&self, bits: u32) -> Self::Type {
        IrType::Int(bits)
    }

    fn type_array(&self, ty: Self::Type, size: u32) -> Self::Type {
        IrType::Array(ty.byte_size(), size)
    }

    fn type_bit_width(&self, ty: Self::Type) -> u32 {
        ty.bit_width()
    }
}

impl Backend for EvmSynthBackend {
    type Builder<'a> = SynthBuilder<'a>;
    type FuncId = SynthFuncId;

    fn ir_extension(&self) -> &'static str {
        "synth"
    }

    fn set_module_name(&mut self, name: &str) {
        self.module.name = name.to_string();
    }

    fn config(&self) -> &BackendConfig {
        &self.config
    }

    fn apply_config(&mut self, config: BackendConfig) {
        self.config = config;
    }

    fn dump_ir(&mut self, path: &Path) -> Result<()> {
        let mut out = String::new();
        for func in &self.module.functions {
            out.push_str(&func.dump(&self.module.decls));
            out.push('\n');
        }
        fs::write(path, out)?;
        Ok(())
    }

    fn dump_disasm(&mut self, path: &Path) -> Result<()> {
        let mut out = String::new();
        for (_, mf, _) in &self.last_mach {
            out.push_str(&mf.dump());
            out.push('\n');
        }
        fs::write(path, out)?;
        Ok(())
    }

    fn is_aot(&self) -> bool {
        self.aot
    }

    fn function_name_is_unique(&self, name: &str) -> bool {
        !self.module.functions.iter().any(|f| f.name == name)
    }

    fn build_function(
        &mut self,
        name: &str,
        ret: Option<Self::Type>,
        params: &[Self::Type],
        _param_names: &[&str],
        linkage: Linkage,
    ) -> Result<(Self::Builder<'_>, Self::FuncId)> {
        let mut func = Function::new(name.to_string(), params.to_vec(), ret, linkage);
        let entry = func.create_block("entry");
        for (i, &pty) in params.iter().enumerate() {
            let (_, val) = func.push_value_inst(entry, pty, Op::Param(i));
            func.param_values.push(val);
        }
        let fn_idx = self.module.functions.len();
        self.module.functions.push(func);
        let id = SynthFuncId(self.next_func_id);
        self.next_func_id += 1;
        self.id_to_ir.insert(id, fn_idx);

        // Also register in decls if not present.
        if self.module.find_decl(name).is_none() {
            self.module.add_decl(FuncDecl {
                name: name.to_string(),
                params: params.to_vec(),
                ret,
                address: None,
                linkage,
                call_conv: CallConv::Default,
            });
        }

        let builder = SynthBuilder { module: &mut self.module, fn_idx, current_bb: Some(entry) };
        Ok((builder, id))
    }

    fn verify_module(&mut self) -> Result<()> {
        for func in &self.module.functions {
            func.verify().map_err(|e| eyre::eyre!("IR verification failed: {e}"))?;
        }
        Ok(())
    }

    fn optimize_module(&mut self) -> Result<()> {
        if self.config.opt_level == OptimizationLevel::None {
            return Ok(());
        }
        for func in &mut self.module.functions {
            let _stats = aegraph::optimize_function(func);
        }
        Ok(())
    }

    fn write_object<W: std::io::Write>(&mut self, _w: W) -> Result<()> {
        Err(eyre::eyre!("write_object (AOT) is not implemented in evm2-jit-synth"))
    }

    fn jit_function(&mut self, id: Self::FuncId) -> Result<usize> {
        if let Some((_, alloc)) = self.jit_allocs.get(&id) {
            return Ok(alloc.addr());
        }
        let &fn_idx =
            self.id_to_ir.get(&id).ok_or_else(|| eyre::eyre!("unknown function id {id:?}"))?;
        let func = &self.module.functions[fn_idx];

        // 1. ISLE instruction selection (IR -> MachFunc).
        let mut mf = isle::lower_function(&self.module, func);

        // 2. Linear-time regalloc2-style fastalloc.
        let _alloc_info = regalloc::allocate_registers(&mut mf);

        // 3. Symbolic register allocation checker (translation validation!).
        regalloc_checker::verify_allocation(&mf)
            .map_err(|e| eyre::eyre!("regalloc symbolic checker failed: {e}"))?;

        // 4. Direct x86-64 machine code emission.
        let emitted = x64_emit::emit_function(&self.module, &mf);
        let code_size = emitted.code_size;
        let alloc = JitAllocation::new(&emitted.bytes, code_size)?;
        let addr = alloc.addr();

        let name = func.name.clone();
        self.last_mach.push((name.clone(), mf, code_size));
        self.jit_allocs.insert(id, (name, alloc));
        self.last_jit_id = Some(id);
        Ok(addr)
    }

    fn function_name(&self, id: Self::FuncId) -> Option<&str> {
        if let Some((name, _)) = self.jit_allocs.get(&id) {
            return Some(name.as_str());
        }
        self.id_to_ir
            .get(&id)
            .and_then(|&idx| self.module.functions.get(idx))
            .map(|f| f.name.as_str())
    }

    fn function_sizes(&self) -> Vec<(String, usize)> {
        self.last_mach.iter().map(|(n, _, sz)| (n.clone(), *sz)).collect()
    }

    fn clear_ir(&mut self) -> Result<()> {
        self.module = Module::default();
        self.id_to_ir.clear();
        self.last_mach.clear();
        Ok(())
    }

    unsafe fn free_function(&mut self, id: Self::FuncId) -> Result<()> {
        self.jit_allocs.remove(&id);
        Ok(())
    }

    unsafe fn free_all_functions(&mut self) -> Result<()> {
        self.jit_allocs.clear();
        self.module = Module::default();
        self.id_to_ir.clear();
        self.last_mach.clear();
        Ok(())
    }
}

/// SSA IR builder for `EvmSynthBackend`.
#[derive(Debug)]
pub struct SynthBuilder<'a> {
    module: &'a mut Module,
    fn_idx: usize,
    current_bb: Option<BlockId>,
}

impl<'a> SynthBuilder<'a> {
    #[inline]
    fn func(&self) -> &Function {
        &self.module.functions[self.fn_idx]
    }

    #[inline]
    fn func_mut(&mut self) -> &mut Function {
        &mut self.module.functions[self.fn_idx]
    }

    #[inline]
    const fn bb(&self) -> BlockId {
        self.current_bb.expect("no current basic block selected")
    }

    #[inline]
    fn emit_val(&mut self, ty: IrType, op: Op) -> ValueId {
        let bb = self.bb();
        self.func_mut().push_value_inst(bb, ty, op).1
    }

    #[inline]
    fn emit_void(&mut self, op: Op) -> InstId {
        let bb = self.bb();
        self.func_mut().push_void_inst(bb, op)
    }
}

impl BackendTypes for SynthBuilder<'_> {
    type Type = IrType;
    type Value = ValueId;
    type StackSlot = StackSlotId;
    type BasicBlock = BlockId;
    type Function = FuncRef;
    type Inst = InstId;
}

impl TypeMethods for SynthBuilder<'_> {
    fn type_ptr(&self) -> Self::Type {
        IrType::Ptr
    }

    fn type_ptr_sized_int(&self) -> Self::Type {
        IrType::Int(64)
    }

    fn type_int(&self, bits: u32) -> Self::Type {
        IrType::Int(bits)
    }

    fn type_array(&self, ty: Self::Type, size: u32) -> Self::Type {
        IrType::Array(ty.byte_size(), size)
    }

    fn type_bit_width(&self, ty: Self::Type) -> u32 {
        ty.bit_width()
    }
}

impl Builder for SynthBuilder<'_> {
    fn create_block(&mut self, name: &str) -> Self::BasicBlock {
        self.func_mut().create_block(name)
    }

    fn create_block_after(&mut self, after: Self::BasicBlock, name: &str) -> Self::BasicBlock {
        self.func_mut().create_block_after(after, name)
    }

    fn switch_to_block(&mut self, block: Self::BasicBlock) {
        self.current_bb = Some(block);
    }

    fn seal_block(&mut self, _block: Self::BasicBlock) {}

    fn seal_all_blocks(&mut self) {}

    fn current_block(&mut self) -> Option<Self::BasicBlock> {
        self.current_bb
    }

    fn block_addr(&mut self, _block: Self::BasicBlock) -> Option<Self::Value> {
        None
    }

    fn add_comment_to_current_inst(&mut self, _comment: &str) {}

    fn fn_param(&mut self, index: usize) -> Self::Value {
        self.func().param_values[index]
    }

    fn num_fn_params(&self) -> usize {
        self.func().param_values.len()
    }

    fn bool_const(&mut self, value: bool) -> Self::Value {
        self.emit_val(IrType::Int(1), Op::Const(if value { U256::from(1u64) } else { U256::ZERO }))
    }

    fn iconst(&mut self, ty: Self::Type, value: i64) -> Self::Value {
        let w = ty.bit_width();
        let u = if value < 0 {
            let abs = U256::from(value.unsigned_abs());
            semantics::mask_u256(w, U256::ZERO.wrapping_sub(abs))
        } else {
            semantics::mask_u256(w, U256::from(value as u64))
        };
        self.emit_val(ty, Op::Const(u))
    }

    fn uconst(&mut self, ty: Self::Type, value: u64) -> Self::Value {
        let u = semantics::mask_u256(ty.bit_width(), U256::from(value));
        self.emit_val(ty, Op::Const(u))
    }

    fn iconst_256(&mut self, value: impl TryInto<U256>) -> Self::Value {
        let v = value.try_into().ok().expect("invalid U256 value");
        self.emit_val(IrType::Int(256), Op::Const(v))
    }

    fn str_const(&mut self, value: &str) -> Self::Value {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        let id = self.module.add_data(bytes, 1);
        self.emit_val(IrType::Ptr, Op::DataAddr(id))
    }

    fn const_array(&mut self, ty: Self::Type, values: &[u64]) -> Self::Value {
        let elem_bytes = ty.byte_size() as usize;
        let mut bytes = Vec::with_capacity(values.len() * elem_bytes);
        for &v in values {
            let le = v.to_le_bytes();
            bytes.extend_from_slice(&le[..elem_bytes]);
        }
        let id = self.module.add_data(bytes, ty.byte_size().min(16));
        self.emit_val(IrType::Ptr, Op::DataAddr(id))
    }

    fn nullptr(&mut self) -> Self::Value {
        self.emit_val(IrType::Ptr, Op::Const(U256::ZERO))
    }

    fn new_stack_slot_raw(&mut self, ty: Self::Type, name: &str) -> Self::StackSlot {
        let id = StackSlotId(self.func().stack_slots.len() as u32);
        let byte_size = ty.byte_size();
        let align = byte_size.clamp(8, 32);
        self.func_mut().stack_slots.push(ir::StackSlotData {
            name: name.to_string(),
            ty,
            byte_size,
            align,
        });
        id
    }

    fn stack_load(&mut self, ty: Self::Type, slot: Self::StackSlot, _name: &str) -> Self::Value {
        self.emit_val(ty, Op::StackLoad(slot))
    }

    fn stack_store(&mut self, value: Self::Value, slot: Self::StackSlot) {
        self.emit_void(Op::StackStore(slot, value));
    }

    fn stack_addr(&mut self, _ty: Self::Type, slot: Self::StackSlot) -> Self::Value {
        self.emit_val(IrType::Ptr, Op::StackAddr(slot))
    }

    fn load(&mut self, ty: Self::Type, ptr: Self::Value, _name: &str) -> Self::Value {
        self.emit_val(ty, Op::Load { ptr, align: ty.byte_size().min(8) })
    }

    fn load_aligned(
        &mut self,
        ty: Self::Type,
        ptr: Self::Value,
        align: usize,
        _name: &str,
    ) -> Self::Value {
        self.emit_val(ty, Op::Load { ptr, align: align as u32 })
    }

    fn store(&mut self, value: Self::Value, ptr: Self::Value) -> Self::Inst {
        let align = self.func().value_type(value).byte_size().min(8);
        self.emit_void(Op::Store { val: value, ptr, align })
    }

    fn store_aligned(&mut self, value: Self::Value, ptr: Self::Value, align: usize) {
        self.emit_void(Op::Store { val: value, ptr, align: align as u32 });
    }

    fn remove_inst(&mut self, inst: Self::Inst) {
        self.func_mut().insts[inst.0 as usize].op = Op::Nop;
    }

    fn nop(&mut self) {
        self.emit_void(Op::Nop);
    }

    fn ret(&mut self, values: &[Self::Value]) {
        self.emit_void(Op::Ret(values.first().copied()));
    }

    fn icmp(&mut self, cond: IntCC, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        self.emit_val(IrType::Int(1), Op::Icmp(cond, lhs, rhs))
    }

    fn icmp_imm(&mut self, cond: IntCC, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.icmp(cond, lhs, c)
    }

    fn is_null(&mut self, ptr: Self::Value) -> Self::Value {
        let null = self.nullptr();
        self.icmp(IntCC::Equal, ptr, null)
    }

    fn is_not_null(&mut self, ptr: Self::Value) -> Self::Value {
        let null = self.nullptr();
        self.icmp(IntCC::NotEqual, ptr, null)
    }

    fn br(&mut self, dest: Self::BasicBlock) {
        self.emit_void(Op::Br(dest));
    }

    fn brif(
        &mut self,
        cond: Self::Value,
        then_block: Self::BasicBlock,
        else_block: Self::BasicBlock,
    ) {
        self.emit_void(Op::BrIf {
            cond,
            then_bb: then_block,
            else_bb: else_block,
            then_cold: false,
        });
    }

    fn brif_cold(
        &mut self,
        cond: Self::Value,
        then_block: Self::BasicBlock,
        else_block: Self::BasicBlock,
        then_is_cold: bool,
    ) {
        self.emit_void(Op::BrIf {
            cond,
            then_bb: then_block,
            else_bb: else_block,
            then_cold: then_is_cold,
        });
    }

    fn switch(
        &mut self,
        index: Self::Value,
        default: Self::BasicBlock,
        targets: &[(u64, Self::BasicBlock)],
        _default_is_cold: bool,
    ) {
        self.emit_void(Op::Switch { index, default_bb: default, targets: targets.to_vec() });
    }

    fn br_indirect(&mut self, _address: Self::Value, _destinations: &[Self::BasicBlock]) {
        self.emit_void(Op::Unreachable);
    }

    fn phi(&mut self, ty: Self::Type, incoming: &[(Self::Value, Self::BasicBlock)]) -> Self::Value {
        let bb = self.bb();
        self.func_mut().prepend_value_inst(bb, ty, Op::Phi(incoming.to_vec())).1
    }

    fn select(
        &mut self,
        cond: Self::Value,
        then_value: Self::Value,
        else_value: Self::Value,
    ) -> Self::Value {
        let ty = self.func().value_type(then_value);
        self.emit_val(ty, Op::Select { cond, then_val: then_value, else_val: else_value })
    }

    fn iadd(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Iadd(lhs, rhs))
    }

    fn isub(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Isub(lhs, rhs))
    }

    fn imul(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Imul(lhs, rhs))
    }

    fn udiv(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Udiv(lhs, rhs))
    }

    fn sdiv(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Sdiv(lhs, rhs))
    }

    fn urem(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Urem(lhs, rhs))
    }

    fn srem(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Srem(lhs, rhs))
    }

    fn iadd_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.iadd(lhs, c)
    }

    fn isub_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.isub(lhs, c)
    }

    fn imul_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.imul(lhs, c)
    }

    fn uadd_overflow(&mut self, lhs: Self::Value, rhs: Self::Value) -> (Self::Value, Self::Value) {
        let sum = self.iadd(lhs, rhs);
        let ov = self.icmp(IntCC::UnsignedLessThan, sum, rhs);
        (sum, ov)
    }

    fn usub_overflow(&mut self, lhs: Self::Value, rhs: Self::Value) -> (Self::Value, Self::Value) {
        let diff = self.isub(lhs, rhs);
        let ov = self.icmp(IntCC::UnsignedLessThan, lhs, rhs);
        (diff, ov)
    }

    fn uadd_sat(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::UaddSat(lhs, rhs))
    }

    fn umax(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Umax(lhs, rhs))
    }

    fn umin(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Umin(lhs, rhs))
    }

    fn bswap(&mut self, value: Self::Value) -> Self::Value {
        let ty = self.func().value_type(value);
        self.emit_val(ty, Op::Bswap(value))
    }

    fn bitor(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Bitor(lhs, rhs))
    }

    fn bitand(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Bitand(lhs, rhs))
    }

    fn bitxor(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Bitxor(lhs, rhs))
    }

    fn bitnot(&mut self, value: Self::Value) -> Self::Value {
        let ty = self.func().value_type(value);
        self.emit_val(ty, Op::Bitnot(value))
    }

    fn clz(&mut self, value: Self::Value) -> Self::Value {
        let ty = self.func().value_type(value);
        self.emit_val(ty, Op::Clz(value))
    }

    fn popcnt(&mut self, value: Self::Value) -> Self::Value {
        let ty = self.func().value_type(value);
        self.emit_val(ty, Op::Popcnt(value))
    }

    fn bitor_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.bitor(lhs, c)
    }

    fn bitand_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.bitand(lhs, c)
    }

    fn bitxor_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty, rhs);
        self.bitxor(lhs, c)
    }

    fn ishl(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Ishl(lhs, rhs))
    }

    fn ushr(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Ushr(lhs, rhs))
    }

    fn sshr(&mut self, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        let ty = self.func().value_type(lhs);
        self.emit_val(ty, Op::Sshr(lhs, rhs))
    }

    fn zext(&mut self, ty: Self::Type, value: Self::Value) -> Self::Value {
        self.emit_val(ty, Op::Zext(value))
    }

    fn sext(&mut self, ty: Self::Type, value: Self::Value) -> Self::Value {
        self.emit_val(ty, Op::Sext(value))
    }

    fn ireduce(&mut self, to: Self::Type, value: Self::Value) -> Self::Value {
        self.emit_val(to, Op::Ireduce(value))
    }

    fn inttoptr(&mut self, value: Self::Value, ty: Self::Type) -> Self::Value {
        self.emit_val(ty, Op::IntToPtr(value))
    }

    fn gep(
        &mut self,
        ty: Self::Type,
        ptr: Self::Value,
        indexes: &[Self::Value],
        _name: &str,
    ) -> Self::Value {
        let mut cur = ptr;
        for (i, &idx) in indexes.iter().enumerate() {
            let scale = if i == 0 { ty.byte_size() } else { ty.elem_byte_size() };
            cur = self.emit_val(IrType::Ptr, Op::Gep { ptr: cur, index: idx, scale });
        }
        cur
    }

    fn tail_call(
        &mut self,
        function: Self::Function,
        args: &[Self::Value],
        _tail_call: TailCallKind,
    ) -> Option<Self::Value> {
        let ret = self.module.decls[function.0 as usize].ret;
        let op = Op::Call { func: function, args: args.to_vec() };
        match ret {
            Some(ty) => Some(self.emit_val(ty, op)),
            None => {
                self.emit_void(op);
                None
            }
        }
    }

    fn is_compile_time_known(&mut self, _value: Self::Value) -> Option<Self::Value> {
        None
    }

    fn memcpy(&mut self, dst: Self::Value, src: Self::Value, len: Self::Value) {
        self.emit_void(Op::Memcpy { dst, src, len });
    }

    fn unreachable(&mut self) {
        self.emit_void(Op::Unreachable);
    }

    fn get_or_build_function(
        &mut self,
        name: &str,
        params: &[Self::Type],
        ret: Option<Self::Type>,
        linkage: Linkage,
        _build: impl FnOnce(&mut Self),
    ) -> Self::Function {
        if let Some(f) = self.module.find_decl(name) {
            return f;
        }
        self.module.add_decl(FuncDecl {
            name: name.to_string(),
            params: params.to_vec(),
            ret,
            address: None,
            linkage,
            call_conv: CallConv::Default,
        })
    }

    fn get_function(&mut self, name: &str) -> Option<Self::Function> {
        self.module.find_decl(name)
    }

    fn get_printf_function(&mut self) -> Self::Function {
        let name = "printf";
        if let Some(f) = self.module.find_decl(name) {
            return f;
        }
        self.module.add_decl(FuncDecl {
            name: name.to_string(),
            params: vec![IrType::Ptr],
            ret: Some(IrType::Int(32)),
            address: Some(libc::printf as *const () as usize),
            linkage: Linkage::Import,
            call_conv: CallConv::Default,
        })
    }

    fn add_function(
        &mut self,
        name: &str,
        params: &[Self::Type],
        ret: Option<Self::Type>,
        address: Option<usize>,
        linkage: Linkage,
        call_conv: CallConv,
    ) -> Self::Function {
        if let Some(f) = self.module.find_decl(name) {
            return f;
        }
        self.module.add_decl(FuncDecl {
            name: name.to_string(),
            params: params.to_vec(),
            ret,
            address,
            linkage,
            call_conv,
        })
    }

    fn add_function_attribute(
        &mut self,
        _function: Option<Self::Function>,
        _attribute: Attribute,
        _loc: FunctionAttributeLocation,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitsynth_verifies_all_isle_lowering_rules() {
        let report = jitsynth::verify_all_lowering_rules();
        for rule in &report.rules {
            assert!(rule.passed, "lowering rule {} failed: {:?}", rule.name, rule.counterexample);
        }
        assert!(report.total_vectors() > 5000);
    }

    #[test]
    fn jitsynth_verifies_all_aegraph_rewrite_rules() {
        let report = jitsynth::verify_all_aegraph_rules();
        for rule in &report.rules {
            assert!(rule.passed, "aegraph rule {} failed: {:?}", rule.name, rule.counterexample);
        }
        assert!(report.total_vectors() > 8000);
    }

    #[test]
    fn jitsynth_synthesizes_scalar_mini_compilers() {
        let add_seq = jitsynth::synthesize_scalar_binop(|a, b| a.wrapping_add(b))
            .expect("must synthesize add");
        assert_eq!(add_seq.len(), 2);

        let umax_seq =
            jitsynth::synthesize_scalar_binop(|a, b| a.max(b)).expect("must synthesize umax");
        assert_eq!(umax_seq.len(), 3);

        let ult_seq =
            jitsynth::synthesize_scalar_binop(|a, b| (a < b) as u64).expect("must synthesize ult");
        assert_eq!(ult_seq.len(), 2);
    }

    #[test]
    fn jitsynth_sat_prover_proves_universal_equivalence() {
        let results = jitsynth::prove_universal_rules_sat();
        assert_eq!(results.len(), 5);
        for (name, proved) in results {
            assert!(proved, "SAT universal proof failed for {name}");
        }
        assert!(jitsynth::export_smtlib2_i256_add_obligation().contains("(check-sat)"));
    }

    #[test]
    fn jit_compiles_and_executes_add_u64() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, fid) = backend
            .build_function(
                "add_u64",
                Some(i64_ty),
                &[i64_ty, i64_ty],
                &["a", "b"],
                Linkage::Public,
            )
            .unwrap();
        let a = bcx.fn_param(0);
        let b = bcx.fn_param(1);
        let sum = bcx.iadd(a, b);
        bcx.ret(&[sum]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let addr = backend.jit_function(fid).unwrap();
        let f: extern "C" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(addr) };
        assert_eq!(f(17, 25), 42);
        assert_eq!(f(u64::MAX, 1), 0);
    }
}
