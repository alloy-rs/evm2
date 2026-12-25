#![allow(clippy::needless_range_loop, clippy::missing_const_for_fn)]
//! `evm2-jit-synth`: a fast, correct-by-construction x86-64 JIT backend for `evm2-jit`.
//!
//! Combines:
//! - Executable **denotational semantics** for SSA IR and x86-64 (`semantics`),
//! - Chris Fallin's **Acyclic E-Graph (aegraph)** linear-time mid-end optimizer (`aegraph`),
//! - **JitSynth + ISLE** verified per-instruction mini-compilers (`isle`, `jitsynth`),
//! - `regalloc2::fastalloc`-inspired linear-time register allocation with callee-saved pinning and
//!   a **Symbolic Register Allocation Checker** (`regalloc`, `regalloc_checker`),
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
        #[cfg(not(target_arch = "x86_64"))]
        {
            return Err(eyre::eyre!(
                "evm2-jit-synth only supports x86-64 hosts (current arch: {})",
                std::env::consts::ARCH
            ));
        }
        #[cfg(target_arch = "x86_64")]
        if !std::is_x86_feature_detected!("popcnt") {
            return Err(eyre::eyre!("evm2-jit-synth requires x86-64 POPCNT CPU support"));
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
            func.verify().map_err(|e| eyre::eyre!("IR verify failed after aegraph: {e}"))?;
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
        function: Option<Self::Function>,
        attribute: Attribute,
        _loc: FunctionAttributeLocation,
    ) {
        if function.is_none() && matches!(attribute, Attribute::InlineStackProbes) {
            self.module.functions[self.fn_idx].inline_stack_probes = true;
        }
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

    #[test]
    fn jit_sdiv_srem_i64_min_neg1_no_sigfpe() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, f_div) = backend
            .build_function("sdiv64", Some(i64_ty), &[i64_ty, i64_ty], &["a", "b"], Linkage::Public)
            .unwrap();
        let a = bcx.fn_param(0);
        let b = bcx.fn_param(1);
        let q = bcx.sdiv(a, b);
        bcx.ret(&[q]);

        let (mut bcx, f_rem) = backend
            .build_function("srem64", Some(i64_ty), &[i64_ty, i64_ty], &["a", "b"], Linkage::Public)
            .unwrap();
        let a = bcx.fn_param(0);
        let b = bcx.fn_param(1);
        let r = bcx.srem(a, b);
        bcx.ret(&[r]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let sdiv: extern "C" fn(i64, i64) -> i64 =
            unsafe { std::mem::transmute(backend.jit_function(f_div).unwrap()) };
        let srem: extern "C" fn(i64, i64) -> i64 =
            unsafe { std::mem::transmute(backend.jit_function(f_rem).unwrap()) };

        assert_eq!(sdiv(i64::MIN, -1), i64::MIN);
        assert_eq!(srem(i64::MIN, -1), 0);
        assert_eq!(sdiv(i64::MIN, 2), i64::MIN / 2);
        assert_eq!(srem(-7, 3), -1);
    }

    #[test]
    fn jit_wide_i128_i160_shifts_div_uadd_sat_preserve_vreg0() {
        // Every function takes (sentinel: i64, a_ptr: ptr, b_ptr: ptr, out_ptr: ptr) -> sentinel
        // so any clobbering or aliasing of VReg(0) is immediately caught!
        for w in [128u32, 160, 256] {
            let mut backend = EvmSynthBackend::new(false).unwrap();
            let i64_ty = backend.type_int(64);
            let ptr_ty = backend.type_ptr();
            let ty = backend.type_int(w);
            let mask = semantics::width_mask(w);

            let build_binop = |backend: &mut EvmSynthBackend,
                               name: &str,
                               f: fn(&mut SynthBuilder<'_>, ValueId, ValueId) -> ValueId|
             -> extern "C" fn(
                u64,
                *const [u64; 4],
                *const [u64; 4],
                *mut [u64; 4],
            ) -> u64 {
                let (mut bcx, fid) = backend
                    .build_function(
                        name,
                        Some(i64_ty),
                        &[i64_ty, ptr_ty, ptr_ty, ptr_ty],
                        &["sentinel", "pa", "pb", "po"],
                        Linkage::Public,
                    )
                    .unwrap();
                let sentinel = bcx.fn_param(0);
                let pa = bcx.fn_param(1);
                let pb = bcx.fn_param(2);
                let po = bcx.fn_param(3);
                let a = bcx.load(ty, pa, "a");
                let b = bcx.load(ty, pb, "b");
                let r = f(&mut bcx, a, b);
                bcx.store(r, po);
                bcx.ret(&[sentinel]);
                backend.verify_module().unwrap();
                backend.optimize_module().unwrap();
                unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) }
            };

            let f_shl = build_binop(&mut backend, &format!("shl_{w}"), |b, x, y| b.ishl(x, y));
            let f_ushr = build_binop(&mut backend, &format!("ushr_{w}"), |b, x, y| b.ushr(x, y));
            let f_sshr = build_binop(&mut backend, &format!("sshr_{w}"), |b, x, y| b.sshr(x, y));
            let f_udiv = build_binop(&mut backend, &format!("udiv_{w}"), |b, x, y| b.udiv(x, y));
            let f_sdiv = build_binop(&mut backend, &format!("sdiv_{w}"), |b, x, y| b.sdiv(x, y));
            let f_urem = build_binop(&mut backend, &format!("urem_{w}"), |b, x, y| b.urem(x, y));
            let f_srem = build_binop(&mut backend, &format!("srem_{w}"), |b, x, y| b.srem(x, y));
            let f_usat =
                build_binop(&mut backend, &format!("usat_{w}"), |b, x, y| b.uadd_sat(x, y));
            let f_imul = build_binop(&mut backend, &format!("imul_{w}"), |b, x, y| b.imul(x, y));

            let sentinel = 0xDEAD_BEEF_CAFE_BABEu64;
            let cases: &[(U256, U256)] = &[
                (mask, U256::from(1u64)),
                (mask, mask),
                (mask, U256::from(3u64)),
                (mask, U256::from(63u64)),
                (mask, U256::from(64u64)),
                (mask, U256::from(65u64)),
                (mask, U256::from(w - 1)),
                (mask, U256::from(w)),
                (mask, U256::from(w + 1)),
                (U256::from(1u64) << ((w - 1) as usize), U256::from(3u64)),
                (U256::from(1u64) << ((w - 1) as usize), U256::from(67u64)),
                (U256::from(1u64) << ((w - 1) as usize), U256::from(w - 1)),
                (U256::from(1u64) << ((w - 1) as usize), U256::from(w)),
                (
                    U256::from_limbs([
                        0x1234_5678_9abc_def0,
                        0xfedc_ba98_7654_3210,
                        0x5555_aaaa,
                        0,
                    ]) & mask,
                    U256::from(7u64),
                ),
                (
                    U256::from_limbs([
                        0x1234_5678_9abc_def0,
                        0xfedc_ba98_7654_3210,
                        0x5555_aaaa,
                        0,
                    ]) & mask,
                    U256::from(13u64),
                ),
            ];

            let check =
                |name: &str,
                 f: extern "C" fn(u64, *const [u64; 4], *const [u64; 4], *mut [u64; 4]) -> u64,
                 op: Op,
                 a_u: U256,
                 b_u: U256| {
                    let a = semantics::Bv::new(w, a_u);
                    let b = semantics::Bv::new(w, b_u);
                    let Some(expected) = semantics::eval_ir_op(&op, ty, &[a, b]) else {
                        return;
                    };
                    let al = *a.value.as_limbs();
                    let bl = *b.value.as_limbs();
                    let mut out = [0u64; 4];
                    let got_sentinel = f(sentinel, &al, &bl, &mut out);
                    assert_eq!(got_sentinel, sentinel, "{name} (w={w}) clobbered VReg(0)!");
                    let got = semantics::Bv::new(w, U256::from_limbs(out));
                    assert_eq!(
                        got, expected,
                        "{name} (w={w}) mismatch for a={:#x}, b={:#x}: expected {:#x}, got {:#x}",
                        a.value, b.value, expected.value, got.value
                    );
                };

            let dummy = ValueId(0);
            for &(a, b) in cases {
                check("ishl", f_shl, Op::Ishl(dummy, dummy), a, b);
                check("ushr", f_ushr, Op::Ushr(dummy, dummy), a, b);
                check("sshr", f_sshr, Op::Sshr(dummy, dummy), a, b);
                check("udiv", f_udiv, Op::Udiv(dummy, dummy), a, b);
                check("sdiv", f_sdiv, Op::Sdiv(dummy, dummy), a, b);
                check("urem", f_urem, Op::Urem(dummy, dummy), a, b);
                check("srem", f_srem, Op::Srem(dummy, dummy), a, b);
                check("uadd_sat", f_usat, Op::UaddSat(dummy, dummy), a, b);
                check("imul", f_imul, Op::Imul(dummy, dummy), a, b);
                check("imul_rev", f_imul, Op::Imul(dummy, dummy), b, a);
            }
        }
    }

    #[test]
    fn jit_seven_and_eight_integer_params() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let params = [i64_ty; 8];
        let names = ["p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7"];
        let (mut bcx, fid) =
            backend.build_function("sum8", Some(i64_ty), &params, &names, Linkage::Public).unwrap();
        let mut acc = bcx.fn_param(0);
        for i in 1..8 {
            let p = bcx.fn_param(i);
            acc = bcx.iadd(acc, p);
        }
        bcx.ret(&[acc]);
        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(1, 2, 3, 4, 5, 6, 70, 800), 891);
        assert_eq!(
            f(0, 0, 0, 0, 0, 0, 0x1111_2222_3333_4444, 0x5555_6666_7777_8888),
            0x6666_8888_aaaa_cccc
        );
    }

    #[test]
    fn jit_spill_slot_phi_swap_cycle() {
        // Test parallel-copy cycle breaking directly on spill slots via symbolic checker
        // AND end-to-end via a loop swapping two spilled phis.
        let mut next_spill = 4u32;
        let mut scratch_slot = None;
        let mut insts = Vec::new();
        let copies = [
            (regalloc::Loc::Slot(0), regalloc::Loc::Slot(1)),
            (regalloc::Loc::Slot(1), regalloc::Loc::Slot(0)),
            (regalloc::Loc::Slot(2), regalloc::Loc::Slot(3)),
            (regalloc::Loc::Slot(3), regalloc::Loc::Slot(2)),
        ];
        regalloc::emit_parallel_copies(&copies, &mut next_spill, &mut scratch_slot, &mut insts);
        regalloc_checker::verify_parallel_copies(&copies, &insts).unwrap();

        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, fid) = backend
            .build_function(
                "phi_swap_loop",
                Some(i64_ty),
                &[i64_ty, i64_ty, i64_ty],
                &["a", "b", "n"],
                Linkage::Public,
            )
            .unwrap();
        let entry = bcx.current_block().unwrap();
        let a0 = bcx.fn_param(0);
        let b0 = bcx.fn_param(1);
        let n0 = bcx.fn_param(2);
        let loop_bb = bcx.create_block("loop");
        let exit_bb = bcx.create_block("exit");
        bcx.br(loop_bb);

        bcx.switch_to_block(loop_bb);
        let pa = bcx.phi(i64_ty, &[(a0, entry)]);
        let pb = bcx.phi(i64_ty, &[(b0, entry)]);
        let pn = bcx.phi(i64_ty, &[(n0, entry)]);
        let zero = bcx.iconst(i64_ty, 0);
        let one = bcx.iconst(i64_ty, 1);
        let done = bcx.icmp(IntCC::Equal, pn, zero);
        let body_bb = bcx.create_block("body");
        bcx.brif(done, exit_bb, body_bb);

        bcx.switch_to_block(body_bb);
        let next_n = bcx.isub(pn, one);
        for (phi_v, incoming_v) in [(pa, pb), (pb, pa), (pn, next_n)] {
            let def_id = bcx.func().value_def[phi_v.0 as usize];
            if let Op::Phi(ref mut inc) = bcx.func_mut().insts[def_id.0 as usize].op {
                inc.push((incoming_v, body_bb));
            }
        }
        bcx.br(loop_bb);

        bcx.switch_to_block(exit_bb);
        let shift = bcx.iconst(i64_ty, 32);
        let hi = bcx.ishl(pa, shift);
        let packed = bcx.bitor(hi, pb);
        bcx.ret(&[packed]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn(u64, u64, u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(10, 20, 0), (10 << 32) | 20);
        assert_eq!(f(10, 20, 1), (20 << 32) | 10);
        assert_eq!(f(10, 20, 2), (10 << 32) | 20);
        assert_eq!(f(10, 20, 7), (20 << 32) | 10);
    }

    #[test]
    fn aegraph_escaped_slot_stackstore_and_non_rpo_order() {
        // 1. Escaped stack slot: Store(1, addr); StackStore(slot, 2); Load(addr) MUST return 2.
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, fid) = backend
            .build_function("escaped_slot", Some(i64_ty), &[], &[], Linkage::Public)
            .unwrap();
        let slot = bcx.new_stack_slot_raw(i64_ty, "s");
        let addr = bcx.stack_addr(i64_ty, slot);
        let c1 = bcx.iconst(i64_ty, 1);
        let c2 = bcx.iconst(i64_ty, 2);
        bcx.store(c1, addr);
        bcx.stack_store(c2, slot);
        let v = bcx.load(i64_ty, addr, "v");
        bcx.ret(&[v]);
        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn() -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(), 2);

        // 2. Non-RPO block_order: block B appears before its dominator A in block_order, and A
        //    aliases a value used by a non-Phi instruction in B.
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let (mut bcx, fid) = backend
            .build_function("non_rpo", Some(i64_ty), &[i64_ty], &["x"], Linkage::Public)
            .unwrap();
        let x = bcx.fn_param(0);
        let bb_b = bcx.create_block("b_before_a");
        let bb_a = bcx.create_block("a_dom");
        bcx.br(bb_a);

        bcx.switch_to_block(bb_a);
        let zero = bcx.iconst(i64_ty, 0);
        let aliased = bcx.iadd(x, zero); // aegraph rewrites aliased -> x and erases inst
        bcx.br(bb_b);

        bcx.switch_to_block(bb_b);
        let one = bcx.iconst(i64_ty, 1);
        let res = bcx.iadd(aliased, one);
        bcx.ret(&[res]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(41), 42);
    }

    #[test]
    fn jit_large_frame_emits_stack_probes_and_runs() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, fid) = backend
            .build_function("large_frame", Some(i64_ty), &[i64_ty], &["x"], Linkage::Public)
            .unwrap();
        bcx.add_function_attribute(
            None,
            Attribute::InlineStackProbes,
            FunctionAttributeLocation::Function,
        );
        let arr_ty = bcx.type_array(i64_ty, 2560); // 20 KiB frame
        let slot = bcx.new_stack_slot_raw(arr_ty, "big");
        let base = bcx.stack_addr(arr_ty, slot);
        let x = bcx.fn_param(0);
        bcx.store(x, base);
        let v = bcx.load(i64_ty, base, "v");
        bcx.ret(&[v]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(0x1234_5678), 0x1234_5678);
    }

    #[test]
    fn jit_switch_dense_jump_table_and_sparse_bst() {
        // Dense 512-case switch -> must emit O(1) MachInst::JumpTable.
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let i64_ty = backend.type_int(64);
        let (mut bcx, fid) = backend
            .build_function("dense_sw", Some(i64_ty), &[i64_ty], &["idx"], Linkage::Public)
            .unwrap();
        let idx = bcx.fn_param(0);
        let def_bb = bcx.create_block("def");
        let mut targets = Vec::new();
        for i in 0..512u64 {
            let bb = bcx.create_block(&format!("c{i}"));
            targets.push((i, bb));
        }
        bcx.switch(idx, def_bb, &targets, false);
        for &(i, bb) in &targets {
            bcx.switch_to_block(bb);
            let c = bcx.iconst(i64_ty, (i * 3 + 7) as i64);
            bcx.ret(&[c]);
        }
        bcx.switch_to_block(def_bb);
        let def_c = bcx.iconst(i64_ty, 99999);
        bcx.ret(&[def_c]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f: extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid).unwrap()) };
        assert_eq!(f(0), 7);
        assert_eq!(f(255), 255 * 3 + 7);
        assert_eq!(f(511), 511 * 3 + 7);
        assert_eq!(f(512), 99999);
        assert_eq!(f(u64::MAX), 99999);

        // Sparse 32-case switch -> must emit O(log N) binary search tree.
        let (mut bcx, fid_sp) = backend
            .build_function("sparse_sw", Some(i64_ty), &[i64_ty], &["idx"], Linkage::Public)
            .unwrap();
        let idx = bcx.fn_param(0);
        let def_bb = bcx.create_block("def");
        let mut sp_targets = Vec::new();
        for i in 0..32u64 {
            let bb = bcx.create_block(&format!("s{i}"));
            sp_targets.push((i * 100_000, bb));
        }
        bcx.switch(idx, def_bb, &sp_targets, false);
        for &(v, bb) in &sp_targets {
            bcx.switch_to_block(bb);
            let c = bcx.iconst(i64_ty, (v + 1) as i64);
            bcx.ret(&[c]);
        }
        bcx.switch_to_block(def_bb);
        let def_c = bcx.iconst(i64_ty, 77777);
        bcx.ret(&[def_c]);

        backend.verify_module().unwrap();
        backend.optimize_module().unwrap();
        let f_sp: extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(fid_sp).unwrap()) };
        assert_eq!(f_sp(0), 1);
        assert_eq!(f_sp(1_500_000), 1_500_001);
        assert_eq!(f_sp(3_100_000), 3_100_001);
        assert_eq!(f_sp(12345), 77777);
    }
}
