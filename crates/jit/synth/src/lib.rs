#![allow(clippy::needless_range_loop, clippy::missing_const_for_fn)]
//! Native x86-64 and AArch64 JIT backends with host-independent code generation.
//!
//! [`compile_for`] validates SSA before and after optimization and returns a target
//! image without mapping or executing it. [`EvmSynthBackend`] owns native mappings.

use evm2_jit_backend::{
    Attribute, Backend, BackendConfig, BackendTypes, Builder, CallConv, FunctionAttributeLocation,
    IntCC, Linkage, OptimizationLevel, Result, TailCallKind, TypeMethods, eyre,
};
use ruint::aliases::U256;
use std::{cell::RefCell, collections::HashMap, fmt::Write, fs, path::Path};

pub mod aarch64_emit;
pub mod aarch64_isle;
pub mod aarch64_mach;
pub mod aarch64_regalloc;
pub mod aarch64_semantics;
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

use aarch64_mach::{A64Func, A64Inst, A64Reg, Reg as A64Operand};
use ir::{BlockId, FuncDecl, FuncRef, Function, InstId, IrType, Module, Op, StackSlotId, ValueId};
use jit_mem::JitAllocation;

/// Target architecture and calling convention, independent of the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// x86-64 System V.
    X64SysV,
    /// Little-endian AArch64 with the Linux ABI.
    A64Linux,
    /// Apple Silicon, including Darwin argument placement.
    A64Darwin,
}

fn native_target() -> Result<Target> {
    if cfg!(all(unix, target_arch = "x86_64")) {
        #[cfg(target_arch = "x86_64")]
        if !std::is_x86_feature_detected!("popcnt") {
            return Err(eyre::eyre!("evm2-jit-synth requires x86-64 POPCNT CPU support"));
        }
        Ok(Target::X64SysV)
    } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
        Ok(Target::A64Linux)
    } else if cfg!(all(target_arch = "aarch64", target_os = "macos")) {
        Ok(Target::A64Darwin)
    } else {
        Err(eyre::eyre!("unsupported native JIT host"))
    }
}

fn verify_ir(module: &Module, func: &Function) -> Result<()> {
    func.verify().map_err(eyre::Report::msg)?;
    eyre::ensure!(func.params.len() == func.param_values.len(), "missing parameters");
    for (index, &value) in func.param_values.iter().enumerate() {
        let def = func.value_def[value.0 as usize];
        eyre::ensure!(
            matches!(func.insts[def.0 as usize].op, Op::Param(i) if i == index),
            "invalid parameter definition {index}"
        );
    }
    for bb in func.block_order.iter() {
        eyre::ensure!(
            func.last_live_inst(bb).is_some_and(|id| func.insts[id.0 as usize].op.is_terminator()),
            "unterminated block {bb:?} in {}",
            func.name
        );
    }
    for inst in &func.insts {
        match &inst.op {
            Op::Param(i) => {
                eyre::ensure!(
                    func.params.get(*i) == Some(&inst.ty)
                        && func.param_values.get(*i).copied() == inst.result,
                    "invalid parameter {i}"
                );
            }
            Op::Ret(value) => {
                eyre::ensure!(value.map(|v| func.value_type(v)) == func.ret, "invalid return type");
            }
            Op::Call { func: callee, args } => {
                let decl = module
                    .decls
                    .get(callee.0 as usize)
                    .ok_or_else(|| eyre::eyre!("unknown callee"))?;
                eyre::ensure!(
                    decl.accepts_arity(args.len())
                        && args.iter().zip(&decl.params).all(|(&v, &ty)| func.value_type(v) == ty)
                        && inst.result.map(|_| inst.ty) == decl.ret,
                    "call signature mismatch for {}",
                    decl.name
                );
            }
            Op::DataAddr(id) => {
                eyre::ensure!((id.0 as usize) < module.data.len(), "invalid data reference")
            }
            _ => {}
        }
    }
    Ok(())
}

// The allocator checks its symbolic bindings and copy schedules while they are
// still available. Check the physical operands in the final stream independently.
fn verify_a64_allocation(machine: &mut A64Func) -> Result<()> {
    eyre::ensure!(
        machine.layout().map_err(eyre::Report::msg)? == machine.frame,
        "invalid A64 frame"
    );
    for (i, reg) in machine.saved.iter().enumerate() {
        eyre::ensure!(
            A64Reg::CALLEE_SAVED.contains(reg) && !machine.saved[..i].contains(reg),
            "invalid A64 save list"
        );
    }
    for inst in &mut machine.insts {
        match inst {
            A64Inst::Parallel(_) => eyre::bail!("unresolved A64 parallel copies"),
            A64Inst::Spill(_, slot) | A64Inst::Reload(_, slot) if *slot >= machine.spills => {
                eyre::bail!("invalid A64 spill slot")
            }
            _ => {}
        }
        // Comparisons keep NZCV and discard each limb of the subtraction.
        // Other definitions must still have a writable destination.
        let flags_only = matches!(inst, A64Inst::SubsRR(..) | A64Inst::SbcsRR(..));
        let mut valid = true;
        inst.regs(|r, def| {
            valid &= match *r {
                A64Operand::V(_) => false,
                A64Operand::P(p) => {
                    A64Reg::TEMPS.contains(&p)
                        || machine.saved.contains(&p)
                        || p == A64Reg::X8
                        || (p == A64Reg::Xzr && (!def || flags_only))
                        || (!def && matches!(p, A64Reg::Sp | A64Reg::X29))
                }
            };
        });
        eyre::ensure!(valid, "invalid A64 allocation: {inst:?}");
    }
    Ok(())
}

// Host-independent images and disassembly cannot embed addresses of temporary
// JIT mappings. Split their caller blocks at local calls and join inlined returns
// at a continuation. Native compilation instead links owned helper mappings.
fn inline_helper(
    caller: &mut Function,
    block: BlockId,
    call: InstId,
    body: &Function,
    args: &[ValueId],
) -> Result<BlockId> {
    let mut values = vec![ValueId(u32::MAX); body.value_types.len()];
    for (&param, &arg) in body.param_values.iter().zip(args) {
        values[param.0 as usize] = arg;
    }
    let mut blocks = vec![BlockId(u32::MAX); body.blocks.len()];
    for bb in body.block_order.iter() {
        blocks[bb.0 as usize] = caller.create_block(&body.blocks[bb.0 as usize].name);
    }
    let dest = |bb: BlockId| blocks[bb.0 as usize];
    let next = caller.create_block("call.cont");
    caller.push_void_inst(block, Op::Br(dest(body.block_order.first().unwrap())));
    let slots = u32::try_from(caller.stack_slots.len())?;
    caller.stack_slots.extend_from_slice(&body.stack_slots);
    caller.inline_stack_probes |= body.inline_stack_probes;
    let start = caller.insts.len();
    let mut returns = Vec::new();
    for bb in body.block_order.iter() {
        for &id in &body.blocks[bb.0 as usize].insts {
            let inst = &body.insts[id.0 as usize];
            let mut op = inst.op.clone();
            match &mut op {
                Op::Param(_) | Op::Nop => continue,
                Op::Ret(value) => {
                    if let Some(v) = *value {
                        returns.push((v, dest(bb)));
                    }
                    op = Op::Br(next);
                }
                Op::StackLoad(slot) | Op::StackStore(slot, _) | Op::StackAddr(slot) => {
                    slot.0 = slots
                        .checked_add(slot.0)
                        .ok_or_else(|| eyre::eyre!("too many local slots"))?;
                }
                Op::Phi(inputs) => {
                    for (_, pred) in inputs {
                        *pred = dest(*pred);
                    }
                }
                Op::Br(to) => *to = dest(*to),
                Op::BrIf { then_bb, else_bb, .. } => {
                    *then_bb = dest(*then_bb);
                    *else_bb = dest(*else_bb);
                }
                Op::Switch { default_bb, targets, .. } => {
                    *default_bb = dest(*default_bb);
                    for (_, to) in targets {
                        *to = dest(*to);
                    }
                }
                _ => {}
            }
            if let Some(v) = inst.result {
                values[v.0 as usize] = caller.push_value_inst(dest(bb), inst.ty, op).1;
            } else {
                caller.push_void_inst(dest(bb), op);
            }
        }
    }
    // Forward references in loop phis are known only after creating all definitions.
    let map = |v: ValueId| values[v.0 as usize];
    for inst in &mut caller.insts[start..] {
        inst.op.map_uses(map);
    }
    let site = &mut caller.insts[call.0 as usize];
    if site.result.is_some() {
        eyre::ensure!(!returns.is_empty(), "local helper has no returning path");
        for (v, _) in &mut returns {
            *v = map(*v);
        }
        site.op = Op::Phi(returns);
        caller.blocks[next.0 as usize].insts.push(call);
    } else {
        site.op = Op::Nop;
    }
    Ok(next)
}

fn resolve_helpers(module: &Module, func: &Function) -> Result<Option<Function>> {
    let local = |inst: &ir::InstData| match inst.op {
        Op::Call { func, .. } if module.decls[func.0 as usize].address.is_none() => Some(func),
        _ => None,
    };
    if !func.insts.iter().any(|inst| local(inst).is_some()) {
        return Ok(None);
    }
    let mut bodies = HashMap::new();
    for body in &module.functions {
        eyre::ensure!(bodies.insert(body.name.as_str(), body).is_none(), "duplicate local body");
    }
    let mut out = func.clone();
    let mut budget = ir::CompileBudget::new(func.insts.len());
    // Bound both nested calls and total expansion, including repeated large
    // variable-length operands. Recursive definitions cannot grow unboundedly.
    for _ in 0..16 {
        let mut tails: Vec<_> = (0..out.blocks.len()).map(|i| BlockId(i as u32)).collect();
        for bb in out.block_order.iter().collect::<Vec<_>>() {
            if !out.blocks[bb.0 as usize]
                .insts
                .iter()
                .any(|id| local(&out.insts[id.0 as usize]).is_some())
            {
                continue;
            }
            let mut tail = bb;
            for id in std::mem::take(&mut out.blocks[bb.0 as usize].insts) {
                let inst = &out.insts[id.0 as usize];
                if let Some(callee) = local(inst)
                    && let Op::Call { args, .. } = &inst.op
                {
                    let decl = &module.decls[callee.0 as usize];
                    let body = bodies
                        .get(decl.name.as_str())
                        .ok_or_else(|| eyre::eyre!("unresolved call to {}", decl.name))?;
                    eyre::ensure!(
                        body.params == decl.params
                            && body.ret == decl.ret
                            && body.params.len() == args.len(),
                        "local signature mismatch"
                    );
                    for count in [
                        body.insts.len(),
                        body.blocks.len(),
                        body.value_types.len(),
                        body.stack_slots.len(),
                    ] {
                        budget.debit(count).map_err(eyre::Report::msg)?;
                    }
                    for inst in &body.insts {
                        let extra = match &inst.op {
                            Op::Switch { targets, .. } => targets.len(),
                            Op::Phi(inputs) => inputs.len(),
                            Op::Call { args, .. } => args.len(),
                            _ => continue,
                        };
                        budget.debit(extra).map_err(eyre::Report::msg)?;
                    }
                    verify_ir(module, body)?;
                    let args = args.clone();
                    tail = inline_helper(&mut out, tail, id, body, &args)?;
                } else {
                    out.blocks[tail.0 as usize].insts.push(id);
                }
            }
            tails[bb.0 as usize] = tail;
        }
        for inst in &mut out.insts {
            if let Op::Phi(inputs) = &mut inst.op {
                for (_, pred) in inputs {
                    if let Some(&tail) = tails.get(pred.0 as usize) {
                        *pred = tail;
                    }
                }
            }
        }
        verify_ir(module, &out)?;
        if !out.insts.iter().any(|inst| local(inst).is_some()) {
            return Ok(Some(out));
        }
    }
    eyre::bail!("recursive or deeply nested local calls")
}

fn emit(
    target: Target,
    module: &Module,
    func: &Function,
    dump: Option<&mut String>,
) -> Result<(Vec<u8>, usize)> {
    verify_ir(module, func)?;
    let linked = resolve_helpers(module, func)?;
    let func = linked.as_ref().unwrap_or(func);
    let image = match target {
        Target::X64SysV => {
            let mut machine = isle::lower_function(module, func).map_err(eyre::Report::msg)?;
            regalloc::allocate_registers(&mut machine).map_err(eyre::Report::msg)?;
            regalloc_checker::verify_allocation(&machine).map_err(eyre::Report::msg)?;
            let code = x64_emit::emit_function(module, &machine).map_err(eyre::Report::msg)?;
            if let Some(out) = dump {
                out.push_str(&machine.dump());
            }
            (code.bytes, code.code_size)
        }
        Target::A64Linux | Target::A64Darwin => {
            let (mut machine, code) =
                aarch64_emit::compile_aarch64(module, func, target == Target::A64Darwin)
                    .map_err(eyre::Report::msg)?;
            verify_a64_allocation(&mut machine)?;
            if let Some(out) = dump {
                writeln!(out, "; fn @{} (frame={}B)", func.name, machine.frame.size)?;
                for inst in &machine.insts {
                    writeln!(out, "  {inst:?}")?;
                }
            }
            (code.bytes, code.code_size)
        }
    };
    eyre::ensure!(
        image.0.len() <= ir::CompileBudget::new(func.insts.len()).max_code_bytes,
        "JIT image too large"
    );
    Ok(image)
}

/// Verify, optimize a private copy, allocate, validate and emit code plus trailing
/// constant data. External addresses in the image are those supplied by the module.
pub fn compile_for(
    target: Target,
    module: &ir::Module,
    func: &ir::Function,
) -> eyre::Result<Vec<u8>> {
    verify_ir(module, func)?;
    let mut optimized = func.clone();
    aegraph::optimize_function_with_options(&mut optimized, true);
    Ok(emit(target, module, &optimized, None)?.0)
}

/// A builder type retains the full element path until GEP has resolved every
/// stride. The lowered IR only needs the outer array size and element size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SynthType {
    ir: IrType,
    element: Option<usize>,
}

impl From<IrType> for SynthType {
    fn from(ir: IrType) -> Self {
        Self { ir, element: None }
    }
}

#[derive(Debug, Default)]
struct ArrayTypes {
    elements: Vec<SynthType>,
    ids: HashMap<SynthType, usize>,
}

impl ArrayTypes {
    fn array(&mut self, ty: SynthType, size: u32) -> SynthType {
        let id = *self.ids.entry(ty).or_insert_with(|| {
            self.elements.push(ty);
            self.elements.len() - 1
        });
        SynthType { ir: ty.ir.array_of(size), element: Some(id) }
    }
}

fn new_body(
    name: &str,
    params: &[SynthType],
    ret: Option<SynthType>,
    linkage: Linkage,
) -> Function {
    let mut func = Function::new(
        name.to_owned(),
        params.iter().map(|t| t.ir).collect(),
        ret.map(|t| t.ir),
        linkage,
    );
    let entry = func.create_block("entry");
    for (i, ty) in params.iter().enumerate() {
        let (_, value) = func.push_value_inst(entry, ty.ir, Op::Param(i));
        func.param_values.push(value);
    }
    func
}

/// Compiled function identifier in `EvmSynthBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SynthFuncId(pub u32);

/// Native JIT backend implementing `evm2_jit_backend::Backend`.
#[derive(Debug)]
pub struct EvmSynthBackend {
    target: Target,
    enable_dse: bool,
    arrays: RefCell<ArrayTypes>,
    build_error: Option<String>,
    config: BackendConfig,
    module: Module,
    /// JIT-compiled allocations indexed by `SynthFuncId`.
    jit_allocs: HashMap<SynthFuncId, (String, JitAllocation)>,
    sizes: Vec<(SynthFuncId, String, usize)>,
    /// Monotonic ID counter across `clear_ir` calls so old `SynthFuncId`s remain unique.
    next_func_id: u32,
    /// Maps `SynthFuncId` to index in `module.functions` (for current IR module).
    id_to_ir: HashMap<SynthFuncId, usize>,
}

impl EvmSynthBackend {
    /// Creates a new `EvmSynthBackend` instance.
    pub fn new(aot: bool) -> Result<Self> {
        if aot {
            return Err(eyre::eyre!("evm2-jit-synth currently supports JIT mode only"));
        }
        Ok(Self {
            target: native_target()?,
            enable_dse: true,
            arrays: RefCell::default(),
            build_error: None,
            config: BackendConfig::default(),
            module: Module::default(),
            jit_allocs: HashMap::new(),
            sizes: Vec::new(),
            next_func_id: 0,
            id_to_ir: HashMap::new(),
        })
    }

    /// Whether native JIT compilation is available on this host and CPU.
    pub fn is_supported() -> bool {
        native_target().is_ok()
    }

    /// Enable or disable dead-store elimination independently of other rewrites.
    pub fn set_dse(&mut self, enabled: bool) {
        self.enable_dse = enabled;
    }

    /// Transfer the requested entry point and its local callees to the caller.
    pub fn take_allocation(&mut self, id: SynthFuncId) -> Option<JitAllocation> {
        let (_, allocation) = self.jit_allocs.remove(&id)?;
        self.id_to_ir.remove(&id);
        self.sizes.retain(|(other, _, _)| *other != id);
        Some(allocation)
    }

    fn compile_native(&self, root: usize) -> Result<JitAllocation> {
        let compile = |module: &Module, body: &Function| {
            let (bytes, code_size) = emit(self.target, module, body, None)?;
            JitAllocation::new(&bytes, code_size)
        };
        let bodies = &self.module.functions;
        let entry = &bodies[root];
        if !entry.insts.iter().any(|inst| {
            matches!(inst.op, Op::Call { func, .. }
                if self.module.decls.get(func.0 as usize).is_some_and(|d| d.address.is_none()))
        }) {
            return compile(&self.module, entry);
        }

        // Addresses belong to this entry's allocation, not to the reusable IR.
        // Work on a private declaration table so failures and ownership transfers
        // cannot leave dangling addresses behind for a later compilation.
        let mut linked = Module {
            decls: self.module.decls.clone(),
            data: self.module.data.clone(),
            ..Module::default()
        };
        let by_name: HashMap<_, _> =
            bodies.iter().enumerate().map(|(i, f)| (f.name.as_str(), i)).collect();
        let mut helpers = Vec::new();
        let mut active = vec![false; bodies.len()];
        active[root] = true;
        // Iterative postorder: each call site is visited once, and a shared
        // helper is compiled only once, before any of its callers.
        let mut stack = vec![(root, 0)];
        while let Some((i, next)) = stack.last_mut() {
            let body = &bodies[*i];
            if let Some(inst) = body.insts.get(*next) {
                *next += 1;
                if let Op::Call { func, .. } = inst.op {
                    let decl = linked
                        .decls
                        .get(func.0 as usize)
                        .ok_or_else(|| eyre::eyre!("unknown callee"))?;
                    if decl.address.is_none() {
                        let &callee = by_name
                            .get(decl.name.as_str())
                            .ok_or_else(|| eyre::eyre!("unresolved call to {}", decl.name))?;
                        eyre::ensure!(!active[callee], "recursive local call to {}", decl.name);
                        eyre::ensure!(
                            bodies[callee].params == decl.params && bodies[callee].ret == decl.ret,
                            "local signature mismatch for {}",
                            decl.name
                        );
                        active[callee] = true;
                        stack.push((callee, 0));
                    }
                }
                continue;
            }
            let allocation = compile(&linked, body)?;
            if *i == root {
                return Ok(allocation.with_helpers(helpers));
            }
            let id = self
                .module
                .find_decl(&body.name)
                .ok_or_else(|| eyre::eyre!("missing declaration for {}", body.name))?;
            linked.decls[id.0 as usize].address = Some(allocation.addr());
            helpers.push(allocation);
            active[*i] = false;
            stack.pop();
        }
        eyre::bail!("missing entry point")
    }

    fn check_builder(&self) -> Result<()> {
        if let Some(error) = &self.build_error {
            eyre::bail!("{error}");
        }
        Ok(())
    }
}

impl BackendTypes for EvmSynthBackend {
    type Type = SynthType;
    type Value = ValueId;
    type StackSlot = StackSlotId;
    type BasicBlock = BlockId;
    type Function = FuncRef;
    type Inst = InstId;
}

impl TypeMethods for EvmSynthBackend {
    fn type_ptr(&self) -> Self::Type {
        IrType::Ptr.into()
    }

    fn type_ptr_sized_int(&self) -> Self::Type {
        IrType::Int(64).into()
    }

    fn type_int(&self, bits: u32) -> Self::Type {
        IrType::Int(bits).into()
    }

    fn type_array(&self, ty: Self::Type, size: u32) -> Self::Type {
        self.arrays.borrow_mut().array(ty, size)
    }

    fn type_bit_width(&self, ty: Self::Type) -> u32 {
        ty.ir.bit_width()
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
        // Codegen requests both snapshots before jit_function. Never reuse a
        // previous mapping's lowering (or mutate the IR to obtain a dump).
        self.check_builder()?;
        for func in &self.module.functions {
            emit(self.target, &self.module, func, Some(&mut out))?;
        }
        fs::write(path, out)?;
        Ok(())
    }

    fn is_aot(&self) -> bool {
        false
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
        eyre::ensure!(self.function_name_is_unique(name), "function {name} already defined");
        let func = new_body(name, params, ret, linkage);
        let entry = func.block_order.first().unwrap();
        let id = SynthFuncId(self.next_func_id);
        self.next_func_id =
            self.next_func_id.checked_add(1).ok_or_else(|| eyre::eyre!("function ID overflow"))?;
        let fn_idx = self.module.functions.len();
        self.module.functions.push(func);
        self.id_to_ir.insert(id, fn_idx);
        let mut builder = SynthBuilder {
            module: &mut self.module,
            fn_idx,
            current_bb: Some(entry),
            arrays: &self.arrays,
            build_error: &mut self.build_error,
        };
        builder.add_function(name, params, ret, None, linkage, CallConv::Default);
        Ok((builder, id))
    }

    fn verify_module(&mut self) -> Result<()> {
        self.check_builder()?;
        for func in &self.module.functions {
            verify_ir(&self.module, func)?;
        }
        Ok(())
    }

    fn optimize_module(&mut self) -> Result<()> {
        self.verify_module()?;
        if self.config.opt_level != OptimizationLevel::None {
            for func in &mut self.module.functions {
                aegraph::optimize_function_with_options(func, self.enable_dse);
            }
            self.verify_module()?;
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

        self.check_builder()?;
        let alloc = self.compile_native(fn_idx)?;
        let addr = alloc.addr();
        self.sizes.push((id, func.name.clone(), alloc.code_size()));
        self.jit_allocs.insert(id, (func.name.clone(), alloc));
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
        self.sizes.iter().map(|(_, n, sz)| (n.clone(), *sz)).collect()
    }

    fn clear_ir(&mut self) -> Result<()> {
        self.module = Module::default();
        self.id_to_ir.clear();
        self.sizes.clear();
        self.build_error = None;
        Ok(())
    }

    unsafe fn free_function(&mut self, id: Self::FuncId) -> Result<()> {
        self.take_allocation(id);
        self.id_to_ir.remove(&id);
        Ok(())
    }

    unsafe fn free_all_functions(&mut self) -> Result<()> {
        self.jit_allocs.clear();
        self.clear_ir()
    }
}

/// SSA IR builder for `EvmSynthBackend`.
#[derive(Debug)]
pub struct SynthBuilder<'a> {
    module: &'a mut Module,
    arrays: &'a RefCell<ArrayTypes>,
    build_error: &'a mut Option<String>,
    fn_idx: usize,
    current_bb: Option<BlockId>,
}

impl<'a> SynthBuilder<'a> {
    /// Create a constant array without truncating input elements to the backend
    /// trait's u64 interface. Each element occupies exactly its IR storage width.
    pub fn const_array_wide(&mut self, ty: SynthType, values: &[U256]) -> ValueId {
        self.array_data(ty, values.iter().copied())
    }

    fn array_data(&mut self, ty: SynthType, values: impl Iterator<Item = U256>) -> ValueId {
        let IrType::Int(width @ (1 | 8 | 16 | 32 | 64 | 128 | 160 | 256)) = ty.ir else {
            self.build_error.get_or_insert_with(|| "unsupported constant array element".into());
            return self.nullptr();
        };
        let mut bytes = Vec::new();
        for value in values {
            let le = semantics::mask_u256(width, value).to_le_bytes::<32>();
            bytes.extend_from_slice(&le[..ty.ir.byte_size() as usize]);
        }
        let id = self.module.add_data(bytes, ty.ir.alloc_align().min(16));
        self.emit_val(IrType::Ptr, Op::DataAddr(id))
    }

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
    fn emit_val(&mut self, ty: impl Into<SynthType>, op: Op) -> ValueId {
        let bb = self.bb();
        self.func_mut().push_value_inst(bb, ty.into().ir, op).1
    }

    #[inline]
    fn emit_void(&mut self, op: Op) -> InstId {
        let bb = self.bb();
        self.func_mut().push_void_inst(bb, op)
    }
}

impl BackendTypes for SynthBuilder<'_> {
    type Type = SynthType;
    type Value = ValueId;
    type StackSlot = StackSlotId;
    type BasicBlock = BlockId;
    type Function = FuncRef;
    type Inst = InstId;
}

impl TypeMethods for SynthBuilder<'_> {
    fn type_ptr(&self) -> Self::Type {
        IrType::Ptr.into()
    }

    fn type_ptr_sized_int(&self) -> Self::Type {
        IrType::Int(64).into()
    }

    fn type_int(&self, bits: u32) -> Self::Type {
        IrType::Int(bits).into()
    }

    fn type_array(&self, ty: Self::Type, size: u32) -> Self::Type {
        self.arrays.borrow_mut().array(ty, size)
    }

    fn type_bit_width(&self, ty: Self::Type) -> u32 {
        ty.ir.bit_width()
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
        let w = ty.ir.bit_width();
        let u = if value < 0 {
            let abs = U256::from(value.unsigned_abs());
            semantics::mask_u256(w, U256::ZERO.wrapping_sub(abs))
        } else {
            semantics::mask_u256(w, U256::from(value as u64))
        };
        self.emit_val(ty, Op::Const(u))
    }

    fn uconst(&mut self, ty: Self::Type, value: u64) -> Self::Value {
        let u = semantics::mask_u256(ty.ir.bit_width(), U256::from(value));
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
        self.array_data(ty, values.iter().copied().map(U256::from))
    }

    fn nullptr(&mut self) -> Self::Value {
        self.emit_val(IrType::Ptr, Op::Const(U256::ZERO))
    }

    fn new_stack_slot_raw(&mut self, ty: Self::Type, name: &str) -> Self::StackSlot {
        let id = StackSlotId(self.func().stack_slots.len() as u32);
        let ty = ty.ir;
        let byte_size = ty.byte_size();
        let align = ty.alloc_align().max(8);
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
        self.emit_val(ty, Op::Load { ptr, align: ty.ir.byte_size().min(8) })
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
        if values.len() > 1 {
            self.build_error.get_or_insert_with(|| "multiple return values are unsupported".into());
        }
        self.emit_void(Op::Ret(values.first().copied()));
    }

    fn icmp(&mut self, cond: IntCC, lhs: Self::Value, rhs: Self::Value) -> Self::Value {
        self.emit_val(IrType::Int(1), Op::Icmp(cond, lhs, rhs))
    }

    fn icmp_imm(&mut self, cond: IntCC, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty.into(), rhs);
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
        self.build_error.get_or_insert_with(|| "indirect branches are unsupported".into());
    }

    fn phi(&mut self, ty: Self::Type, incoming: &[(Self::Value, Self::BasicBlock)]) -> Self::Value {
        let bb = self.bb();
        self.func_mut().prepend_value_inst(bb, ty.ir, Op::Phi(incoming.to_vec())).1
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
        let c = self.iconst(ty.into(), rhs);
        self.iadd(lhs, c)
    }

    fn isub_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty.into(), rhs);
        self.isub(lhs, c)
    }

    fn imul_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty.into(), rhs);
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
        let c = self.iconst(ty.into(), rhs);
        self.bitor(lhs, c)
    }

    fn bitand_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty.into(), rhs);
        self.bitand(lhs, c)
    }

    fn bitxor_imm(&mut self, lhs: Self::Value, rhs: i64) -> Self::Value {
        let ty = self.func().value_type(lhs);
        let c = self.iconst(ty.into(), rhs);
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
        let mut ty = ty;
        for (i, &index) in indexes.iter().enumerate() {
            if i != 0 {
                let Some(element) =
                    ty.element.and_then(|id| self.arrays.borrow().elements.get(id).copied())
                else {
                    self.build_error.get_or_insert_with(|| "GEP indexes a non-array".into());
                    return cur;
                };
                ty = element;
            }
            let Some(scale) = ty.ir.checked_byte_size() else {
                self.build_error.get_or_insert_with(|| "GEP stride overflow".into());
                return cur;
            };
            cur = self.emit_val(IrType::Ptr, Op::Gep { ptr: cur, index, scale });
        }
        cur
    }

    fn tail_call(
        &mut self,
        function: Self::Function,
        args: &[Self::Value],
        tail_call: TailCallKind,
    ) -> Option<Self::Value> {
        if tail_call == TailCallKind::MustTail {
            self.build_error.get_or_insert_with(|| "mandatory tail calls are unsupported".into());
        }
        let Some(decl) = self.module.decls.get(function.0 as usize) else {
            self.build_error.get_or_insert_with(|| "invalid function reference".into());
            return None;
        };
        let ret = decl.ret;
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
        build: impl FnOnce(&mut Self),
    ) -> Self::Function {
        let id = self.add_function(name, params, ret, None, linkage, CallConv::Default);
        if !self.module.functions.iter().any(|f| f.name == name) {
            let body = new_body(name, params, ret, linkage);
            let previous = (self.fn_idx, self.current_bb);
            self.fn_idx = self.module.functions.len();
            self.current_bb = Some(body.block_order.first().unwrap());
            self.module.functions.push(body);
            build(self);
            (self.fn_idx, self.current_bb) = previous;
        }
        id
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
        let ret = ret.map(|t| t.ir);
        if let Some(f) = self.module.find_decl(name) {
            let decl = &mut self.module.decls[f.0 as usize];
            if decl.ret != ret
                || !decl.params.iter().copied().eq(params.iter().map(|t| t.ir))
                || decl.call_conv != call_conv
                || (address.is_some() && decl.address.is_some() && address != decl.address)
            {
                self.build_error
                    .get_or_insert_with(|| format!("conflicting declaration for {name}"));
            } else if address.is_some() {
                decl.address = address;
            }
            return f;
        }
        self.module.add_decl(FuncDecl {
            name: name.to_string(),
            params: params.iter().map(|t| t.ir).collect(),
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
    use crate::{
        aarch64_semantics::{Arm64State, decode_a64, execute_a64_image},
        mach::{MachInst, PReg, Reg, VReg},
        semantics::{Bv, eval_ir_op, width_mask},
    };

    const TARGETS: [Target; 3] = [Target::X64SysV, Target::A64Linux, Target::A64Darwin];

    fn arm_state(args: &[u64]) -> Arm64State {
        let mut state = Arm64State { pc: 0x10_0000, sp: 0x80_0000, ..Arm64State::default() };
        state.x[..args.len()].copy_from_slice(args);
        state
    }

    fn arm_images(backend: &EvmSynthBackend, id: SynthFuncId) -> [(Vec<u8>, usize); 2] {
        let func = &backend.module.functions[backend.id_to_ir[&id]];
        [Target::A64Linux, Target::A64Darwin].map(|target| {
            let image = emit(target, &backend.module, func, None).unwrap();
            let (words, trailing) = image.0[..image.1].as_chunks::<4>();
            assert!(trailing.is_empty());
            for &word in words {
                decode_a64(u32::from_le_bytes(word)).unwrap();
            }
            image
        })
    }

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
    fn native_and_decoded_images_match_ir_at_every_width() {
        // Pointer operands let the same entry ABI exercise every width, including
        // integers too large for a SysV register result. Check the whole output
        // buffer, including poison bytes immediately following short stores.
        const SENTINEL: u64 = 0xdead_beef_cafe_babe;
        let mixed =
            U256::from_limbs([0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210, 0x5555_aaaa, 7]);
        for w in [1, 8, 16, 32, 64, 128, 160, 256] {
            let max = width_mask(w);
            let min = U256::from(1) << ((w - 1) as usize);
            let cases = [
                (max, U256::ZERO),
                (U256::ZERO, U256::ZERO),
                (max, max),
                (min, max),
                (mixed, !mixed),
                (min, U256::from(3)),
                (mixed, U256::from(7)),
                (U256::from(13), mixed),
                (max, U256::from(1)),
                (max, U256::from(3)),
                (max, U256::from(63)),
                (max, U256::from(64)),
                (max, U256::from(65)),
                (min, U256::from(67)),
                (min, U256::from(w - 1)),
                (min, U256::from(w)),
                (max, U256::from(w - 1)),
                (max, U256::from(w)),
                (max, U256::from(w + 1)),
            ];
            for op in [
                Op::Iadd,
                Op::Isub,
                Op::Imul,
                Op::UaddSat,
                Op::Udiv,
                Op::Sdiv,
                Op::Urem,
                Op::Srem,
                Op::Ishl,
                Op::Ushr,
                Op::Sshr,
            ] {
                let mut backend = EvmSynthBackend::new(false).unwrap();
                let word = backend.type_int(64);
                let ptr = backend.type_ptr();
                let ty = backend.type_int(w);
                let (mut builder, id) = backend
                    .build_function(
                        "binop",
                        Some(word),
                        &[word, ptr, ptr, ptr],
                        &["sentinel", "a", "b", "out"],
                        Linkage::Public,
                    )
                    .unwrap();
                let sentinel = builder.fn_param(0);
                let pa = builder.fn_param(1);
                let pb = builder.fn_param(2);
                let out = builder.fn_param(3);
                let a = builder.load(ty, pa, "a");
                let b = builder.load(ty, pb, "b");
                let operation = op(a, b);
                let result = builder.emit_val(ty, operation.clone());
                builder.store(result, out);
                builder.ret(&[sentinel]);
                backend.optimize_module().unwrap();
                let images = arm_images(&backend, id);
                // SAFETY: The entry has this C ABI, the backend owns it for the
                // entire loop, and all three pointers reference full-sized buffers.
                let native: extern "C" fn(
                    u64,
                    *const [u64; 4],
                    *const [u64; 4],
                    *mut [u64; 4],
                ) -> u64 = unsafe { std::mem::transmute(backend.jit_function(id).unwrap()) };
                for (x, y) in cases {
                    let args = [Bv::new(w, x), Bv::new(w, y)];
                    let result = eval_ir_op(&operation, ty.ir, &args).unwrap();
                    let mut expected = [0xa5; 32];
                    let len = ty.ir.byte_size() as usize;
                    expected[..len].copy_from_slice(&result.value.to_le_bytes::<32>()[..len]);
                    let mut output = [0xa5a5_a5a5_a5a5_a5a5; 4];
                    assert_eq!(
                        native(SENTINEL, &args[0].limbs(), &args[1].limbs(), &mut output),
                        SENTINEL
                    );
                    assert_eq!(
                        U256::from_limbs(output).to_le_bytes::<32>(),
                        expected,
                        "native {operation:?} {args:?}"
                    );
                    let mut state = arm_state(&[SENTINEL, 0x1000, 0x2000, 0x3000]);
                    for i in 0..4 {
                        let off = i as u64 * 8;
                        state.store(0x1000 + off, 8, args[0].limbs()[i]);
                        state.store(0x2000 + off, 8, args[1].limbs()[i]);
                        state.store(0x3000 + off, 8, 0xa5a5_a5a5_a5a5_a5a5);
                    }
                    for (bytes, size) in &images {
                        let end = execute_a64_image(bytes, *size, state.clone(), 2048).unwrap();
                        assert_eq!(end.x[0], SENTINEL);
                        let got = std::array::from_fn(|i| end.load(0x3000 + i as u64, 1) as u8);
                        assert_eq!(got, expected, "A64 {operation:?} {args:?}");
                    }
                }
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
        regalloc::emit_parallel_copies(&copies, &mut next_spill, &mut scratch_slot, &mut insts)
            .unwrap();
        regalloc_checker::verify_parallel_copies(&copies, &insts).unwrap();
        insts.pop();
        assert!(regalloc_checker::verify_parallel_copies(&copies, &insts).is_err());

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
        for (bytes, size) in arm_images(&backend, fid) {
            // Each backedge consumes one SUB (3 gas), even ignoring branch
            // costs. Potential = 64 fixed instructions + 16 per remaining gas.
            // Exhausting the budget is a hard error, not a skipped comparison.
            for n in [0, 1, 2, 7, 64, 1025] {
                let (a, b) = if n % 2 == 0 { (10, 20) } else { (20, 10) };
                let expected = (a << 32) | b;
                assert_eq!(f(10, 20, n), expected);
                let fuel = 64 + 16 * 3 * n as usize;
                let initial = arm_state(&[10, 20, n]);
                let end = execute_a64_image(&bytes, size, initial, fuel).unwrap();
                assert_eq!(end.x[0], expected);
            }
            assert!(execute_a64_image(&bytes, size, arm_state(&[10, 20, 1025]), 64).is_err());
        }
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
        let func = &backend.module.functions[0];
        let mut x64 = isle::lower_function(&backend.module, func).unwrap();
        regalloc::allocate_registers(&mut x64).unwrap();
        assert!((20480..=65536).contains(&x64.frame_size().unwrap()));
        for darwin in [false, true] {
            let (arm, code) = aarch64_emit::compile_aarch64(&backend.module, func, darwin).unwrap();
            assert!((20480..=65536).contains(&(arm.frame.size + arm.frame.align)));
            let state = arm_state(&[0x1234_5678]);
            let end = execute_a64_image(&code.bytes, code.code_size, state, 1024).unwrap();
            assert_eq!(end.x[0], 0x1234_5678);
        }
        let mut oversized = func.clone();
        oversized.stack_slots[0].ty = IrType::Array(8, 8193);
        oversized.stack_slots[0].byte_size = 65544;
        for target in TARGETS {
            assert!(compile_for(target, &backend.module, &oversized).is_err());
        }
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

    #[test]
    fn nested_gep_and_stack_slot_use_each_dimension() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let word = backend.type_int(64);
        let row = backend.type_array(word, 3);
        let matrix = backend.type_array(row, 2);
        let (mut b, id) = backend
            .build_function("element", Some(word), &[word, word], &["i", "j"], Linkage::Public)
            .unwrap();
        let slot = b.new_stack_slot_raw(matrix, "matrix");
        let base = b.stack_addr(matrix, slot);
        for i in 0..6 {
            let index = b.iconst(word, i);
            let value = b.iconst(word, 100 + i);
            let addr = b.gep(word, base, &[index], "cell");
            b.store(value, addr);
        }
        let zero = b.iconst(word, 0);
        let i = b.fn_param(0);
        let j = b.fn_param(1);
        let addr = b.gep(matrix, base, &[zero, i, j], "selected");
        let value = b.load(word, addr, "value");
        b.ret(&[value]);
        backend.optimize_module().unwrap();
        // SAFETY: The ABI matches and all tested coordinates are in bounds.
        let f: extern "C" fn(u64, u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(id).unwrap()) };
        for (bytes, size) in arm_images(&backend, id) {
            for i in 0..2 {
                for j in 0..3 {
                    let expected = 100 + i * 3 + j;
                    assert_eq!(f(i, j), expected);
                    let end = execute_a64_image(&bytes, size, arm_state(&[i, j]), 512).unwrap();
                    assert_eq!(end.x[0], expected);
                }
            }
        }
    }

    #[test]
    fn native_support_matches_constructor() {
        assert_eq!(EvmSynthBackend::is_supported(), EvmSynthBackend::new(false).is_ok());
        #[cfg(all(unix, target_arch = "x86_64"))]
        assert_eq!(EvmSynthBackend::is_supported(), std::is_x86_feature_detected!("popcnt"));
    }

    #[test]
    fn nested_gep_rejects_overflowing_child_stride() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let word = backend.type_int(64);
        let ptr = backend.type_ptr();
        let inner = backend.type_array(word, 1 << 29);
        let outer = backend.type_array(inner, 1);
        let (mut b, id) = backend
            .build_function("overflow", Some(ptr), &[ptr], &["ptr"], Linkage::Public)
            .unwrap();
        let base = b.fn_param(0);
        let one = b.iconst(word, 1);
        let address = b.gep(outer, base, &[one], "next");
        b.ret(&[address]);
        assert!(backend.verify_module().is_err());
        assert!(backend.jit_function(id).is_err());
    }

    #[test]
    fn constant_elements_are_masked_and_packed_at_their_storage_width() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let (mut b, _) = backend.build_function("arrays", None, &[], &[], Linkage::Public).unwrap();
        let wide = U256::from_limbs([1, 2, 3, 4]);
        for w in [1, 8, 16, 32, 64, 128, 160, 256] {
            let ty = b.type_int(w);
            b.const_array(ty, &[u64::MAX, 2]);
            b.const_array_wide(ty, &[wide, U256::MAX]);
            let count = b.module.data.len();
            let size = ty.ir.byte_size() as usize;
            for (blob, values) in b.module.data[count - 2..]
                .iter()
                .zip([[U256::from(u64::MAX), U256::from(2)], [wide, U256::MAX]])
            {
                assert_eq!(blob.bytes.len(), 2 * size);
                for (element, value) in blob.bytes.chunks_exact(size).zip(values) {
                    assert_eq!(U256::from_le_slice(element), value & width_mask(w));
                }
            }
        }
        b.ret(&[]);
        backend.verify_module().unwrap();
    }

    #[test]
    fn build_declared_body_once_and_restore_caller() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let word = backend.type_int(64);
        let (mut b, id) =
            backend.build_function("caller", Some(word), &[], &[], Linkage::Public).unwrap();
        let bb = b.create_block("continuation");
        b.br(bb);
        b.switch_to_block(bb);
        let declared = b.add_function(
            "helper",
            &[word],
            Some(word),
            None,
            Linkage::Private,
            CallConv::Default,
        );
        let helper =
            b.get_or_build_function("helper", &[word], Some(word), Linkage::Private, |b| {
                let x = b.fn_param(0);
                let y = b.iadd_imm(x, 1);
                b.ret(&[y]);
            });
        assert_eq!(helper, declared);
        assert_eq!(b.current_block(), Some(bb));
        assert_eq!(b.num_fn_params(), 0);
        b.get_or_build_function("helper", &[word], Some(word), Linkage::Private, |_| {
            panic!("duplicate body")
        });
        let x = b.iconst(word, 40);
        let once = b.call(helper, &[x]).unwrap();
        let twice = b.call(helper, &[once]).unwrap();
        b.ret(&[twice]);
        backend.optimize_module().unwrap();
        assert_eq!(backend.module.functions.len(), 2);
        for target in TARGETS {
            let bytes = compile_for(target, &backend.module, &backend.module.functions[0]).unwrap();
            if target != Target::X64SysV {
                let end = execute_a64_image(&bytes, bytes.len(), arm_state(&[]), 256).unwrap();
                assert_eq!(end.x[0], 42);
            }
        }
        backend.jit_function(id).unwrap();
        let allocation = backend.take_allocation(id).unwrap();
        drop(backend);
        // SAFETY: The transferred entry owns the helper used by both calls.
        let run: extern "C" fn() -> u64 = unsafe { std::mem::transmute(allocation.addr()) };
        assert_eq!(run(), 42);
    }

    #[test]
    fn helper_returns_merge_before_the_callers_phi() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let word = backend.type_int(64);
        let (mut b, id) =
            backend.build_function("select", Some(word), &[word], &["x"], Linkage::Public).unwrap();
        let helper = b.get_or_build_function("clamp", &[word], Some(word), Linkage::Private, |b| {
            let value = b.fn_param(0);
            let limit = b.iconst(word, 10);
            let low = b.icmp(IntCC::UnsignedLessThan, value, limit);
            let smaller = b.create_block("smaller");
            let larger = b.create_block("larger");
            b.brif(low, smaller, larger);
            b.switch_to_block(smaller);
            b.ret(&[value]);
            b.switch_to_block(larger);
            b.ret(&[limit]);
        });
        let entry = b.current_block().unwrap();
        let input = b.fn_param(0);
        let zero = b.icmp_imm(IntCC::Equal, input, 0);
        let invoke = b.create_block("invoke");
        let exit = b.create_block("exit");
        b.brif(zero, exit, invoke);
        b.switch_to_block(invoke);
        let result = b.call(helper, &[input]).unwrap();
        b.br(exit);
        b.switch_to_block(exit);
        let result = b.phi(word, &[(input, entry), (result, invoke)]);
        b.ret(&[result]);
        backend.optimize_module().unwrap();
        // SAFETY: The entry accepts and returns a u64, and the backend remains live.
        let run: extern "C" fn(u64) -> u64 =
            unsafe { std::mem::transmute(backend.jit_function(id).unwrap()) };
        for (bytes, size) in arm_images(&backend, id) {
            for x in [0, 1, 9, 10, u64::MAX] {
                let end = execute_a64_image(&bytes, size, arm_state(&[x]), 256).unwrap();
                assert_eq!(end.x[0], x.min(10));
                assert_eq!(run(x), x.min(10));
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn transferred_entry_owns_each_transitive_helper_once() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let word = backend.type_int(64);
        let (mut b, id) =
            backend.build_function("entry", Some(word), &[word], &["x"], Linkage::Public).unwrap();
        let twice = b.get_or_build_function("twice", &[word], Some(word), Linkage::Private, |b| {
            let inc = b.get_or_build_function("inc", &[word], Some(word), Linkage::Private, |b| {
                let x = b.fn_param(0);
                let y = b.iadd_imm(x, 1);
                b.ret(&[y]);
            });
            let x = b.fn_param(0);
            let y = b.call(inc, &[x]).unwrap();
            let z = b.call(inc, &[y]).unwrap();
            b.ret(&[z]);
        });
        let x = b.fn_param(0);
        let result = b.call(twice, &[x]).unwrap();
        b.ret(&[result]);
        let address = backend.jit_function(id).unwrap();
        let allocation = backend.take_allocation(id).unwrap();
        // All three small functions fit in one page each.
        let page = JitAllocation::new(&[0], 1).unwrap().mapped_len();
        assert_eq!(allocation.mapped_len(), 3 * page);
        assert_eq!(allocation.addr(), address);
        drop(backend);
        // SAFETY: The signature matches and the allocation keeps every callee alive.
        let run: extern "C" fn(u64) -> u64 = unsafe { std::mem::transmute(allocation.addr()) };
        assert_eq!(run(40), 42);
        assert_eq!(run(u64::MAX), 1);
    }

    #[test]
    fn recursive_local_calls_fail_closed() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let (mut b, id) =
            backend.build_function("recursive", None, &[], &[], Linkage::Public).unwrap();
        let this = b.get_function("recursive").unwrap();
        assert!(b.call(this, &[]).is_none());
        b.ret(&[]);
        for target in TARGETS {
            assert!(compile_for(target, &backend.module, &backend.module.functions[0]).is_err());
        }
        assert!(backend.jit_function(id).is_err());
        assert!(backend.take_allocation(id).is_none());
    }

    #[test]
    fn mapping_ownership_follows_ids_across_clear() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let mut build = |name| {
            let (mut b, id) =
                backend.build_function(name, None, &[], &[], Linkage::Public).unwrap();
            b.ret(&[]);
            (id, backend.jit_function(id).unwrap())
        };
        let (first, addr) = build("first");
        let (second, other) = build("second");
        assert_ne!(addr, other);
        backend.clear_ir().unwrap();
        let alloc = backend.take_allocation(first).unwrap();
        assert_eq!(addr, alloc.addr());
        assert!(backend.take_allocation(first).is_none());
        assert_eq!(backend.jit_function(second).unwrap(), other);
        // SAFETY: No function pointer into the second mapping is in use.
        unsafe { backend.free_function(second) }.unwrap();
        assert!(backend.function_name(second).is_none());
        assert!(backend.jit_function(second).is_err());
        assert!(backend.take_allocation(second).is_none());
        assert_eq!(alloc.addr(), addr);
    }

    #[test]
    fn a64_compare_and_min_max_discard_subtraction_results() {
        let module = Module::default();
        for width in [64, 128] {
            let ty = IrType::Int(width);
            let a = ValueId(0);
            let b = ValueId(1);
            for op in [
                Op::Icmp(IntCC::UnsignedLessThan, a, b),
                Op::Icmp(IntCC::SignedGreaterThanOrEqual, a, b),
                Op::Umin(a, b),
                Op::Umax(a, b),
            ] {
                let ret = if matches!(op, Op::Icmp(..)) { IrType::Int(1) } else { ty };
                let mut f = new_body("compare", &[ty.into(); 2], Some(ret.into()), Linkage::Public);
                let entry = f.block_order.first().unwrap();
                let result = f.push_value_inst(entry, ret, op.clone()).1;
                f.push_void_inst(entry, Op::Ret(Some(result)));
                for target in [Target::A64Linux, Target::A64Darwin] {
                    let image = compile_for(target, &module, &f).unwrap();
                    let max = width_mask(width);
                    let high = U256::from(1) << ((width - 1) as usize);
                    for (x, y) in
                        [(max, max), (high, max), (high, U256::from(1)), (U256::ZERO, high)]
                    {
                        let args = [Bv::new(width, x), Bv::new(width, y)];
                        let expected = eval_ir_op(&op, ret, &args).unwrap();
                        let mut state = arm_state(&[]);
                        let n = ty.num_limbs();
                        state.x[..n].copy_from_slice(&args[0].limbs()[..n]);
                        state.x[n..2 * n].copy_from_slice(&args[1].limbs()[..n]);
                        let end = execute_a64_image(&image, image.len(), state, 128).unwrap();
                        let k = ret.num_limbs();
                        assert_eq!(end.x[..k], expected.limbs()[..k], "{target:?} {op:?} {args:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn reject_invalid_ir_allocations_and_machine_words() {
        let module = Module::default();
        let mut f = new_body(
            "identity",
            &[IrType::Int(64).into()],
            Some(IrType::Int(64).into()),
            Linkage::Public,
        );
        let block = f.block_order.first().unwrap();
        let ret = f.push_void_inst(block, Op::Ret(Some(f.param_values[0])));
        let mut bad = f.clone();
        bad.insts[ret.0 as usize].op = Op::Ret(Some(ValueId(u32::MAX)));
        assert!(bad.verify().is_err());
        for target in TARGETS {
            assert!(compile_for(target, &module, &bad).is_err());
        }

        let mut x64 = isle::lower_function(&module, &f).unwrap();
        regalloc::allocate_registers(&mut x64).unwrap();
        regalloc_checker::verify_allocation(&x64).unwrap();
        for dst in [Reg::Virt(VReg(0)), Reg::Phys(PReg::Rsp)] {
            x64.blocks[0].insts.insert(0, MachInst::MovImm64 { dst, imm: 0 });
            assert!(regalloc_checker::verify_allocation(&x64).is_err());
            x64.blocks[0].insts.remove(0);
        }
        for darwin in [false, true] {
            let (mut machine, mut code) =
                aarch64_emit::compile_aarch64(&module, &f, darwin).unwrap();
            verify_a64_allocation(&mut machine).unwrap();
            machine.insts.push(A64Inst::Reload(A64Operand::P(A64Reg::X9), machine.spills));
            assert!(verify_a64_allocation(&mut machine).is_err());
            machine.insts.pop();
            for dst in [A64Reg::X18, A64Reg::Xzr, A64Reg::Sp, A64Reg::X29] {
                machine.insts.push(A64Inst::MovImm64(A64Operand::P(dst), 1));
                assert!(verify_a64_allocation(&mut machine).is_err());
                machine.insts.pop();
            }

            let head = u32::from_le_bytes(code.bytes[..4].try_into().unwrap());
            assert!(decode_a64(head).is_ok());
            let broken = head ^ 1;
            assert!(decode_a64(broken).is_err());
            code.bytes[..4].copy_from_slice(&broken.to_le_bytes());
            assert!(execute_a64_image(&code.bytes, code.code_size, arm_state(&[7]), 128).is_err());
        }
    }

    #[test]
    fn unsupported_builder_operations_fail_before_emission() {
        let mut backend = EvmSynthBackend::new(false).unwrap();
        let (mut b, id) =
            backend.build_function("indirect", None, &[], &[], Linkage::Public).unwrap();
        let addr = b.nullptr();
        b.br_indirect(addr, &[]);
        assert!(backend.verify_module().is_err());
        assert!(backend.optimize_module().is_err());
        assert!(backend.jit_function(id).is_err());
        backend.clear_ir().unwrap();

        let word = backend.type_int(64);
        let (mut b, id) = backend
            .build_function("returns_two", Some(word), &[word], &["x"], Linkage::Public)
            .unwrap();
        let v = b.fn_param(0);
        b.ret(&[v, v]);
        assert!(backend.jit_function(id).is_err());
        backend.clear_ir().unwrap();

        let wide = backend.type_int(256);
        let (mut b, _) =
            backend.build_function("wide", Some(wide), &[wide], &["x"], Linkage::Public).unwrap();
        let v = b.fn_param(0);
        b.ret(&[v]);
        assert!(
            compile_for(Target::X64SysV, &backend.module, &backend.module.functions[0]).is_err()
        );
    }

    #[test]
    fn dse_and_lowering_snapshots_follow_the_current_ir() {
        for enable in [false, true] {
            let mut backend = EvmSynthBackend::new(false).unwrap();
            if !enable {
                backend.set_dse(false);
            }
            let ptr = backend.type_ptr();
            let (mut b, _) = backend
                .build_function("overwrite", None, &[ptr], &["ptr"], Linkage::Public)
                .unwrap();
            let p = b.fn_param(0);
            let a = b.iconst(b.type_int(64), 1);
            let c = b.iconst(b.type_int(64), 2);
            b.store(a, p);
            b.store(c, p);
            b.ret(&[]);
            let snapshot = |backend: &EvmSynthBackend| {
                let f = &backend.module.functions[0];
                let count = f.insts.iter().filter(|i| matches!(i.op, Op::Store { .. })).count();
                let mut dump = String::new();
                emit(backend.target, &backend.module, f, Some(&mut dump)).unwrap();
                assert!(!dump.is_empty());
                (count, dump)
            };
            let (before, unoptimized) = snapshot(&backend);
            assert_eq!(before, 2);
            backend.optimize_module().unwrap();
            let (after, optimized) = snapshot(&backend);
            assert_eq!(after, if enable { 1 } else { 2 });
            assert_eq!(optimized != unoptimized, enable);
            assert!(backend.jit_allocs.is_empty());
        }
    }

    #[test]
    fn disjoint_stores_have_bounded_growth() {
        let measure = |n: usize| {
            let mut backend = EvmSynthBackend::new(false).unwrap();
            let ptr = backend.type_ptr();
            let word = backend.type_int(64);
            let (mut b, _) =
                backend.build_function("stores", None, &[ptr], &["ptr"], Linkage::Public).unwrap();
            let base = b.fn_param(0);
            for i in 0..n {
                let index = b.uconst(word, i as u64);
                let address = b.gep(word, base, &[index], "element");
                b.store(index, address);
            }
            b.ret(&[]);
            backend.optimize_module().unwrap();
            let f = &backend.module.functions[0];
            assert_eq!(f.insts.iter().filter(|i| matches!(i.op, Op::Store { .. })).count(), n);
            TARGETS.map(|target| emit(target, &backend.module, f, None).unwrap().0.len())
        };
        let half = measure(8192);
        let full = measure(16384);
        for (a, b) in half.into_iter().zip(full) {
            assert!(b > a && b <= 2 * a + 4096, "{a} -> {b}");
        }
    }

    #[test]
    fn wide_switch_has_linear_image_growth_and_checks_upper_limbs() {
        let measure = |n: u64| {
            let mut backend = EvmSynthBackend::new(false).unwrap();
            let word = backend.type_int(64);
            let ptr = backend.type_ptr();
            let (mut b, id) = backend
                .build_function("wide_switch", Some(word), &[ptr], &["p"], Linkage::Public)
                .unwrap();
            let p = b.fn_param(0);
            let value = b.load(b.type_int(256), p, "index");
            let miss = b.create_block("miss");
            let even = b.create_block("even");
            let odd = b.create_block("odd");
            let cases =
                (0..n).rev().map(|i| (i, if i % 2 == 0 { even } else { odd })).collect::<Vec<_>>();
            b.switch(value, miss, &cases, false);
            for (bb, k) in [(miss, 99), (even, 0), (odd, 1)] {
                b.switch_to_block(bb);
                let result = b.iconst(word, k);
                b.ret(&[result]);
            }
            backend.optimize_module().unwrap();
            // SAFETY: Each call passes a pointer to four readable limbs and
            // the mapping remains owned by the backend.
            let f: extern "C" fn(*const [u64; 4]) -> u64 =
                unsafe { std::mem::transmute(backend.jit_function(id).unwrap()) };
            let images = arm_images(&backend, id);
            for (lo, hi) in [(0, 0), (n - 1, 0), (n, 0), (n - 1, 1)] {
                let expected = if hi != 0 || lo >= n { 99 } else { lo % 2 };
                assert_eq!(f(&[lo, 0, 0, hi]), expected);
                let mut state = arm_state(&[0x1000]);
                state.store(0x1000, 8, lo);
                state.store(0x1018, 8, hi);
                for (bytes, size) in &images {
                    assert_eq!(
                        execute_a64_image(bytes, *size, state.clone(), 256).unwrap().x[0],
                        expected
                    );
                }
            }
            let x64 = compile_for(Target::X64SysV, &backend.module, &backend.module.functions[0])
                .unwrap();
            [x64.len(), images[0].0.len(), images[1].0.len()]
        };
        let half = measure(4096);
        let full = measure(8192);
        for (a, b) in half.into_iter().zip(full) {
            assert!(b > a && b <= 2 * a + 4096, "{a} -> {b}");
        }
    }
}
