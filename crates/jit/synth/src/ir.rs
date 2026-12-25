//! Compact SSA intermediate representation for `evm2-jit-synth`.

use evm2_jit_backend::{CallConv, IntCC, Linkage};
use ruint::aliases::U256;
use std::fmt;

/// IR type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IrType {
    /// Integer of `bits` width (1, 8, 16, 32, 64, 128, 160, 256).
    Int(u32),
    /// 64-bit untyped pointer.
    Ptr,
    /// Fixed-size array (used for stack slots and GEP stride computation).
    Array(u32, u32), // (elem_size_bytes, len)
}

impl IrType {
    /// Bit width of a scalar/pointer type.
    #[inline]
    pub const fn bit_width(self) -> u32 {
        match self {
            Self::Int(bits) => bits,
            Self::Ptr => 64,
            Self::Array(elem_bytes, len) => elem_bytes * len * 8,
        }
    }

    /// Size in bytes in memory.
    #[inline]
    pub const fn byte_size(self) -> u32 {
        match self {
            Self::Int(bits) => bits.div_ceil(8),
            Self::Ptr => 8,
            Self::Array(elem_bytes, len) => elem_bytes * len,
        }
    }

    /// Element byte size for GEP indexing on arrays.
    #[inline]
    pub const fn elem_byte_size(self) -> u32 {
        match self {
            Self::Array(elem_bytes, _) => elem_bytes,
            other => other.byte_size(),
        }
    }

    /// Number of 64-bit register limbs needed to hold a value of this type.
    #[inline]
    pub const fn num_limbs(self) -> usize {
        match self {
            Self::Int(bits) if bits <= 64 => 1,
            Self::Int(bits) if bits <= 128 => 2,
            Self::Int(bits) if bits <= 192 => 3,
            Self::Int(bits) if bits <= 256 => 4,
            Self::Ptr => 1,
            Self::Int(_) | Self::Array(_, _) => 1,
        }
    }

    /// Returns true if this is a multi-limb integer (> 64 bits).
    #[inline]
    pub const fn is_wide(self) -> bool {
        matches!(self, Self::Int(bits) if bits > 64)
    }
}

impl fmt::Display for IrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Int(bits) => write!(f, "i{bits}"),
            Self::Ptr => write!(f, "ptr"),
            Self::Array(elem, len) => write!(f, "[{elem}B x {len}]"),
        }
    }
}

/// SSA value identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ValueId(pub u32);

/// Basic block identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlockId(pub u32);

/// Instruction identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstId(pub u32);

/// Stack slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StackSlotId(pub u32);

/// Function reference identifier within a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FuncRef(pub u32);

/// Constant data blob identifier in the module's read-only data pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataId(pub u32);

/// IR instruction operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// No-op (used for removed instructions or placeholders).
    Nop,
    /// Function parameter at index.
    Param(usize),
    /// Constant integer up to 256 bits (stored as little-endian 4 limbs).
    Const(U256),
    /// Address of a read-only constant data blob in `.rodata`.
    DataAddr(DataId),
    /// Address of a stack slot.
    StackAddr(StackSlotId),
    /// Load from a stack slot.
    StackLoad(StackSlotId),
    /// Store value to a stack slot.
    StackStore(StackSlotId, ValueId),
    /// Load from a pointer with alignment.
    Load {
        /// Pointer value.
        ptr: ValueId,
        /// Alignment in bytes.
        align: u32,
    },
    /// Store value to a pointer with alignment.
    Store {
        /// Value to store.
        val: ValueId,
        /// Pointer value.
        ptr: ValueId,
        /// Alignment in bytes.
        align: u32,
    },
    /// Byte-stride pointer offset: `ptr + index * scale`.
    Gep {
        /// Base pointer.
        ptr: ValueId,
        /// Index value (signed).
        index: ValueId,
        /// Scale in bytes.
        scale: u32,
    },
    /// Memory copy: `memcpy(dst, src, len)`.
    Memcpy {
        /// Destination pointer.
        dst: ValueId,
        /// Source pointer.
        src: ValueId,
        /// Length in bytes.
        len: ValueId,
    },
    /// SSA Phi node: `[(val, pred_block), ...]`.
    Phi(Vec<(ValueId, BlockId)>),
    /// Select: `if cond != 0 { then_val } else { else_val }`.
    Select {
        /// Condition (`i1`).
        cond: ValueId,
        /// Value when condition is true.
        then_val: ValueId,
        /// Value when condition is false.
        else_val: ValueId,
    },
    /// Integer comparison producing `i1`.
    Icmp(IntCC, ValueId, ValueId),
    /// Wrapping integer add.
    Iadd(ValueId, ValueId),
    /// Wrapping integer sub.
    Isub(ValueId, ValueId),
    /// Wrapping integer mul.
    Imul(ValueId, ValueId),
    /// Unsigned division.
    Udiv(ValueId, ValueId),
    /// Signed division.
    Sdiv(ValueId, ValueId),
    /// Unsigned remainder.
    Urem(ValueId, ValueId),
    /// Signed remainder.
    Srem(ValueId, ValueId),
    /// Unsigned saturating add.
    UaddSat(ValueId, ValueId),
    /// Unsigned max.
    Umax(ValueId, ValueId),
    /// Unsigned min.
    Umin(ValueId, ValueId),
    /// Byte swap.
    Bswap(ValueId),
    /// Bitwise OR.
    Bitor(ValueId, ValueId),
    /// Bitwise AND.
    Bitand(ValueId, ValueId),
    /// Bitwise XOR.
    Bitxor(ValueId, ValueId),
    /// Bitwise NOT.
    Bitnot(ValueId),
    /// Count leading zeros (returns bit_width for 0).
    Clz(ValueId),
    /// Population count.
    Popcnt(ValueId),
    /// Logical shift left.
    Ishl(ValueId, ValueId),
    /// Logical shift right.
    Ushr(ValueId, ValueId),
    /// Arithmetic shift right.
    Sshr(ValueId, ValueId),
    /// Zero-extend to `ty`.
    Zext(ValueId),
    /// Sign-extend to `ty`.
    Sext(ValueId),
    /// Truncate to `ty`.
    Ireduce(ValueId),
    /// Cast integer to pointer (or vice versa).
    IntToPtr(ValueId),
    /// Call a function.
    Call {
        /// Target function reference.
        func: FuncRef,
        /// Argument values.
        args: Vec<ValueId>,
    },
    /// Unconditional branch.
    Br(BlockId),
    /// Conditional branch.
    BrIf {
        /// Condition (`i1`).
        cond: ValueId,
        /// Target when true.
        then_bb: BlockId,
        /// Target when false.
        else_bb: BlockId,
        /// Hint that `then_bb` is cold.
        then_cold: bool,
    },
    /// Multi-way branch.
    Switch {
        /// Scrutinee value.
        index: ValueId,
        /// Default target block.
        default_bb: BlockId,
        /// `(case_value, target_block)` pairs.
        targets: Vec<(u64, BlockId)>,
    },
    /// Return from function.
    Ret(Option<ValueId>),
    /// Unreachable trap.
    Unreachable,
}

impl Op {
    /// Returns true if this instruction terminates a basic block.
    #[inline]
    pub const fn is_terminator(&self) -> bool {
        matches!(
            self,
            Self::Br(_)
                | Self::BrIf { .. }
                | Self::Switch { .. }
                | Self::Ret(_)
                | Self::Unreachable
        )
    }

    /// Returns true if this operation is pure (no side effects, no memory read/write,
    /// deterministic).
    #[inline]
    pub const fn is_pure(&self) -> bool {
        matches!(
            self,
            Self::Const(_)
                | Self::DataAddr(_)
                | Self::StackAddr(_)
                | Self::Gep { .. }
                | Self::Select { .. }
                | Self::Icmp(..)
                | Self::Iadd(..)
                | Self::Isub(..)
                | Self::Imul(..)
                | Self::UaddSat(..)
                | Self::Umax(..)
                | Self::Umin(..)
                | Self::Bswap(_)
                | Self::Bitor(..)
                | Self::Bitand(..)
                | Self::Bitxor(..)
                | Self::Bitnot(_)
                | Self::Clz(_)
                | Self::Popcnt(_)
                | Self::Ishl(..)
                | Self::Ushr(..)
                | Self::Sshr(..)
                | Self::Zext(_)
                | Self::Sext(_)
                | Self::Ireduce(_)
                | Self::IntToPtr(_)
        )
    }

    /// Visits every `ValueId` read by this op.
    pub fn visit_uses(&self, mut f: impl FnMut(ValueId)) {
        match self {
            Self::Nop
            | Self::Param(_)
            | Self::Const(_)
            | Self::DataAddr(_)
            | Self::StackAddr(_)
            | Self::StackLoad(_)
            | Self::Br(_)
            | Self::Unreachable => {}
            Self::StackStore(_, v)
            | Self::Load { ptr: v, .. }
            | Self::Bswap(v)
            | Self::Bitnot(v)
            | Self::Clz(v)
            | Self::Popcnt(v)
            | Self::Zext(v)
            | Self::Sext(v)
            | Self::Ireduce(v)
            | Self::IntToPtr(v)
            | Self::BrIf { cond: v, .. }
            | Self::Switch { index: v, .. } => f(*v),
            Self::Ret(Some(v)) => f(*v),
            Self::Ret(None) => {}
            Self::Store { val, ptr, .. } => {
                f(*val);
                f(*ptr);
            }
            Self::Gep { ptr, index, .. } => {
                f(*ptr);
                f(*index);
            }
            Self::Memcpy { dst, src, len } => {
                f(*dst);
                f(*src);
                f(*len);
            }
            Self::Phi(incoming) => {
                for &(v, _) in incoming {
                    f(v);
                }
            }
            Self::Select { cond, then_val, else_val } => {
                f(*cond);
                f(*then_val);
                f(*else_val);
            }
            Self::Icmp(_, a, b)
            | Self::Iadd(a, b)
            | Self::Isub(a, b)
            | Self::Imul(a, b)
            | Self::Udiv(a, b)
            | Self::Sdiv(a, b)
            | Self::Urem(a, b)
            | Self::Srem(a, b)
            | Self::UaddSat(a, b)
            | Self::Umax(a, b)
            | Self::Umin(a, b)
            | Self::Bitor(a, b)
            | Self::Bitand(a, b)
            | Self::Bitxor(a, b)
            | Self::Ishl(a, b)
            | Self::Ushr(a, b)
            | Self::Sshr(a, b) => {
                f(*a);
                f(*b);
            }
            Self::Call { args, .. } => {
                for &a in args {
                    f(a);
                }
            }
        }
    }

    /// Rewrites every `ValueId` read by this op in place.
    pub fn map_uses(&mut self, mut f: impl FnMut(ValueId) -> ValueId) {
        match self {
            Self::Nop
            | Self::Param(_)
            | Self::Const(_)
            | Self::DataAddr(_)
            | Self::StackAddr(_)
            | Self::StackLoad(_)
            | Self::Br(_)
            | Self::Unreachable => {}
            Self::StackStore(_, v)
            | Self::Load { ptr: v, .. }
            | Self::Bswap(v)
            | Self::Bitnot(v)
            | Self::Clz(v)
            | Self::Popcnt(v)
            | Self::Zext(v)
            | Self::Sext(v)
            | Self::Ireduce(v)
            | Self::IntToPtr(v)
            | Self::BrIf { cond: v, .. }
            | Self::Switch { index: v, .. } => *v = f(*v),
            Self::Ret(Some(v)) => *v = f(*v),
            Self::Ret(None) => {}
            Self::Store { val, ptr, .. } => {
                *val = f(*val);
                *ptr = f(*ptr);
            }
            Self::Gep { ptr, index, .. } => {
                *ptr = f(*ptr);
                *index = f(*index);
            }
            Self::Memcpy { dst, src, len } => {
                *dst = f(*dst);
                *src = f(*src);
                *len = f(*len);
            }
            Self::Phi(incoming) => {
                for (v, _) in incoming {
                    *v = f(*v);
                }
            }
            Self::Select { cond, then_val, else_val } => {
                *cond = f(*cond);
                *then_val = f(*then_val);
                *else_val = f(*else_val);
            }
            Self::Icmp(_, a, b)
            | Self::Iadd(a, b)
            | Self::Isub(a, b)
            | Self::Imul(a, b)
            | Self::Udiv(a, b)
            | Self::Sdiv(a, b)
            | Self::Urem(a, b)
            | Self::Srem(a, b)
            | Self::UaddSat(a, b)
            | Self::Umax(a, b)
            | Self::Umin(a, b)
            | Self::Bitor(a, b)
            | Self::Bitand(a, b)
            | Self::Bitxor(a, b)
            | Self::Ishl(a, b)
            | Self::Ushr(a, b)
            | Self::Sshr(a, b) => {
                *a = f(*a);
                *b = f(*b);
            }
            Self::Call { args, .. } => {
                for a in args {
                    *a = f(*a);
                }
            }
        }
    }
}

/// An IR instruction record.
#[derive(Clone, Debug)]
pub struct InstData {
    /// Operation.
    pub op: Op,
    /// Optional result value and its type.
    pub result: Option<ValueId>,
    /// Result type (or `IrType::Int(0)` for void).
    pub ty: IrType,
}

/// Stack slot declaration.
#[derive(Clone, Debug)]
pub struct StackSlotData {
    /// Slot name.
    pub name: String,
    /// Slot type.
    pub ty: IrType,
    /// Size in bytes.
    pub byte_size: u32,
    /// Alignment in bytes.
    pub align: u32,
}

/// Basic block in a function.
#[derive(Clone, Debug)]
pub struct BlockData {
    /// Block name.
    pub name: String,
    /// Instructions in program order.
    pub insts: Vec<InstId>,
}

/// Declared external or internal function signature.
#[derive(Clone, Debug)]
pub struct FuncDecl {
    /// Symbol name.
    pub name: String,
    /// Parameter types.
    pub params: Vec<IrType>,
    /// Return type.
    pub ret: Option<IrType>,
    /// Runtime address if imported.
    pub address: Option<usize>,
    /// Linkage.
    pub linkage: Linkage,
    /// Calling convention.
    pub call_conv: CallConv,
}

/// A compiled SSA function.
#[derive(Clone, Debug)]
pub struct Function {
    /// Function name.
    pub name: String,
    /// Parameter types.
    pub params: Vec<IrType>,
    /// Return type.
    pub ret: Option<IrType>,
    /// Linkage.
    pub linkage: Linkage,
    /// Parameter value IDs.
    pub param_values: Vec<ValueId>,
    /// All instructions in the function.
    pub insts: Vec<InstData>,
    /// Value types indexed by `ValueId.0`.
    pub value_types: Vec<IrType>,
    /// Defining instruction for each value.
    pub value_def: Vec<InstId>,
    /// Basic blocks in creation order.
    pub blocks: Vec<BlockData>,
    /// Layout order of blocks (supports `create_block_after`).
    pub block_order: Vec<BlockId>,
    /// Stack slots.
    pub stack_slots: Vec<StackSlotData>,
    /// Whether inline 4 KiB stack probes were requested.
    pub inline_stack_probes: bool,
}

impl Function {
    /// Creates a new empty function.
    pub const fn new(
        name: String,
        params: Vec<IrType>,
        ret: Option<IrType>,
        linkage: Linkage,
    ) -> Self {
        Self {
            name,
            params,
            ret,
            linkage,
            param_values: Vec::new(),
            insts: Vec::new(),
            value_types: Vec::new(),
            value_def: Vec::new(),
            blocks: Vec::new(),
            block_order: Vec::new(),
            stack_slots: Vec::new(),
            inline_stack_probes: false,
        }
    }

    /// Returns the type of a value.
    #[inline]
    pub fn value_type(&self, v: ValueId) -> IrType {
        self.value_types[v.0 as usize]
    }

    /// Creates a new basic block.
    pub fn create_block(&mut self, name: &str) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BlockData { name: name.to_string(), insts: Vec::new() });
        self.block_order.push(id);
        id
    }

    /// Creates a new basic block placed immediately after `after` in layout order.
    pub fn create_block_after(&mut self, after: BlockId, name: &str) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BlockData { name: name.to_string(), insts: Vec::new() });
        if let Some(pos) = self.block_order.iter().position(|&b| b == after) {
            self.block_order.insert(pos + 1, id);
        } else {
            self.block_order.push(id);
        }
        id
    }

    /// Appends an instruction that produces a value to `block`.
    pub fn push_value_inst(&mut self, block: BlockId, ty: IrType, op: Op) -> (InstId, ValueId) {
        let inst_id = InstId(self.insts.len() as u32);
        let val_id = ValueId(self.value_types.len() as u32);
        self.value_types.push(ty);
        self.value_def.push(inst_id);
        self.insts.push(InstData { op, result: Some(val_id), ty });
        self.blocks[block.0 as usize].insts.push(inst_id);
        (inst_id, val_id)
    }

    /// Appends a void instruction to `block`.
    pub fn push_void_inst(&mut self, block: BlockId, op: Op) -> InstId {
        let inst_id = InstId(self.insts.len() as u32);
        self.insts.push(InstData { op, result: None, ty: IrType::Int(0) });
        self.blocks[block.0 as usize].insts.push(inst_id);
        inst_id
    }

    /// Inserts a value-producing instruction at the front of `block` (used for phis/params).
    pub fn prepend_value_inst(&mut self, block: BlockId, ty: IrType, op: Op) -> (InstId, ValueId) {
        let inst_id = InstId(self.insts.len() as u32);
        let val_id = ValueId(self.value_types.len() as u32);
        self.value_types.push(ty);
        self.value_def.push(inst_id);
        self.insts.push(InstData { op, result: Some(val_id), ty });
        let insts = &mut self.blocks[block.0 as usize].insts;
        // Keep params and phis at the start of the block.
        let pos = insts
            .iter()
            .position(|&id| !matches!(self.insts[id.0 as usize].op, Op::Param(_) | Op::Phi(_)))
            .unwrap_or(insts.len());
        insts.insert(pos, inst_id);
        (inst_id, val_id)
    }

    /// Verifies basic structural IR invariants.
    pub fn verify(&self) -> Result<(), String> {
        if self.blocks.is_empty() {
            return Err(format!("function {} has no blocks", self.name));
        }
        for &bb in &self.block_order {
            let b = &self.blocks[bb.0 as usize];
            if b.insts.is_empty() {
                continue;
            }
            for (idx, &inst_id) in b.insts.iter().enumerate() {
                let inst = &self.insts[inst_id.0 as usize];
                if !matches!(inst.op, Op::Nop) {
                    let mut bad_use: Option<ValueId> = None;
                    inst.op.visit_uses(|v| {
                        if let Some(&def_id) = self.value_def.get(v.0 as usize) {
                            if matches!(self.insts[def_id.0 as usize].op, Op::Nop) {
                                bad_use = Some(v);
                            }
                        } else {
                            bad_use = Some(v);
                        }
                    });
                    if let Some(v) = bad_use {
                        return Err(format!(
                            "block {} ({}) inst {} references erased/invalid value v{}",
                            bb.0, b.name, inst_id.0, v.0
                        ));
                    }
                }
                if inst.op.is_terminator() && idx + 1 != b.insts.len() {
                    // Check if remaining insts are all Nop.
                    let all_nop = b.insts[idx + 1..]
                        .iter()
                        .all(|&id| matches!(self.insts[id.0 as usize].op, Op::Nop));
                    if !all_nop {
                        return Err(format!(
                            "block {} ({}) has instructions after terminator",
                            bb.0, b.name
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Formats the function as human-readable SSA IR.
    pub fn dump(&self, decls: &[FuncDecl]) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let _ = write!(out, "fn @{}(", self.name);
        for (i, ty) in self.params.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "v{i}: {ty}");
        }
        out.push(')');
        if let Some(ret) = self.ret {
            let _ = write!(out, " -> {ret}");
        }
        out.push_str(" {\n");
        for (i, slot) in self.stack_slots.iter().enumerate() {
            let _ = writeln!(
                out,
                "  ss{i}: {} ({} bytes, align {}) ; {}",
                slot.ty, slot.byte_size, slot.align, slot.name
            );
        }
        for &bb in &self.block_order {
            let b = &self.blocks[bb.0 as usize];
            let _ = writeln!(out, "bb{} ({}):", bb.0, b.name);
            for &inst_id in &b.insts {
                let inst = &self.insts[inst_id.0 as usize];
                if matches!(inst.op, Op::Nop) {
                    continue;
                }
                out.push_str("  ");
                if let Some(v) = inst.result {
                    let _ = write!(out, "v{}: {} = ", v.0, inst.ty);
                }
                match &inst.op {
                    Op::Call { func, args } => {
                        let name = decls.get(func.0 as usize).map_or("?", |d| d.name.as_str());
                        let _ = write!(out, "call @{name}(");
                        for (i, a) in args.iter().enumerate() {
                            if i > 0 {
                                out.push_str(", ");
                            }
                            let _ = write!(out, "v{}", a.0);
                        }
                        out.push(')');
                    }
                    other => {
                        let _ = write!(out, "{other:?}");
                    }
                }
                out.push('\n');
            }
        }
        out.push_str("}\n");
        out
    }
}

/// Read-only constant data blob in the module.
#[derive(Clone, Debug)]
pub struct DataBlob {
    /// Raw bytes.
    pub bytes: Vec<u8>,
    /// Required alignment.
    pub align: u32,
}

/// IR module holding functions, external declarations, and constant data.
#[derive(Clone, Debug, Default)]
pub struct Module {
    /// Module name.
    pub name: String,
    /// Defined functions.
    pub functions: Vec<Function>,
    /// External and internal function declarations.
    pub decls: Vec<FuncDecl>,
    /// Read-only constant data blobs.
    pub data: Vec<DataBlob>,
}

impl Module {
    /// Adds a read-only constant data blob and returns its ID.
    pub fn add_data(&mut self, bytes: Vec<u8>, align: u32) -> DataId {
        let id = DataId(self.data.len() as u32);
        self.data.push(DataBlob { bytes, align });
        id
    }

    /// Looks up a declared function by name.
    pub fn find_decl(&self, name: &str) -> Option<FuncRef> {
        self.decls.iter().position(|d| d.name == name).map(|i| FuncRef(i as u32))
    }

    /// Adds a function declaration.
    pub fn add_decl(&mut self, decl: FuncDecl) -> FuncRef {
        let id = FuncRef(self.decls.len() as u32);
        self.decls.push(decl);
        id
    }
}
