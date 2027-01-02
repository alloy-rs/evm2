//! Compact SSA intermediate representation for `evm2-jit-synth`.

use evm2_jit_backend::{CallConv, IntCC, Linkage};
use ruint::aliases::U256;
use std::{
    collections::{HashMap, HashSet},
    fmt::{self, Write},
};

/// Deterministic per-compilation limits. Charge work in units of IR records
/// (including variable-length operands), never elapsed time.
#[derive(Debug)]
#[allow(missing_copy_implementations, reason = "copies would duplicate the remaining work credit")]
pub struct CompileBudget {
    /// Remaining work units.
    pub work_limit: usize,
    /// Maximum generated stack frame size.
    pub max_frame_bytes: usize,
    /// Maximum generated machine code size.
    pub max_code_bytes: usize,
}

impl CompileBudget {
    /// Allow fixed setup work plus a constant amount per input unit.
    pub const fn new(input_size: usize) -> Self {
        Self {
            work_limit: input_size.saturating_mul(256).saturating_add(1024),
            max_frame_bytes: 65_536,
            max_code_bytes: 8 * 1024 * 1024,
        }
    }

    /// Charge a pass without wrapping the counter or partially debiting on failure.
    pub fn debit(&mut self, work: usize) -> Result<(), String> {
        self.work_limit = self
            .work_limit
            .checked_sub(work)
            .ok_or_else(|| "JIT compile work budget exceeded".to_owned())?;
        Ok(())
    }
}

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
            Self::Array(elem_bytes, len) => elem_bytes.saturating_mul(len).saturating_mul(8),
        }
    }

    /// Size in bytes, saturating for oversized arrays. Use `checked_byte_size`
    /// before allocating storage.
    #[inline]
    pub const fn byte_size(self) -> u32 {
        match self.checked_byte_size() {
            Some(bytes) => bytes,
            None => u32::MAX,
        }
    }

    /// Returns `None` if the byte count does not fit in an IR size.
    #[inline]
    pub const fn checked_byte_size(self) -> Option<u32> {
        match self {
            Self::Int(bits) => Some(bits.div_ceil(8)),
            Self::Ptr => Some(8),
            Self::Array(elem_bytes, len) => elem_bytes.checked_mul(len),
        }
    }

    /// An invalid child remains invalid at every depth, even under an outer
    /// array of length zero or one. Never turn overflow into a valid stride.
    pub(crate) const fn array_of(self, len: u32) -> Self {
        match self.checked_byte_size() {
            Some(stride) => Self::Array(stride, len),
            None => self,
        }
    }

    /// Natural allocation alignment, rounded up to a power of two and capped at 32.
    #[inline]
    pub const fn alloc_align(&self) -> u32 {
        match self.byte_size() {
            0 | 1 => 1,
            2 => 2,
            3..=4 => 4,
            5..=8 => 8,
            9..=16 => 16,
            _ => 32,
        }
    }

    const fn is_supported_scalar(self) -> bool {
        matches!(self, Self::Int(1 | 8 | 16 | 32 | 64 | 128 | 160 | 256) | Self::Ptr)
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

/// GEP indices are signed at their original width, then truncated or
/// extended to the pointer width before multiplying modulo 2^64.
#[inline]
pub fn signed_gep_offset(index_ty: IrType, raw_low_limb: u64, scale: u32) -> i64 {
    let index = match index_ty.bit_width() {
        0 => 0,
        bits @ 1..=63 => ((raw_low_limb << (64 - bits)) as i64) >> (64 - bits),
        _ => raw_low_limb as i64,
    };
    index.wrapping_mul(i64::from(scale))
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

/// Layout links are indexed by stable block IDs, independently of instruction storage.
#[derive(Clone, Debug, Default)]
pub struct BlockOrder {
    links: Vec<BlockLinks>,
    first: Option<BlockId>,
    last: Option<BlockId>,
    len: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct BlockLinks {
    prev: Option<BlockId>,
    next: Option<BlockId>,
}

impl BlockOrder {
    /// Entry block.
    pub const fn first(&self) -> Option<BlockId> {
        self.first
    }

    /// Number of blocks still in the layout.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the layout is empty.
    pub const fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    /// Iterate in layout rather than creation order.
    pub fn iter(&self) -> impl Iterator<Item = BlockId> + '_ {
        std::iter::successors(self.first, |bb| self.links[bb.0 as usize].next)
    }

    fn insert(&mut self, id: BlockId, prev: Option<BlockId>) {
        debug_assert_eq!(id.0 as usize, self.links.len());
        let next = if let Some(bb) = prev {
            self.links[bb.0 as usize].next.replace(id)
        } else {
            self.first.replace(id)
        };
        self.links.push(BlockLinks { prev, next });
        if let Some(bb) = next {
            self.links[bb.0 as usize].prev = Some(id);
        } else {
            self.last = Some(id);
        }
        self.len += 1;
    }

    pub(crate) fn remove(&mut self, bb: BlockId) {
        let BlockLinks { prev, next } = std::mem::take(&mut self.links[bb.0 as usize]);
        if let Some(p) = prev {
            self.links[p.0 as usize].next = next;
        } else {
            self.first = next;
        }
        if let Some(n) = next {
            self.links[n.0 as usize].prev = prev;
        } else {
            self.last = prev;
        }
        self.len -= 1;
    }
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

impl FuncDecl {
    /// Only the backend's printf declaration accepts unnamed arguments.
    pub(crate) fn accepts_arity(&self, count: usize) -> bool {
        count == self.params.len() || (self.name == "printf" && count > self.params.len())
    }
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
    pub block_order: BlockOrder,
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
            block_order: BlockOrder { links: Vec::new(), first: None, last: None, len: 0 },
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
        self.insert_block(self.block_order.last, name)
    }

    /// Creates a new basic block placed immediately after `after` in layout order.
    pub fn create_block_after(&mut self, after: BlockId, name: &str) -> BlockId {
        let order = &self.block_order;
        let active = order.first == Some(after)
            || order.links.get(after.0 as usize).is_some_and(|link| link.prev.is_some());
        self.insert_block(if active { Some(after) } else { order.last }, name)
    }

    fn insert_block(&mut self, prev: Option<BlockId>, name: &str) -> BlockId {
        let id = BlockId(self.blocks.len() as u32);
        self.blocks.push(BlockData { name: name.to_string(), insts: Vec::new() });
        self.block_order.insert(id, prev);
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
        let is_prefix =
            |id: &InstId| matches!(self.insts[id.0 as usize].op, Op::Param(_) | Op::Phi(_));
        let pos = if insts.last().is_none_or(is_prefix) {
            insts.len()
        } else {
            insts.partition_point(is_prefix)
        };
        insts.insert(pos, inst_id);
        (inst_id, val_id)
    }

    /// Last non-erased instruction in layout order, ignoring trailing tombstones.
    pub fn last_live_inst(&self, bb: BlockId) -> Option<InstId> {
        self.blocks.get(bb.0 as usize)?.insts.iter().rev().copied().find(|id| {
            self.insts.get(id.0 as usize).is_some_and(|inst| !matches!(inst.op, Op::Nop))
        })
    }

    /// Verifies layout, live definitions, control-flow references and storage bounds.
    pub fn verify(&self) -> Result<(), String> {
        if self.block_order.is_empty() {
            return Err(format!("function {} has no blocks", self.name));
        }
        if self.params.iter().chain(&self.ret).any(|ty| !ty.is_supported_scalar()) {
            return Err(format!("unsupported scalar type in signature of {}", self.name));
        }
        if self.value_def.len() != self.value_types.len() {
            return Err("inconsistent SSA definition and type tables".into());
        }
        for slot in &self.stack_slots {
            if slot.ty.checked_byte_size().is_none() {
                return Err(format!("stack slot {} size overflows", slot.name));
            }
        }

        // Record the entire layout first: phis and backedges may refer forward.
        let mut blocks = vec![false; self.blocks.len()];
        let mut live = vec![false; self.insts.len()];
        let mut has_phi = false;
        for bb in self.block_order.iter() {
            let Some(seen) = blocks.get_mut(bb.0 as usize) else {
                return Err(format!("invalid block bb{}", bb.0));
            };
            if std::mem::replace(seen, true) {
                return Err(format!("duplicate block bb{}", bb.0));
            }
            let mut terminated = false;
            for &id in &self.blocks[bb.0 as usize].insts {
                let Some(inst) = self.insts.get(id.0 as usize) else {
                    return Err(format!("invalid instruction {} in bb{}", id.0, bb.0));
                };
                if matches!(inst.op, Op::Nop) {
                    continue;
                }
                if terminated {
                    return Err(format!("block {} has instructions after terminator", bb.0));
                }
                terminated = inst.op.is_terminator();
                if std::mem::replace(&mut live[id.0 as usize], true) {
                    return Err(format!("duplicate instruction {}", id.0));
                }
                let void = terminated
                    || matches!(inst.op, Op::StackStore(..) | Op::Store { .. } | Op::Memcpy { .. });
                if let Some(v) = inst.result {
                    if void
                        || !inst.ty.is_supported_scalar()
                        || self.value_types.get(v.0 as usize) != Some(&inst.ty)
                        || self.value_def.get(v.0 as usize) != Some(&id)
                    {
                        return Err(format!(
                            "invalid result v{}: {} at inst {}",
                            v.0, inst.ty, id.0
                        ));
                    }
                } else if !void && !matches!(inst.op, Op::Call { .. }) {
                    return Err(format!("missing result at inst {}", id.0));
                }
            }
        }

        let check_block = |bb: BlockId| {
            if blocks.get(bb.0 as usize) == Some(&true) {
                Ok(())
            } else {
                Err(format!("bb{} is not in block order", bb.0))
            }
        };
        let valid_value = |v: ValueId| {
            self.value_def.get(v.0 as usize).is_some_and(|id| {
                live.get(id.0 as usize) == Some(&true)
                    && self.insts[id.0 as usize].result == Some(v)
            })
        };
        for &v in &self.param_values {
            if !valid_value(v) {
                return Err(format!("invalid parameter v{}", v.0));
            }
        }
        for (i, inst) in self.insts.iter().enumerate() {
            if matches!(inst.op, Op::Nop) {
                continue;
            }
            if !live[i] {
                return Err(format!("live inst {i} is outside the block layout"));
            }
            let mut bad_use = None;
            inst.op.visit_uses(|v| {
                if !valid_value(v) {
                    bad_use = Some(v);
                }
            });
            if let Some(v) = bad_use {
                return Err(format!("inst {i} references erased/invalid value v{}", v.0));
            }
            match &inst.op {
                Op::Bswap(v) => {
                    let bits = self.value_type(*v).bit_width();
                    if bits < 8 || !bits.is_multiple_of(8) || bits != inst.ty.bit_width() {
                        return Err(format!("invalid byte swap width at inst {i}"));
                    }
                }
                Op::Icmp(_, a, b) => {
                    if self.value_type(*a).bit_width() != self.value_type(*b).bit_width()
                        || inst.ty != IrType::Int(1)
                    {
                        return Err(format!("invalid comparison widths at inst {i}"));
                    }
                }
                Op::Iadd(a, b)
                | Op::Isub(a, b)
                | Op::Imul(a, b)
                | Op::Udiv(a, b)
                | Op::Sdiv(a, b)
                | Op::Urem(a, b)
                | Op::Srem(a, b)
                | Op::UaddSat(a, b)
                | Op::Umax(a, b)
                | Op::Umin(a, b)
                | Op::Bitor(a, b)
                | Op::Bitand(a, b)
                | Op::Bitxor(a, b) => {
                    if self.value_type(*a).bit_width() != inst.ty.bit_width()
                        || self.value_type(*b).bit_width() != inst.ty.bit_width()
                    {
                        return Err(format!("inconsistent arithmetic widths at inst {i}"));
                    }
                }
                Op::Br(target) => check_block(*target)?,
                Op::BrIf { then_bb, else_bb, .. } => {
                    check_block(*then_bb)?;
                    check_block(*else_bb)?;
                }
                Op::Switch { default_bb, targets, .. } => {
                    check_block(*default_bb)?;
                    for &(_, target) in targets {
                        check_block(target)?;
                    }
                }
                Op::Phi(incoming) => {
                    has_phi = true;
                    for &(v, pred) in incoming {
                        check_block(pred)?;
                        if self.value_type(v) != inst.ty {
                            return Err(format!(
                                "phi {i} expects {}, got {}",
                                inst.ty,
                                self.value_type(v)
                            ));
                        }
                    }
                }
                Op::StackLoad(slot) | Op::StackStore(slot, _) | Op::StackAddr(slot) => {
                    let Some(data) = self.stack_slots.get(slot.0 as usize) else {
                        return Err(format!("inst {i} references invalid stack slot {}", slot.0));
                    };
                    let size = match inst.op {
                        Op::StackStore(_, value) => self.value_type(value).byte_size(),
                        Op::StackLoad(_) => inst.ty.byte_size(),
                        _ => 0,
                    };
                    if size > data.byte_size {
                        return Err(format!(
                            "inst {i} accesses {size} bytes in {}-byte slot {}",
                            data.byte_size, slot.0
                        ));
                    }
                }
                _ => {}
            }
        }
        if has_phi {
            self.verify_phi_edges()?;
        }
        Ok(())
    }

    // All branch targets and incoming block IDs have already been checked. Multiple
    // arms of a switch can reach the same block but contribute only one predecessor.
    fn verify_phi_edges(&self) -> Result<(), String> {
        let entry = self.block_order.first().unwrap();
        let mut reachable = vec![false; self.blocks.len()];
        let mut predecessors = vec![HashSet::new(); self.blocks.len()];
        let mut work = vec![entry];
        reachable[entry.0 as usize] = true;
        while let Some(bb) = work.pop() {
            let mut edge = |target: BlockId| {
                let i = target.0 as usize;
                predecessors[i].insert(bb);
                if !std::mem::replace(&mut reachable[i], true) {
                    work.push(target);
                }
            };
            if let Some(id) = self.last_live_inst(bb) {
                match &self.insts[id.0 as usize].op {
                    Op::Br(target) => edge(*target),
                    Op::BrIf { then_bb, else_bb, .. } => {
                        edge(*then_bb);
                        edge(*else_bb);
                    }
                    Op::Switch { default_bb, targets, .. } => {
                        edge(*default_bb);
                        for &(_, target) in targets {
                            edge(target);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut seen = vec![None; self.blocks.len()];
        for bb in self.block_order.iter().filter(|bb| reachable[bb.0 as usize]) {
            let preds = &predecessors[bb.0 as usize];
            for &id in &self.blocks[bb.0 as usize].insts {
                let Op::Phi(incoming) = &self.insts[id.0 as usize].op else { continue };
                let mut count = 0;
                for &(_, pred) in incoming {
                    let i = pred.0 as usize;
                    if !reachable[i] {
                        continue;
                    }
                    if !preds.contains(&pred) || seen[i].replace(id) == Some(id) {
                        return Err(format!("invalid predecessor bb{i} for phi {}", id.0));
                    }
                    count += 1;
                }
                if bb == entry || count != preds.len() {
                    return Err(format!("incomplete incoming values for phi {}", id.0));
                }
            }
        }
        Ok(())
    }

    /// Formats the function as human-readable SSA IR.
    pub fn dump(&self, decls: &[FuncDecl]) -> String {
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
        for bb in self.block_order.iter() {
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
    /// First declaration per name. Use `add_decl` to keep this index in sync.
    pub decl_by_name: HashMap<String, FuncRef>,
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
        self.decl_by_name.get(name).copied()
    }

    /// Adds a function declaration.
    pub fn add_decl(&mut self, decl: FuncDecl) -> FuncRef {
        let id = FuncRef(self.decls.len() as u32);
        self.decl_by_name.entry(decl.name.clone()).or_insert(id);
        self.decls.push(decl);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_index_boundaries() {
        assert_eq!(IrType::Int(160).checked_byte_size(), Some(20));
        assert_eq!(IrType::Int(160).alloc_align(), 32);
        assert_eq!(IrType::Array(u32::MAX, 2).checked_byte_size(), None);
        let too_large = IrType::Int(64).array_of(1 << 29);
        assert_eq!(too_large.array_of(1).array_of(0).checked_byte_size(), None);
        assert_eq!(
            IrType::Int(8).array_of(u32::MAX).array_of(1).checked_byte_size(),
            Some(u32::MAX)
        );
        for n in 0..=256 {
            let a = IrType::Array(n, 1).alloc_align();
            assert!(a.is_power_of_two() && a <= 32);
        }
        for bits in [1, 8, 16, 32, 64, 128, 160, 256] {
            let minus_one = u64::MAX >> (64 - bits.min(64));
            assert_eq!(signed_gep_offset(IrType::Int(bits), minus_one, 7), -7);
        }
        assert_eq!(signed_gep_offset(IrType::Int(8), 0x180, 4), -512);
        assert_eq!(signed_gep_offset(IrType::Int(256), 1 << 63, 2), 0);
    }

    #[test]
    fn compile_budget_is_checked() {
        let mut b = CompileBudget::new(20);
        assert_eq!((b.max_frame_bytes, b.max_code_bytes), (65536, 8388608));
        let limit = b.work_limit;
        assert!(b.debit(usize::MAX).is_err());
        b.debit(limit).unwrap();
        assert!(b.debit(1).is_err());
    }

    #[test]
    fn declaration_index_preserves_first_match() {
        let mut module = Module::default();
        let decl = FuncDecl {
            name: "test".into(),
            params: vec![],
            ret: None,
            address: None,
            linkage: Linkage::Import,
            call_conv: CallConv::Default,
        };
        let first = module.add_decl(decl.clone());
        module.add_decl(decl);
        assert_eq!(module.find_decl("test"), Some(first));
        assert_eq!(module.find_decl("other"), None);
    }

    #[test]
    fn verify_layout_edges_and_ssa() {
        let mut f = Function::new(String::new(), vec![], None, Linkage::Private);
        let a = f.create_block("a");
        let b = f.create_block("b");
        let ty = IrType::Int(8);
        let (def, v) = f.push_value_inst(a, ty, Op::Const(U256::ZERO));
        let br = f.push_void_inst(a, Op::Br(b));
        let nop = f.push_void_inst(a, Op::Nop);
        let (phi, _) = f.push_value_inst(b, ty, Op::Phi(vec![(v, a)]));
        f.push_void_inst(b, Op::Ret(None));
        assert_eq!(f.last_live_inst(a), Some(br));
        f.verify().unwrap();
        let bad = BlockId(99);
        let mut invalid = f.clone();
        invalid.block_order.remove(b);
        assert!(invalid.verify().is_err());
        for (id, op) in [
            (def, Op::Nop),
            (nop, Op::Unreachable),
            (br, Op::Br(bad)),
            (br, Op::BrIf { cond: v, then_bb: b, else_bb: bad, then_cold: false }),
            (br, Op::Switch { index: v, default_bb: b, targets: vec![(0, bad)] }),
            (phi, Op::Phi(vec![(v, bad)])),
            (phi, Op::Phi(vec![(ValueId(88), a)])),
        ] {
            let mut invalid = f.clone();
            invalid.insts[id.0 as usize].op = op;
            assert!(invalid.verify().is_err());
        }
        f.insts[def.0 as usize].ty = IrType::Int(16);
        f.value_types[v.0 as usize] = IrType::Int(16);
        assert!(f.verify().is_err());
        f.value_def[v.0 as usize] = InstId(u32::MAX);
        assert!(f.verify().is_err());
    }

    #[test]
    fn verify_stack_bounds_and_widths() {
        let mut f = Function::new(String::new(), vec![], None, Linkage::Private);
        let b = f.create_block("entry");
        let slot = StackSlotId(0);
        let ty = IrType::Int(8);
        let (_, val) = f.push_value_inst(b, IrType::Int(16), Op::Const(U256::ZERO));
        let addr = f.push_value_inst(b, IrType::Ptr, Op::StackAddr(slot)).0;
        assert!(f.verify().is_err());
        f.stack_slots.push(StackSlotData { name: String::new(), ty, byte_size: 1, align: 1 });
        f.verify().unwrap();
        let store = f.push_void_inst(b, Op::StackStore(slot, val));
        assert!(f.verify().is_err());
        f.insts[store.0 as usize].op = Op::Nop;
        let load = f.push_value_inst(b, IrType::Int(16), Op::StackLoad(slot)).0;
        assert!(f.verify().is_err());
        f.insts[load.0 as usize].op = Op::Nop;
        f.insts[addr.0 as usize].op = Op::Nop;
        f.verify().unwrap();
        f.push_value_inst(b, IrType::Int(24), Op::Iadd(val, val));
        assert!(f.verify().is_err());
    }

    #[test]
    fn block_insertion_before_long_suffix_is_linear() {
        const N: u32 = 100_000;
        let mut f = Function::new(String::new(), vec![], None, Linkage::Private);
        let entry = f.create_block("entry");
        for _ in 0..N {
            f.create_block("");
        }
        let mut cursor = entry;
        for _ in 0..N {
            cursor = f.create_block_after(cursor, "");
        }
        let end = f.create_block("end");
        let expected = (0..=0).chain(N + 1..=2 * N).chain(1..=N).map(BlockId).chain([end]);
        assert!(f.block_order.iter().eq(expected));
        assert_eq!(f.block_order.len(), 2 * N as usize + 2);
        let mut next = None;
        for bb in f.block_order.iter() {
            assert_eq!(f.block_order.links[bb.0 as usize].prev, next);
            next = Some(bb);
        }
    }

    #[test]
    fn phi_needs_one_input_per_reachable_predecessor() {
        let mut f = Function::new(String::new(), vec![], None, Linkage::Private);
        let entry = f.create_block("entry");
        let left = f.create_block("left");
        let right = f.create_block("right");
        let dead = f.create_block("dead");
        let join = f.create_block("join");
        let ty = IrType::Int(1);
        let (_, v) = f.push_value_inst(entry, ty, Op::Const(U256::ZERO));
        f.push_void_inst(
            entry,
            Op::BrIf { cond: v, then_bb: left, else_bb: right, then_cold: false },
        );
        f.push_void_inst(left, Op::Switch { index: v, default_bb: join, targets: vec![(1, join)] });
        f.push_void_inst(right, Op::Br(join));
        f.push_void_inst(dead, Op::Br(join));
        let (phi, _) = f.push_value_inst(join, ty, Op::Phi(vec![(v, left), (v, right)]));
        f.push_void_inst(join, Op::Ret(None));
        f.verify().unwrap();
        for preds in [vec![], vec![left], vec![left, left], vec![left, entry], vec![left, dead]] {
            f.insts[phi.0 as usize].op = Op::Phi(preds.into_iter().map(|bb| (v, bb)).collect());
            assert!(f.verify().is_err());
        }
    }

    #[test]
    fn rejects_non_byte_aligned_bswap() {
        let mut f = Function::new(String::new(), vec![], None, Linkage::Private);
        let entry = f.create_block("entry");
        let ty = IrType::Int(1);
        let (_, v) = f.push_value_inst(entry, ty, Op::Const(U256::ZERO));
        f.push_value_inst(entry, ty, Op::Bswap(v));
        f.push_void_inst(entry, Op::Ret(None));
        assert_eq!(f.verify().unwrap_err(), "invalid byte swap width at inst 1");
    }
}
