//! Linear-time Acyclic E-Graph (aegraph) mid-end optimizer + SimplifyCFG.
//!
//! Directly inspired by Chris Fallin's Cranelift aegraph optimizer
//! (<https://cfallin.org/blog/2026/04/09/aegraph/>):
//! - Linear-time SimplifyCFG: merges single-predecessor unconditional `Br` chains (critical for
//!   `evm2-jit-codegen`, which emits one basic block per EVM opcode!).
//! - Single-pass scoped hash-consing (GVN) over pure SSA operations.
//! - Constant folding via executable denotational semantics (`semantics::eval_ir_op`).
//! - Verified ISLE-style algebraic rewrite rules (including `Iadd` constant reassociation and
//!   `Icmp(NotEqual, Zext(b: i1), 0) -> b`).
//! - Local store-to-load forwarding (for both stack slots and same-pointer `Store -> Load`), dead
//!   `StackStore` elimination, and dead pure/load instruction elimination (DCE).

use crate::{
    ir::{BlockId, Function, InstId, IrType, Op, StackSlotId, ValueId, signed_gep_offset},
    semantics::{Bv, eval_ir_op, width_mask},
};
use evm2_jit_backend::IntCC;
use ruint::aliases::U256;
use std::collections::HashMap;

/// Statistics collected during an aegraph optimization pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AegraphStats {
    /// Basic blocks merged by SimplifyCFG.
    pub blocks_merged: usize,
    /// Constants folded via denotational semantics.
    pub const_folded: usize,
    /// Algebraic rewrites applied.
    pub rewritten: usize,
    /// Duplicate pure expressions eliminated by GVN.
    pub gvn_hits: usize,
    /// Stack/memory loads forwarded from prior stores.
    pub stack_forwarded: usize,
    /// Dead instructions eliminated.
    pub dce_removed: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum GvnKey {
    Const(IrType, [u64; 4]),
    Unary(u8, IrType, ValueId),
    Binary(u8, IrType, ValueId, ValueId),
    Icmp(IntCC, ValueId, ValueId),
    Select(ValueId, ValueId, ValueId),
    Gep(ValueId, ValueId, u32),
}

fn simplify_cfg(func: &mut Function) -> usize {
    let n = func.blocks.len();
    if n <= 1 {
        return 0;
    }

    let mut pred_count = vec![0usize; n];
    if let Some(entry) = func.block_order.first() {
        pred_count[entry.0 as usize] = 1;
    }
    for bb in func.block_order.iter() {
        if let Some(last_id) = func.last_live_inst(bb) {
            match &func.insts[last_id.0 as usize].op {
                Op::Br(t) => pred_count[t.0 as usize] += 1,
                Op::BrIf { then_bb, else_bb, .. } => {
                    pred_count[then_bb.0 as usize] += 1;
                    pred_count[else_bb.0 as usize] += 1;
                }
                Op::Switch { default_bb, targets, .. } => {
                    pred_count[default_bb.0 as usize] += 1;
                    for &(_, t) in targets {
                        pred_count[t.0 as usize] += 1;
                    }
                }
                _ => {}
            }
        }
    }

    let mut has_phi = vec![false; n];
    for bb in func.block_order.iter() {
        for &inst_id in &func.blocks[bb.0 as usize].insts {
            if matches!(func.insts[inst_id.0 as usize].op, Op::Phi(_)) {
                has_phi[bb.0 as usize] = true;
                break;
            }
        }
    }

    // Determine the maximal chains *before* moving instructions. In reverse
    // layout order, merging a growing suffix into each predecessor is quadratic.
    let mut next = vec![None; n];
    let mut leader = vec![true; n];
    for bb in func.block_order.iter() {
        if let Some(id) = func.last_live_inst(bb)
            && let Op::Br(target) = func.insts[id.0 as usize].op
            && pred_count[target.0 as usize] == 1
            && !has_phi[target.0 as usize]
        {
            next[bb.0 as usize] = Some((id, target));
            leader[target.0 as usize] = false;
        }
    }
    let mut merged_into: Vec<_> = (0..n).map(|i| BlockId(i as u32)).collect();
    let mut merged = 0;
    // The second traversal handles only unreachable leaderless cycles. Keep
    // their closing branch, which now jumps back to the chosen head.
    let order = &func.block_order;
    for head in order.iter().filter(|bb| leader[bb.0 as usize]).chain(order.iter()) {
        let mut current = head;
        while let Some((branch, target)) = next[current.0 as usize].take() {
            if target == head {
                break;
            }
            func.insts[branch.0 as usize].op = Op::Nop;
            let mut insts = std::mem::take(&mut func.blocks[target.0 as usize].insts);
            func.blocks[head.0 as usize].insts.append(&mut insts);
            merged_into[target.0 as usize] = head;
            merged += 1;
            current = target;
        }
    }
    if merged != 0 {
        for (i, &head) in merged_into.iter().enumerate() {
            if i != head.0 as usize {
                func.block_order.remove(BlockId(i as u32));
            }
        }
        for inst in &mut func.insts {
            if let Op::Phi(incoming) = &mut inst.op {
                for (_, pred) in incoming {
                    *pred = merged_into[pred.0 as usize];
                }
            }
        }
    }

    merged
}

fn compute_rpo(func: &Function) -> Vec<BlockId> {
    let n = func.blocks.len();
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(func.block_order.len());

    if let Some(entry) = func.block_order.first() {
        let mut stack: Vec<(BlockId, bool)> = vec![(entry, false)];
        while let Some((bb, expanded)) = stack.pop() {
            if expanded {
                postorder.push(bb);
                continue;
            }
            if visited[bb.0 as usize] {
                continue;
            }
            visited[bb.0 as usize] = true;
            stack.push((bb, true));
            if let Some(last_id) = func.last_live_inst(bb) {
                match &func.insts[last_id.0 as usize].op {
                    Op::Br(t) => {
                        if !visited[t.0 as usize] {
                            stack.push((*t, false));
                        }
                    }
                    Op::BrIf { then_bb, else_bb, .. } => {
                        if !visited[else_bb.0 as usize] {
                            stack.push((*else_bb, false));
                        }
                        if !visited[then_bb.0 as usize] {
                            stack.push((*then_bb, false));
                        }
                    }
                    Op::Switch { default_bb, targets, .. } => {
                        if !visited[default_bb.0 as usize] {
                            stack.push((*default_bb, false));
                        }
                        for &(_, t) in targets.iter().rev() {
                            if !visited[t.0 as usize] {
                                stack.push((t, false));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    postorder.reverse();
    // Append any unreachable blocks still present in block_order.
    for bb in func.block_order.iter() {
        if !visited[bb.0 as usize] {
            visited[bb.0 as usize] = true;
            postorder.push(bb);
        }
    }
    postorder
}

fn decompose_ptr(func: &Function, consts: &[Option<Bv>], mut ptr: ValueId) -> (ValueId, i64) {
    let mut total_off = 0i64;
    for _ in 0..8 {
        let def_id = func.value_def[ptr.0 as usize];
        if let Op::Gep { ptr: base, index, scale } = func.insts[def_id.0 as usize].op
            && let Some(c) = consts[index.0 as usize]
        {
            let delta = signed_gep_offset(func.value_type(index), c.limbs()[0], scale);
            total_off = total_off.wrapping_add(delta);
            ptr = base;
        } else {
            break;
        }
    }
    (ptr, total_off)
}

type Location = (ValueId, i64, IrType);

#[inline]
fn may_alias((b1, o1, t1): Location, (b2, o2, t2): Location) -> bool {
    // Compare distances modulo the pointer width, including intervals that
    // cross i64::MAX. Different SSA bases are not proof of disjointness.
    b1 != b2
        || (o2.wrapping_sub(o1) as u64) < u64::from(t1.byte_size())
        || (o1.wrapping_sub(o2) as u64) < u64::from(t2.byte_size())
}

/// Share one bounded window between forwarding and DSE, so even a store
/// invalidating both facts performs at most 16 alias checks in total.
#[derive(Default)]
struct MemoryWindow {
    entries: HashMap<Location, (ValueId, Option<InstId>)>,
}

impl MemoryWindow {
    fn insert(&mut self, key: Location, val: ValueId, store: Option<InstId>) {
        if self.entries.len() >= 16 {
            self.entries.clear();
        }
        self.entries.insert(key, (val, store));
    }

    fn observe(&mut self, load: Option<Location>) {
        for (&key, (_, store)) in &mut self.entries {
            if load.is_none_or(|loc| may_alias(loc, key)) {
                *store = None;
            }
        }
    }
}

/// Runs SimplifyCFG + the linear-time acyclic e-graph optimizer on `func`.
pub fn optimize_function(func: &mut Function) -> AegraphStats {
    optimize_function_with_options(func, true)
}

/// Optimize while optionally preserving all stores, including redundant ones.
pub fn optimize_function_with_options(func: &mut Function, enable_dse: bool) -> AegraphStats {
    // The infallible optimizer must not index malformed IR. Leave it unchanged
    // for the caller's verifier to diagnose.
    if func.verify().is_err() {
        return AegraphStats::default();
    }
    let mut stats = AegraphStats { blocks_merged: simplify_cfg(func), ..Default::default() };

    let num_vals = func.value_types.len();
    if num_vals == 0 {
        return stats;
    }

    let mut canon: Vec<ValueId> = (0..num_vals).map(|i| ValueId(i as u32)).collect();
    let mut consts: Vec<Option<Bv>> = vec![None; num_vals];

    let mut escaped_slots = vec![false; func.stack_slots.len()];
    for inst in &func.insts {
        if let Op::StackAddr(slot) = inst.op {
            escaped_slots[slot.0 as usize] = true;
        }
    }

    let resolve = |canon: &mut [ValueId], mut v: ValueId| -> ValueId {
        let mut root = v;
        while canon[root.0 as usize] != root {
            root = canon[root.0 as usize];
        }
        while canon[v.0 as usize] != root {
            let next = canon[v.0 as usize];
            canon[v.0 as usize] = root;
            v = next;
        }
        root
    };

    let visit_order = compute_rpo(func);
    for bb in visit_order {
        // Clearing a hash table retained from a much larger block can cost
        // its capacity on every subsequent block. Size each table locally.
        let mut gvn = HashMap::<GvnKey, ValueId>::new();
        let mut slot_vals = HashMap::<StackSlotId, (IrType, ValueId)>::new();
        let mut last_slot_store = HashMap::<StackSlotId, (InstId, u32)>::new();
        let mut memory = MemoryWindow::default();

        for &inst_id in &func.blocks[bb.0 as usize].insts {
            let mut op = func.insts[inst_id.0 as usize].op.clone();
            let ty = func.insts[inst_id.0 as usize].ty;
            let result = func.insts[inst_id.0 as usize].result;

            if matches!(op, Op::Nop) {
                continue;
            }

            op.map_uses(|v| resolve(&mut canon, v));

            match &op {
                Op::StackStore(slot, val) => {
                    if escaped_slots[slot.0 as usize] {
                        memory.entries.clear();
                    } else {
                        let val_ty = func.value_type(*val);
                        if enable_dse {
                            if slot_vals.get(slot) == Some(&(val_ty, *val)) {
                                func.insts[inst_id.0 as usize].op = Op::Nop;
                                stats.dce_removed += 1;
                                continue;
                            }
                            let size = val_ty.byte_size();
                            if let Some((prev, prior_size)) =
                                last_slot_store.insert(*slot, (inst_id, size))
                                && size >= prior_size
                            {
                                func.insts[prev.0 as usize].op = Op::Nop;
                                stats.dce_removed += 1;
                            }
                        }
                        slot_vals.insert(*slot, (val_ty, *val));
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::StackLoad(slot) => {
                    if escaped_slots[slot.0 as usize] {
                        // A direct read can observe any prior pointer store.
                        memory.observe(None);
                    } else {
                        // Exact type equality implies both equal bit width and
                        // equal byte size, and preserves Ptr vs i64 on phi edges.
                        if let Some(&(stored_ty, prev)) = slot_vals.get(slot)
                            && stored_ty == ty
                            && let Some(res) = result
                        {
                            let prev = resolve(&mut canon, prev);
                            canon[res.0 as usize] = prev;
                            consts[res.0 as usize] = consts[prev.0 as usize];
                            func.insts[inst_id.0 as usize].op = Op::Nop;
                            stats.stack_forwarded += 1;
                            continue;
                        }
                        last_slot_store.remove(slot);
                        if let Some(res) = result {
                            slot_vals.insert(*slot, (ty, res));
                        }
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Store { val, ptr, .. } => {
                    let (base, off) = decompose_ptr(func, &consts, *ptr);
                    let key = (base, off, func.value_type(*val));
                    if enable_dse && let Some(&(_, Some(prev))) = memory.entries.get(&key) {
                        func.insts[prev.0 as usize].op = Op::Nop;
                        stats.dce_removed += 1;
                    }
                    memory.entries.retain(|&other, _| !may_alias(key, other));
                    memory.insert(key, *val, enable_dse.then_some(inst_id));
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Load { ptr, .. } => {
                    let (base, off) = decompose_ptr(func, &consts, *ptr);
                    let key = (base, off, ty);
                    if let Some(&(prev, _)) = memory.entries.get(&key)
                        && let Some(res) = result
                    {
                        let prev = resolve(&mut canon, prev);
                        canon[res.0 as usize] = prev;
                        consts[res.0 as usize] = consts[prev.0 as usize];
                        func.insts[inst_id.0 as usize].op = Op::Nop;
                        stats.stack_forwarded += 1;
                        continue;
                    }
                    memory.observe(Some(key));
                    if let Some(res) = result {
                        memory.insert(key, res, None);
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Call { .. } | Op::Memcpy { .. } => {
                    memory.entries.clear();
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                _ => {}
            }

            if let Op::Const(c) = op {
                if let Some(res) = result {
                    let bv = Bv::new(ty.bit_width(), c);
                    consts[res.0 as usize] = Some(bv);
                    let key = GvnKey::Const(ty, bv.limbs());
                    if let Some(&existing) = gvn.get(&key) {
                        canon[res.0 as usize] = existing;
                        func.insts[inst_id.0 as usize].op = Op::Nop;
                        stats.gvn_hits += 1;
                        continue;
                    }
                    gvn.insert(key, res);
                }
                func.insts[inst_id.0 as usize].op = op;
                continue;
            }

            if let Some(res) = result
                && let Some(folded) = try_const_fold(&op, ty, &consts)
            {
                consts[res.0 as usize] = Some(folded);
                let key = GvnKey::Const(ty, folded.limbs());
                if let Some(&existing) = gvn.get(&key) {
                    canon[res.0 as usize] = existing;
                    func.insts[inst_id.0 as usize].op = Op::Nop;
                    stats.gvn_hits += 1;
                } else {
                    func.insts[inst_id.0 as usize].op = Op::Const(folded.value);
                    gvn.insert(key, res);
                }
                stats.const_folded += 1;
                continue;
            }

            if let Some(res) = result {
                match try_algebraic_rewrite(&op, ty, &consts, func) {
                    Rewrite::Alias(target) if func.value_type(target) == ty => {
                        let target = resolve(&mut canon, target);
                        canon[res.0 as usize] = target;
                        consts[res.0 as usize] = consts[target.0 as usize];
                        func.insts[inst_id.0 as usize].op = Op::Nop;
                        stats.rewritten += 1;
                        continue;
                    }
                    Rewrite::Const(bv) => {
                        consts[res.0 as usize] = Some(bv);
                        let key = GvnKey::Const(ty, bv.limbs());
                        if let Some(&existing) = gvn.get(&key) {
                            canon[res.0 as usize] = existing;
                            func.insts[inst_id.0 as usize].op = Op::Nop;
                            stats.gvn_hits += 1;
                        } else {
                            func.insts[inst_id.0 as usize].op = Op::Const(bv.value);
                            gvn.insert(key, res);
                        }
                        stats.rewritten += 1;
                        continue;
                    }
                    Rewrite::NewOp(new_op) => {
                        op = new_op;
                        stats.rewritten += 1;
                    }
                    Rewrite::None | Rewrite::Alias(_) => {}
                }
            }

            if let Some(res) = result
                && let Some(key) = gvn_key(&op, ty)
            {
                if let Some(&existing) = gvn.get(&key) {
                    canon[res.0 as usize] = existing;
                    consts[res.0 as usize] = consts[existing.0 as usize];
                    func.insts[inst_id.0 as usize].op = Op::Nop;
                    stats.gvn_hits += 1;
                    continue;
                }
                gvn.insert(key, res);
            }

            func.insts[inst_id.0 as usize].op = op;
        }
    }

    // Re-resolve ALL live instruction uses (not only Phis) so any block visited before a
    // dominating definition (e.g. unreachable or non-RPO layout) never retains an erased ValueId.
    for inst in &mut func.insts {
        if !matches!(inst.op, Op::Nop) {
            inst.op.map_uses(|v| resolve(&mut canon, v));
        }
    }

    // Each value enters the worklist at most once, when its final use
    // disappears, regardless of block layout or instruction creation order.
    let mut use_count = vec![0usize; num_vals];
    for inst in &func.insts {
        inst.op.visit_uses(|v| use_count[v.0 as usize] += 1);
    }
    let mut dead = Vec::new();
    for inst in &func.insts {
        if !matches!(inst.op, Op::Nop)
            && let Some(v) = inst.result
            && use_count[v.0 as usize] == 0
        {
            dead.push(func.value_def[v.0 as usize]);
        }
    }
    while let Some(id) = dead.pop() {
        let inst = &mut func.insts[id.0 as usize];
        if inst.op.is_pure() || matches!(inst.op, Op::Load { .. } | Op::StackLoad(_) | Op::Phi(_)) {
            inst.op.visit_uses(|v| {
                let count = &mut use_count[v.0 as usize];
                *count -= 1;
                if *count == 0 {
                    dead.push(func.value_def[v.0 as usize]);
                }
            });
            inst.op = Op::Nop;
            stats.dce_removed += 1;
        }
    }

    stats
}

enum Rewrite {
    None,
    Alias(ValueId),
    Const(Bv),
    NewOp(Op),
}

fn try_const_fold(op: &Op, ty: IrType, consts: &[Option<Bv>]) -> Option<Bv> {
    if !op.is_pure() && !matches!(op, Op::Udiv(..) | Op::Urem(..) | Op::Sdiv(..) | Op::Srem(..)) {
        return None;
    }
    if matches!(op, Op::Const(_) | Op::DataAddr(_) | Op::StackAddr(_) | Op::Gep { .. }) {
        return None;
    }
    let mut args = Vec::with_capacity(3);
    let mut all_const = true;
    op.visit_uses(|v| {
        if let Some(bv) = consts[v.0 as usize] {
            args.push(bv);
        } else {
            all_const = false;
        }
    });
    if !all_const || args.is_empty() {
        return None;
    }
    eval_ir_op(op, ty, &args)
}

fn try_algebraic_rewrite(op: &Op, ty: IrType, consts: &[Option<Bv>], func: &Function) -> Rewrite {
    let w = ty.bit_width();
    let all_ones = width_mask(w);
    match *op {
        Op::Iadd(a, b) => {
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(a);
            }
            if consts[a.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(b);
            }
            if let Some(c2) = consts[b.0 as usize] {
                let def_a = func.value_def[a.0 as usize];
                if let Op::Iadd(x, c1_v) = func.insts[def_a.0 as usize].op
                    && let Some(c1) = consts[c1_v.0 as usize]
                {
                    let sum = Bv::new(w, c1.value.wrapping_add(c2.value));
                    if sum.value.is_zero() {
                        return Rewrite::Alias(x);
                    }
                }
            }
        }
        Op::Isub(a, b) => {
            if a == b {
                return Rewrite::Const(Bv::new(w, U256::ZERO));
            }
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(a);
            }
        }
        Op::Imul(a, b) => {
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero())
                || consts[a.0 as usize].is_some_and(|c| c.value.is_zero())
            {
                return Rewrite::Const(Bv::new(w, U256::ZERO));
            }
            if consts[b.0 as usize].is_some_and(|c| c.value == U256::from(1u64)) {
                return Rewrite::Alias(a);
            }
            if consts[a.0 as usize].is_some_and(|c| c.value == U256::from(1u64)) {
                return Rewrite::Alias(b);
            }
        }
        Op::Udiv(a, b) => {
            if consts[b.0 as usize].is_some_and(|c| c.value == U256::from(1u64)) {
                return Rewrite::Alias(a);
            }
        }
        Op::Urem(_, b) => {
            if consts[b.0 as usize].is_some_and(|c| c.value == U256::from(1u64)) {
                return Rewrite::Const(Bv::new(w, U256::ZERO));
            }
        }
        Op::Bitand(a, b) => {
            if a == b {
                return Rewrite::Alias(a);
            }
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero())
                || consts[a.0 as usize].is_some_and(|c| c.value.is_zero())
            {
                return Rewrite::Const(Bv::new(w, U256::ZERO));
            }
            if consts[b.0 as usize].is_some_and(|c| c.value == all_ones) {
                return Rewrite::Alias(a);
            }
            if consts[a.0 as usize].is_some_and(|c| c.value == all_ones) {
                return Rewrite::Alias(b);
            }
        }
        Op::Bitor(a, b) => {
            if a == b {
                return Rewrite::Alias(a);
            }
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(a);
            }
            if consts[a.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(b);
            }
            if consts[b.0 as usize].is_some_and(|c| c.value == all_ones)
                || consts[a.0 as usize].is_some_and(|c| c.value == all_ones)
            {
                return Rewrite::Const(Bv::new(w, all_ones));
            }
        }
        Op::Bitxor(a, b) => {
            if a == b {
                return Rewrite::Const(Bv::new(w, U256::ZERO));
            }
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(a);
            }
            if consts[a.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(b);
            }
        }
        Op::Bitnot(a) => {
            let def = func.value_def[a.0 as usize];
            if let Op::Bitnot(inner) = func.insts[def.0 as usize].op {
                return Rewrite::Alias(inner);
            }
        }
        Op::Bswap(a) => {
            let def = func.value_def[a.0 as usize];
            if let Op::Bswap(inner) = func.insts[def.0 as usize].op {
                return Rewrite::Alias(inner);
            }
        }
        Op::Ishl(a, b) | Op::Ushr(a, b) | Op::Sshr(a, b) => {
            if consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                return Rewrite::Alias(a);
            }
        }
        Op::Icmp(cc, a, b) => {
            if a == b {
                let res = matches!(
                    cc,
                    IntCC::Equal
                        | IntCC::UnsignedGreaterThanOrEqual
                        | IntCC::UnsignedLessThanOrEqual
                        | IntCC::SignedGreaterThanOrEqual
                        | IntCC::SignedLessThanOrEqual
                );
                return Rewrite::Const(Bv::from_bool(res));
            }
            if cc == IntCC::UnsignedLessThan
                && consts[b.0 as usize].is_some_and(|c| c.value.is_zero())
            {
                return Rewrite::Const(Bv::from_bool(false));
            }
            if cc == IntCC::NotEqual && consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                let def_a = func.value_def[a.0 as usize];
                if let Op::Zext(inner) = func.insts[def_a.0 as usize].op
                    && func.value_type(inner) == IrType::Int(1)
                {
                    return Rewrite::Alias(inner);
                }
            }
            if cc == IntCC::Equal && consts[b.0 as usize].is_some_and(|c| c.value.is_zero()) {
                let def_a = func.value_def[a.0 as usize];
                if let Op::Zext(inner) = func.insts[def_a.0 as usize].op
                    && func.value_type(inner) == IrType::Int(1)
                {
                    return Rewrite::NewOp(Op::Bitnot(inner));
                }
            }
        }
        Op::Select { cond, then_val, else_val } => {
            if then_val == else_val {
                return Rewrite::Alias(then_val);
            }
            if let Some(c) = consts[cond.0 as usize] {
                return Rewrite::Alias(if !c.value.is_zero() { then_val } else { else_val });
            }
        }
        Op::Zext(a) | Op::Sext(a) | Op::Ireduce(a) => {
            if func.value_type(a) == ty {
                return Rewrite::Alias(a);
            }
        }
        Op::Gep { ptr, index, .. }
            if consts[index.0 as usize].is_some_and(|c| c.value.is_zero()) =>
        {
            return Rewrite::Alias(ptr);
        }
        _ => {}
    }
    Rewrite::None
}

fn gvn_key(op: &Op, ty: IrType) -> Option<GvnKey> {
    let comm = |a: ValueId, b: ValueId| if a <= b { (a, b) } else { (b, a) };
    Some(match *op {
        Op::Iadd(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(1, ty, x, y)
        }
        Op::Isub(a, b) => GvnKey::Binary(2, ty, a, b),
        Op::Imul(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(3, ty, x, y)
        }
        Op::Bitor(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(4, ty, x, y)
        }
        Op::Bitand(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(5, ty, x, y)
        }
        Op::Bitxor(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(6, ty, x, y)
        }
        Op::Ishl(a, b) => GvnKey::Binary(7, ty, a, b),
        Op::Ushr(a, b) => GvnKey::Binary(8, ty, a, b),
        Op::Sshr(a, b) => GvnKey::Binary(9, ty, a, b),
        Op::Umax(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(10, ty, x, y)
        }
        Op::Umin(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(11, ty, x, y)
        }
        Op::UaddSat(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(12, ty, x, y)
        }
        Op::Bitnot(a) => GvnKey::Unary(1, ty, a),
        Op::Bswap(a) => GvnKey::Unary(2, ty, a),
        Op::Clz(a) => GvnKey::Unary(3, ty, a),
        Op::Popcnt(a) => GvnKey::Unary(4, ty, a),
        Op::Zext(a) => GvnKey::Unary(5, ty, a),
        Op::Sext(a) => GvnKey::Unary(6, ty, a),
        Op::Ireduce(a) => GvnKey::Unary(7, ty, a),
        Op::Icmp(cc, a, b) => GvnKey::Icmp(cc, a, b),
        Op::Select { cond, then_val, else_val } => GvnKey::Select(cond, then_val, else_val),
        Op::Gep { ptr, index, scale } => GvnKey::Gep(ptr, index, scale),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::StackSlotData;
    use evm2_jit_backend::Linkage;

    const SLOT: StackSlotId = StackSlotId(0);
    const WORD: IrType = IrType::Int(64);

    fn fixture() -> (Function, BlockId) {
        let mut f = Function::new(String::new(), vec![], Some(WORD), Linkage::Private);
        f.stack_slots.push(StackSlotData { name: String::new(), ty: WORD, byte_size: 8, align: 8 });
        let bb = f.create_block("entry");
        (f, bb)
    }

    #[test]
    fn reverse_chain_with_trailing_nops_remaps_phi() {
        let (mut f, entry) = fixture();
        let exit = f.create_block("exit");
        let tail = f.create_block("tail");
        let mut head = tail;
        for _ in 0..4096 {
            let bb = f.create_block("chain");
            f.push_void_inst(bb, Op::Br(head));
            f.push_void_inst(bb, Op::Nop);
            head = bb;
        }
        let (_, val) = f.push_value_inst(entry, WORD, Op::Const(U256::ZERO));
        f.push_void_inst(entry, Op::Br(head));
        f.push_void_inst(entry, Op::Nop);
        f.push_void_inst(tail, Op::Br(exit));
        let (id, result) = f.push_value_inst(exit, WORD, Op::Phi(vec![(val, tail)]));
        f.push_void_inst(exit, Op::Ret(Some(result)));
        assert_eq!(compute_rpo(&f)[1], head);
        assert_eq!(optimize_function(&mut f).blocks_merged, 4097);
        assert!(f.block_order.iter().eq([entry, exit]));
        assert_eq!(f.insts[id.0 as usize].op, Op::Phi(vec![(val, entry)]));
        f.verify().unwrap();
    }

    #[test]
    fn partial_stores_and_mismatched_reads_preserve_prior_bytes() {
        let (mut f, b) = fixture();
        let (_, wide) = f.push_value_inst(b, WORD, Op::Const(U256::MAX));
        let (_, narrow) = f.push_value_inst(b, IrType::Int(8), Op::Const(U256::ZERO));
        let first = f.push_void_inst(b, Op::StackStore(SLOT, wide));
        let second = f.push_void_inst(b, Op::StackStore(SLOT, narrow));
        let (load, result) = f.push_value_inst(b, WORD, Op::StackLoad(SLOT));
        f.push_void_inst(b, Op::StackStore(SLOT, wide));
        f.push_void_inst(b, Op::Ret(Some(result)));
        assert_eq!(optimize_function(&mut f).stack_forwarded, 0);
        for id in [first, second, load] {
            assert_ne!(f.insts[id.0 as usize].op, Op::Nop);
        }
        f.verify().unwrap();
    }

    #[test]
    fn escaped_direct_load_observes_pointer_store() {
        let (mut f, b) = fixture();
        let (_, ptr) = f.push_value_inst(b, IrType::Ptr, Op::StackAddr(SLOT));
        let (_, val) = f.push_value_inst(b, WORD, Op::Const(U256::ZERO));
        let store = f.push_void_inst(b, Op::Store { val, ptr, align: 8 });
        let (_, result) = f.push_value_inst(b, WORD, Op::StackLoad(SLOT));
        f.push_void_inst(b, Op::Store { val, ptr, align: 8 });
        f.push_void_inst(b, Op::Ret(Some(result)));
        optimize_function(&mut f);
        assert_ne!(f.insts[store.0 as usize].op, Op::Nop);
        f.verify().unwrap();
    }

    #[test]
    fn dse_switch_controls_both_store_kinds_but_not_forwarding() {
        let (mut f, b) = fixture();
        let (_, val) = f.push_value_inst(b, WORD, Op::Const(U256::ZERO));
        let (_, ptr) = f.push_value_inst(b, IrType::Ptr, Op::Const(U256::ZERO));
        for _ in 0..2 {
            f.push_void_inst(b, Op::StackStore(SLOT, val));
            f.push_void_inst(b, Op::Store { val, ptr, align: 8 });
        }
        let (_, result) = f.push_value_inst(b, WORD, Op::StackLoad(SLOT));
        f.push_void_inst(b, Op::Ret(Some(result)));
        for enabled in [false, true] {
            let mut test = f.clone();
            assert_eq!(optimize_function_with_options(&mut test, enabled).stack_forwarded, 1);
            let stores = test
                .insts
                .iter()
                .filter(|i| matches!(i.op, Op::Store { .. } | Op::StackStore(..)))
                .count();
            assert_eq!(stores, if enabled { 2 } else { 4 });
            test.verify().unwrap();
        }
    }

    #[test]
    fn negative_gep_and_wrapping_alias_window() {
        let (mut f, b) = fixture();
        let (_, ptr) = f.push_value_inst(b, IrType::Ptr, Op::Const(U256::from(4096)));
        let (_, val) = f.push_value_inst(b, WORD, Op::Const(U256::ZERO));
        let mut offsets = Vec::new();
        for (ty, raw) in [(IrType::Int(8), 255), (WORD, u64::MAX)] {
            let (_, index) = f.push_value_inst(b, ty, Op::Const(U256::from(raw)));
            offsets.push(f.push_value_inst(b, IrType::Ptr, Op::Gep { ptr, index, scale: 8 }).1);
        }
        f.push_void_inst(b, Op::Store { val, ptr: offsets[0], align: 8 });
        let (_, result) = f.push_value_inst(b, WORD, Op::Load { ptr: offsets[1], align: 8 });
        f.push_void_inst(b, Op::Ret(Some(result)));
        assert_eq!(optimize_function(&mut f).stack_forwarded, 1);
        assert!(may_alias((ptr, i64::MAX, WORD), (ptr, i64::MIN, WORD)));
        let mut memory = MemoryWindow::default();
        for off in 0..100 {
            memory.insert((ptr, off * 8, WORD), val, None);
            assert!(memory.entries.len() <= 16);
        }
    }

    #[test]
    fn dce_follows_uses_against_layout_order() {
        let (mut f, entry) = fixture();
        let user = f.create_block("user");
        let def = f.create_block("definition");
        let (_, cond) = f.push_value_inst(entry, IrType::Int(1), Op::Const(U256::ZERO));
        f.push_void_inst(entry, Op::BrIf { cond, then_bb: def, else_bb: def, then_cold: false });
        let (load, v) = f.push_value_inst(def, WORD, Op::StackLoad(SLOT));
        f.push_void_inst(def, Op::BrIf { cond, then_bb: user, else_bb: user, then_cold: false });
        f.push_value_inst(user, WORD, Op::Iadd(v, v));
        f.push_void_inst(user, Op::Ret(None));
        assert_eq!(optimize_function(&mut f).dce_removed, 2);
        assert_eq!(f.insts[load.0 as usize].op, Op::Nop);
        f.verify().unwrap();
    }
}
