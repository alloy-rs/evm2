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
    ir::{BlockId, Function, InstId, IrType, Op, StackSlotId, ValueId},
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
    Const(u32, [u64; 4]),
    Unary(u8, u32, ValueId),
    Binary(u8, u32, ValueId, ValueId),
    Icmp(IntCC, ValueId, ValueId),
    Select(ValueId, ValueId, ValueId),
    Gep(ValueId, ValueId, u32),
}

fn simplify_cfg(func: &mut Function) -> usize {
    let n = func.blocks.len();
    if n <= 1 {
        return 0;
    }

    let mut pred_count = vec![0u32; n];
    if let Some(&entry) = func.block_order.first() {
        pred_count[entry.0 as usize] = 1;
    }
    for &bb in &func.block_order {
        if let Some(&last_id) = func.blocks[bb.0 as usize].insts.last() {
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
    for &bb in &func.block_order {
        for &inst_id in &func.blocks[bb.0 as usize].insts {
            if matches!(func.insts[inst_id.0 as usize].op, Op::Phi(_)) {
                has_phi[bb.0 as usize] = true;
                break;
            }
        }
    }

    let mut merged_into: Vec<BlockId> = (0..n).map(|i| BlockId(i as u32)).collect();
    let mut removed = vec![false; n];
    let mut merged = 0usize;

    let order = func.block_order.clone();
    for bb in order {
        if removed[bb.0 as usize] {
            continue;
        }
        while let Some(&last_id) = func.blocks[bb.0 as usize].insts.last()
            && let Op::Br(target) = func.insts[last_id.0 as usize].op
        {
            if target == bb
                || removed[target.0 as usize]
                || pred_count[target.0 as usize] != 1
                || has_phi[target.0 as usize]
            {
                break;
            }
            func.blocks[bb.0 as usize].insts.pop();
            func.insts[last_id.0 as usize].op = Op::Nop;
            let mut target_insts = std::mem::take(&mut func.blocks[target.0 as usize].insts);
            func.blocks[bb.0 as usize].insts.append(&mut target_insts);
            removed[target.0 as usize] = true;
            merged_into[target.0 as usize] = bb;
            merged += 1;
        }
    }

    if merged > 0 {
        func.block_order.retain(|b| !removed[b.0 as usize]);
        for inst in &mut func.insts {
            if let Op::Phi(incoming) = &mut inst.op {
                for (_, pred) in incoming {
                    let mut cur = *pred;
                    while merged_into[cur.0 as usize] != cur {
                        cur = merged_into[cur.0 as usize];
                    }
                    *pred = cur;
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

    if let Some(&entry) = func.block_order.first() {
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
            if let Some(&last_id) = func.blocks[bb.0 as usize].insts.last() {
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
    for &bb in &func.block_order {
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
            let delta = (c.limbs()[0] as i64).wrapping_mul(scale as i64);
            total_off = total_off.wrapping_add(delta);
            ptr = base;
        } else {
            break;
        }
    }
    (ptr, total_off)
}

#[inline]
fn may_alias(b1: ValueId, o1: i64, sz1: i128, b2: ValueId, o2: i64, sz2: i128) -> bool {
    if b1 != b2 {
        return true;
    }
    let s1 = o1 as i128;
    let e1 = s1 + sz1.max(1);
    let s2 = o2 as i128;
    let e2 = s2 + sz2.max(1);
    s1 < e2 && s2 < e1
}

/// Runs SimplifyCFG + the linear-time acyclic e-graph optimizer on `func`.
pub fn optimize_function(func: &mut Function) -> AegraphStats {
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
    let mut gvn: HashMap<GvnKey, ValueId> = HashMap::with_capacity(128);
    let mut slot_vals: HashMap<StackSlotId, ValueId> = HashMap::new();
    let mut last_slot_store: HashMap<StackSlotId, InstId> = HashMap::new();
    for bb in visit_order {
        gvn.clear();
        slot_vals.clear();
        last_slot_store.clear();
        let mut mem_vals: HashMap<(ValueId, i64, IrType), ValueId> = HashMap::new();
        let mut mem_last_store: HashMap<(ValueId, i64, IrType), InstId> = HashMap::new();

        let inst_ids: Vec<InstId> = func.blocks[bb.0 as usize].insts.clone();
        for inst_id in inst_ids {
            let mut op = func.insts[inst_id.0 as usize].op.clone();
            let ty = func.insts[inst_id.0 as usize].ty;
            let result = func.insts[inst_id.0 as usize].result;

            if matches!(op, Op::Nop) {
                continue;
            }

            op.map_uses(|v| resolve(&mut canon, v));

            match &op {
                Op::StackStore(slot, val) => {
                    if !escaped_slots[slot.0 as usize] {
                        if slot_vals
                            .get(slot)
                            .is_some_and(|&prev| resolve(&mut canon, prev) == *val)
                        {
                            // Redundant store of the exact value already in this non-escaped slot.
                            func.insts[inst_id.0 as usize].op = Op::Nop;
                            stats.dce_removed += 1;
                            continue;
                        }
                        if let Some(prev_store_inst) = last_slot_store.insert(*slot, inst_id) {
                            func.insts[prev_store_inst.0 as usize].op = Op::Nop;
                            stats.dce_removed += 1;
                        }
                        slot_vals.insert(*slot, *val);
                    } else {
                        // Writing directly to an address-taken stack slot may alias any
                        // prior pointer Load/Store in this block.
                        mem_vals.clear();
                        mem_last_store.clear();
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::StackLoad(slot) => {
                    if !escaped_slots[slot.0 as usize] {
                        if let Some(&prev) = slot_vals.get(slot)
                            && let Some(res) = result
                        {
                            let prev = resolve(&mut canon, prev);
                            canon[res.0 as usize] = prev;
                            consts[res.0 as usize] = consts[prev.0 as usize];
                            func.insts[inst_id.0 as usize].op = Op::Nop;
                            stats.stack_forwarded += 1;
                            continue;
                        }
                        if let Some(res) = result {
                            slot_vals.insert(*slot, res);
                        }
                        last_slot_store.remove(slot);
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Store { val, ptr, .. } => {
                    let val_ty = func.value_type(*val);
                    let (base, off) = decompose_ptr(func, &consts, *ptr);
                    let key = (base, off, val_ty);
                    if let Some(&prev_store_inst) = mem_last_store.get(&key) {
                        func.insts[prev_store_inst.0 as usize].op = Op::Nop;
                        stats.dce_removed += 1;
                    }
                    let sz = val_ty.byte_size() as i128;
                    mem_vals.retain(|&(b2, o2, t2), _| {
                        !may_alias(base, off, sz, b2, o2, t2.byte_size() as i128)
                    });
                    mem_last_store.retain(|&(b2, o2, t2), _| {
                        !may_alias(base, off, sz, b2, o2, t2.byte_size() as i128)
                    });
                    mem_vals.insert(key, *val);
                    mem_last_store.insert(key, inst_id);
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Load { ptr, .. } => {
                    let (base, off) = decompose_ptr(func, &consts, *ptr);
                    let key = (base, off, ty);
                    if let Some(&prev_val) = mem_vals.get(&key)
                        && let Some(res) = result
                    {
                        let prev_val = resolve(&mut canon, prev_val);
                        canon[res.0 as usize] = prev_val;
                        consts[res.0 as usize] = consts[prev_val.0 as usize];
                        func.insts[inst_id.0 as usize].op = Op::Nop;
                        stats.stack_forwarded += 1;
                        continue;
                    }
                    let sz = ty.byte_size() as i128;
                    mem_last_store.retain(|&(b2, o2, t2), _| {
                        !may_alias(base, off, sz, b2, o2, t2.byte_size() as i128)
                    });
                    if let Some(res) = result {
                        mem_vals.insert(key, res);
                    }
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                Op::Call { .. } | Op::Memcpy { .. } => {
                    mem_vals.clear();
                    mem_last_store.clear();
                    func.insts[inst_id.0 as usize].op = op;
                    continue;
                }
                _ => {}
            }

            if let Op::Const(c) = op {
                if let Some(res) = result {
                    let bv = Bv::new(ty.bit_width(), c);
                    consts[res.0 as usize] = Some(bv);
                    let key = GvnKey::Const(ty.bit_width(), bv.limbs());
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
                let key = GvnKey::Const(ty.bit_width(), folded.limbs());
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
                    Rewrite::Alias(target) => {
                        let target = resolve(&mut canon, target);
                        canon[res.0 as usize] = target;
                        consts[res.0 as usize] = consts[target.0 as usize];
                        func.insts[inst_id.0 as usize].op = Op::Nop;
                        stats.rewritten += 1;
                        continue;
                    }
                    Rewrite::Const(bv) => {
                        consts[res.0 as usize] = Some(bv);
                        let key = GvnKey::Const(ty.bit_width(), bv.limbs());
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
                    Rewrite::None => {}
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

    let mut use_count = vec![0u32; num_vals];
    for &bb in &func.block_order {
        for &inst_id in &func.blocks[bb.0 as usize].insts {
            func.insts[inst_id.0 as usize].op.visit_uses(|v| {
                use_count[v.0 as usize] = use_count[v.0 as usize].saturating_add(1);
            });
        }
    }

    for &bb in func.block_order.iter().rev() {
        let insts = &func.blocks[bb.0 as usize].insts;
        for &inst_id in insts.iter().rev() {
            let inst = &func.insts[inst_id.0 as usize];
            if let Some(res) = inst.result
                && use_count[res.0 as usize] == 0
                && (inst.op.is_pure() || matches!(inst.op, Op::Load { .. } | Op::StackLoad(_)))
            {
                let mut dead_uses = Vec::new();
                inst.op.visit_uses(|u| dead_uses.push(u));
                for u in dead_uses {
                    use_count[u.0 as usize] = use_count[u.0 as usize].saturating_sub(1);
                }
                func.insts[inst_id.0 as usize].op = Op::Nop;
                stats.dce_removed += 1;
            }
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
    let w = ty.bit_width();
    let comm = |a: ValueId, b: ValueId| if a <= b { (a, b) } else { (b, a) };
    Some(match *op {
        Op::Iadd(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(1, w, x, y)
        }
        Op::Isub(a, b) => GvnKey::Binary(2, w, a, b),
        Op::Imul(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(3, w, x, y)
        }
        Op::Bitor(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(4, w, x, y)
        }
        Op::Bitand(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(5, w, x, y)
        }
        Op::Bitxor(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(6, w, x, y)
        }
        Op::Ishl(a, b) => GvnKey::Binary(7, w, a, b),
        Op::Ushr(a, b) => GvnKey::Binary(8, w, a, b),
        Op::Sshr(a, b) => GvnKey::Binary(9, w, a, b),
        Op::Umax(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(10, w, x, y)
        }
        Op::Umin(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(11, w, x, y)
        }
        Op::UaddSat(a, b) => {
            let (x, y) = comm(a, b);
            GvnKey::Binary(12, w, x, y)
        }
        Op::Bitnot(a) => GvnKey::Unary(1, w, a),
        Op::Bswap(a) => GvnKey::Unary(2, w, a),
        Op::Clz(a) => GvnKey::Unary(3, w, a),
        Op::Popcnt(a) => GvnKey::Unary(4, w, a),
        Op::Zext(a) => GvnKey::Unary(5, w, a),
        Op::Sext(a) => GvnKey::Unary(6, w, a),
        Op::Ireduce(a) => GvnKey::Unary(7, w, a),
        Op::Icmp(cc, a, b) => GvnKey::Icmp(cc, a, b),
        Op::Select { cond, then_val, else_val } => GvnKey::Select(cond, then_val, else_val),
        Op::Gep { ptr, index, scale } => GvnKey::Gep(ptr, index, scale),
        _ => return None,
    })
}
