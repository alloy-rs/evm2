//! Streaming allocation. Collapse overlapping back edges into regions: all edges between
//! regions point forward, so a cross-block value is live at most from the start of its
//! first region through the end of its last one. Within a straight-line block we can
//! instead color individual instruction intervals, even inside irreducible loops.

use crate::aarch64_mach::{
    A64Func,
    A64Inst::{self, *},
    A64Reg,
    Reg::{self, P, V},
};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Loc {
    R(A64Reg),
    S(u32),
}

fn loc(r: Reg, homes: &[Loc]) -> Loc {
    match r {
        P(p) => Loc::R(p),
        V(v) => homes[v],
    }
}

fn transfer(dst: Loc, src: Loc, out: &mut Vec<A64Inst>) {
    if dst == src {
        return;
    }
    match (dst, src) {
        (Loc::R(d), Loc::R(s)) => out.push(MovRR(P(d), P(s))),
        (Loc::R(d), Loc::S(s)) => out.push(Reload(P(d), s)),
        (Loc::S(d), Loc::R(s)) => out.push(Spill(P(s), d)),
        (Loc::S(d), Loc::S(s)) => {
            out.push(Reload(P(A64Reg::X9), s));
            out.push(Spill(P(A64Reg::X9), d));
        }
    }
}

// One pass to count source references; emit sinks first. If there are no sinks, all
// remaining components are cycles. Break one arc and drain that cycle before reuse.
fn parallel(
    moves: impl Iterator<Item = (Loc, Loc)>,
    scratch: Loc,
    out: &mut Vec<A64Inst>,
) -> Result<(), String> {
    let mut demands = HashMap::new();
    let mut counts = HashMap::<Loc, usize>::new();
    let mut todo = Vec::new();
    for (d, s) in moves {
        if d == s {
            continue;
        }
        if demands.insert(d, s).is_some() {
            return Err("overlapping copy destinations".into());
        }
        *counts.entry(s).or_default() += 1;
        todo.push((d, s));
    }
    let mut pending = demands;
    let mut ready = todo
        .iter()
        .filter_map(|&(d, _)| (!counts.contains_key(&d)).then_some(d))
        .collect::<Vec<_>>();
    let begin = out.len();
    let mut cursor = 0;
    while !pending.is_empty() {
        let (d, s) = if let Some(d) = ready.pop() {
            (d, pending.remove(&d).ok_or("invalid copy worklist")?)
        } else {
            while !pending.contains_key(&todo[cursor].0) {
                cursor += 1;
            }
            let s = pending.get_mut(&todo[cursor].0).ok_or("missing copy arc")?;
            (scratch, std::mem::replace(s, scratch))
        };
        transfer(d, s, out);

        if let Some(n) = counts.get_mut(&s) {
            *n -= 1;
            if *n == 0 && pending.contains_key(&s) {
                ready.push(s);
            }
        }
    }
    // Check the actual instruction stream, not the scheduler's abstract moves.
    // In particular this also checks the scratch register used between two stack slots.
    let mut symbols = HashMap::new();
    for inst in &out[begin..] {
        let (d, s) = match *inst {
            MovRR(P(d), P(s)) => (Loc::R(d), Loc::R(s)),
            Reload(P(d), s) => (Loc::R(d), Loc::S(s)),
            Spill(P(s), d) => (Loc::S(d), Loc::R(s)),
            _ => return Err("non-copy instruction in parallel transfer".into()),
        };
        let symbol = symbols.get(&s).copied().unwrap_or(s);
        symbols.insert(d, symbol);
    }
    for (d, s) in todo {
        if symbols.get(&d) != Some(&s) {
            return Err("parallel copy verification failed".into());
        }
    }
    Ok(())
}

struct Plan {
    homes: Vec<Loc>,
    last: Vec<usize>,
    scratch: Loc,
}

fn plan(f: &mut A64Func) -> Result<Plan, String> {
    let n = f.insts.len();
    let m = f.num_vregs;
    let mut labels = HashMap::new();
    let mut blocks = vec![0; n];
    let mut block = 0;
    for (i, op) in f.insts.iter().enumerate() {
        if let Label(l) = op {
            labels.insert(*l, i);
            block = i;
        }
        blocks[i] = block;
    }
    let mut diff = vec![0i64; n + 1];
    let mut ends = vec![0i64; n + 1];
    for (i, op) in f.insts.iter().enumerate() {
        let mut edge = |l| -> Result<(), String> {
            let to = *labels.get(l).ok_or("missing branch target")?;
            if to <= i {
                diff[to] += 1;
                diff[i + 1] -= 1;
                ends[i + 1] += 1;
            }
            Ok(())
        };
        match op {
            B(l) | Bcond(_, l) => edge(l)?,
            JumpTable(_, ls) => {
                for l in ls {
                    edge(l)?;
                }
            }
            _ => {}
        }
    }
    let mut first = vec![n; m];
    let mut last = vec![0; m];
    let mut score = vec![0u64; m];
    let mut depth = 0;
    let mut start = vec![0; n];
    let mut end = vec![0; n];
    for (i, op) in f.insts.iter_mut().enumerate() {
        start[i] = if depth == ends[i] { i } else { start[i - 1] };
        depth += diff[i];
        let weight = 1 + 16 * depth as u64;
        let mut invalid = false;
        op.regs(|r, _| {
            if let V(v) = *r {
                if v >= m {
                    invalid = true;
                    return;
                }
                first[v] = first[v].min(i);
                last[v] = i;
                score[v] = score[v].saturating_add(weight);
            }
        });
        if invalid {
            return Err("out-of-bounds virtual register".into());
        }
    }
    for i in (0..n).rev() {
        end[i] = if i + 1 == n || start[i + 1] != start[i] { i } else { end[i + 1] };
    }

    let mut best = Vec::<(u64, usize)>::new();
    for v in 0..m {
        if first[v] == n {
            continue;
        }
        if blocks[first[v]] != blocks[last[v]] {
            first[v] = start[first[v]];
            last[v] = end[last[v]];
        }
        if score[v] >= 3 {
            let at = best.partition_point(|&(s, _)| s >= score[v]);
            if at < 10 {
                best.insert(at, (score[v], v));
                best.truncate(10);
            }
        }
    }
    let mut homes = vec![Loc::S(0); m];
    for ((_, v), p) in best.into_iter().zip(A64Reg::CALLEE_SAVED) {
        homes[v] = Loc::R(p);
        f.saved.push(p);
    }
    // Bucket endpoints, not a comparison sort. A slot becomes available only AFTER
    // all uses and defs (including simultaneous phi transfers) at the endpoint.
    let mut opens = vec![Vec::new(); n];
    let mut closes = vec![Vec::new(); n];
    for v in 0..m {
        if first[v] < n && matches!(homes[v], Loc::S(_)) {
            opens[first[v]].push(v);
            closes[last[v]].push(v);
        }
    }
    let mut free = Vec::new();
    let mut owners = Vec::new();
    for i in 0..n {
        for &v in &opens[i] {
            let s = free.pop().unwrap_or_else(|| {
                owners.push(None);
                owners.len() - 1
            });
            if owners[s].replace(v).is_some() {
                return Err("simultaneous spill owners".into());
            }
            homes[v] = Loc::S(u32::try_from(s).map_err(|_| "spill index overflow")?);
        }
        for &v in &closes[i] {
            if let Loc::S(s) = homes[v] {
                if owners[s as usize].take() != Some(v) {
                    return Err("spill interval mismatch".into());
                }
                free.push(s as usize);
            }
        }
    }
    let scratch = u32::try_from(owners.len()).map_err(|_| "too many spill slots")?;
    f.spills = scratch.checked_add(1).ok_or("scratch overflow")?;
    f.frame = f.layout()?;
    Ok(Plan { homes, last, scratch: Loc::S(scratch) })
}

#[derive(Clone, Copy, Debug)]
struct Binding {
    v: usize,
    dirty: bool,
}

struct Cache<'a> {
    plan: &'a Plan,
    regs: [Option<Binding>; 15],
    out: Vec<A64Inst>,
    pos: usize,
}

impl Cache<'_> {
    fn evict(&mut self, j: usize) {
        if let Some(Binding { v, dirty: true }) = self.regs[j].take()
            && self.plan.last[v] >= self.pos
        {
            transfer(self.plan.homes[v], Loc::R(A64Reg::TEMPS[j]), &mut self.out);
        }
    }

    fn flush(&mut self) {
        for j in 0..self.regs.len() {
            self.evict(j);
        }
    }

    fn ordinary(&mut self, mut op: A64Inst) -> Result<(), String> {
        // Merge duplicate operands first: a read/modify/write needs both a reload and a dirty bit.
        let mut operands = Vec::<(usize, bool, bool)>::with_capacity(4);
        op.regs(|r, def| {
            if let V(v) = *r {
                if let Some((_, read, write)) = operands.iter_mut().find(|t| t.0 == v) {
                    *read |= !def;
                    *write |= def;
                } else {
                    operands.push((v, !def, def));
                }
            }
        });
        let mut mapped = Vec::with_capacity(operands.len());
        for &(v, read, write) in &operands {
            let home = self.plan.homes[v];
            let p = if let Loc::R(p) = home {
                p
            } else {
                let j = if let Some(j) = self.regs.iter().position(|e| e.is_some_and(|b| b.v == v))
                {
                    j
                } else {
                    let j = (0..15)
                        .filter(|&j| {
                            self.regs[j].is_none_or(|b| !operands.iter().any(|t| t.0 == b.v))
                        })
                        .min_by_key(|&j| {
                            self.regs[j].map_or(0, |b| {
                                1 + usize::from(self.plan.last[b.v] >= self.pos)
                                    + usize::from(b.dirty && self.plan.last[b.v] >= self.pos)
                            })
                        })
                        .ok_or("register pressure exceeds instruction capacity")?;
                    self.evict(j);
                    if read {
                        transfer(Loc::R(A64Reg::TEMPS[j]), home, &mut self.out);
                    }
                    self.regs[j] = Some(Binding { v, dirty: false });
                    j
                };
                let b = self.regs[j].as_mut().ok_or("missing cache binding")?;
                if b.v != v {
                    return Err("invalid operand binding".into());
                }
                b.dirty |= write;
                A64Reg::TEMPS[j]
            };
            if mapped.iter().any(|&(_, other)| other == p) {
                return Err("aliased live operands".into());
            }
            mapped.push((v, p));
        }
        let mut valid = true;
        op.regs(|r, def| {
            if let V(v) = *r {
                if let Some(&(_, p)) = mapped.iter().find(|t| t.0 == v) {
                    valid &= self.plan.homes[v] == Loc::R(p)
                        || self.regs.iter().zip(A64Reg::TEMPS).any(|(e, q)| {
                            q == p && e.is_some_and(|b| b.v == v && (!def || b.dirty))
                        });
                    *r = P(p);
                } else {
                    valid = false;
                }
            }
        });
        if !valid {
            return Err("symbolic allocation mismatch".into());
        }
        self.out.push(op);
        Ok(())
    }

    fn allocate(&mut self, op: A64Inst) -> Result<(), String> {
        let homes = &self.plan.homes;
        let scratch = self.plan.scratch;
        match op {
            Parallel(moves) => {
                self.flush();
                parallel(
                    moves.into_iter().map(|(d, s)| (loc(d, homes), loc(s, homes))),
                    scratch,
                    &mut self.out,
                )?;
            }
            CallAbs { addr, mut args, mut ret } => {
                self.flush();
                parallel(
                    args.iter().map(|&(p, r)| (Loc::R(p), loc(r, homes))),
                    scratch,
                    &mut self.out,
                )?;
                let results =
                    ret.iter().map(|&(p, r)| (loc(r, homes), Loc::R(p))).collect::<Vec<_>>();
                for (p, r) in args.iter_mut().chain(&mut ret) {
                    *r = P(*p);
                }
                self.out.push(CallAbs { addr, args, ret });
                parallel(results.into_iter(), scratch, &mut self.out)?;
            }
            Ret(mut vals) => {
                self.flush();
                if vals.len() > 2 {
                    return Err("invalid register result".into());
                }
                parallel(
                    vals.iter().zip(A64Reg::RETURNS).map(|(&s, p)| (Loc::R(p), loc(s, homes))),
                    scratch,
                    &mut self.out,
                )?;
                for (v, p) in vals.iter_mut().zip(A64Reg::RETURNS) {
                    *v = P(p);
                }
                self.out.push(Ret(vals));
            }
            B(_) | Bcond(..) | Label(_) | Brk => {
                self.flush();
                self.out.push(op);
            }
            JumpTable(..) => {
                self.flush();
                self.ordinary(op)?;
                self.regs.fill(None);
            }
            _ => self.ordinary(op)?,
        }
        Ok(())
    }
}

/// Allocate virtual limbs and validate simultaneous copies, spill ownership and operand bindings.
pub fn allocate_registers(f: &mut A64Func) -> Result<(), String> {
    let p = plan(f)?;
    let mut cache =
        Cache { plan: &p, regs: [None; 15], out: Vec::with_capacity(f.insts.len()), pos: 0 };
    for (i, op) in std::mem::take(&mut f.insts).into_iter().enumerate() {
        cache.pos = i;
        cache.allocate(op)?;
    }
    f.insts = cache.out;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::BlockId;

    #[test]
    fn long_chain_reuses_slots_across_and_within_blocks() {
        let n = 20000;
        let mut f = A64Func { num_vregs: n, ..A64Func::default() };
        f.insts.push(MovImm64(V(0), 0));
        for v in 1..n {
            if v % 4 == 0 {
                let label = BlockId(v as u32);
                f.insts.extend([B(label), Label(label)]);
            }
            f.insts.push(AddRI(V(v), V(v - 1), 1));
        }
        f.insts.push(Ret(vec![V(n - 1)]));
        allocate_registers(&mut f).unwrap();
        assert_eq!(f.spills, 3);
        assert_eq!(f.frame.size, 32);
    }

    #[test]
    fn copies_handle_fanout_and_disjoint_cycles() {
        let mut out = Vec::new();
        let mut moves = Vec::new();
        for i in (0..12000).step_by(3) {
            moves.extend([
                (Loc::S(i), Loc::S(i + 1)),
                (Loc::S(i + 1), Loc::S(i)),
                (Loc::S(i + 2), Loc::S(i)),
            ]);
        }
        parallel(moves.into_iter(), Loc::S(12000), &mut out).unwrap();
        assert_eq!(out.len(), 32000);
    }
}
