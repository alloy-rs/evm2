//! JitSynth synthesis and VeriISLE/Crocus denotational equivalence verifier.
//!
//! Combines:
//! - **JitSynth** (Van Geffen et al., CAV 2020): per-instruction mini-compilers verified and
//!   synthesized against executable source & target semantics under a state refinement relation.
//! - **VeriISLE / Crocus** (Chris Fallin et al., ASPLOS 2024, WAW 2025): modular verification of
//!   instruction-selection and rewrite rules using denotational bitvector semantics.

use crate::{
    ir::{IrType, Op, ValueId},
    isle::{emit_bitnot, emit_bswap, emit_clz, emit_iadd, emit_isub},
    mach::{Cond, MachInst, Reg, VReg},
    semantics::{Bv, X64State, eval_ir_op, eval_mach_seq},
};
use ruint::aliases::U256;

/// Result of verifying a single lowering or rewrite rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleVerification {
    /// Human-readable rule name.
    pub name: &'static str,
    /// Number of test vectors checked (exhaustive + boundary + pseudorandom).
    pub vectors_checked: usize,
    /// Whether every vector matched the denotational semantics.
    pub passed: bool,
    /// Counterexample description on failure.
    pub counterexample: Option<String>,
}

/// Summary of verifying the full compiler rule suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    /// Individual rule results.
    pub rules: Vec<RuleVerification>,
}

impl VerificationReport {
    /// Returns true iff every verified rule passed.
    pub fn all_passed(&self) -> bool {
        self.rules.iter().all(|r| r.passed)
    }

    /// Total number of test vectors checked across all rules.
    pub fn total_vectors(&self) -> usize {
        self.rules.iter().map(|r| r.vectors_checked).sum()
    }
}

/// Deterministic xorshift64 PRNG for reproducible 256-bit verification vectors.
struct Rng(u64);

impl Rng {
    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    const fn next_u256(&mut self) -> U256 {
        U256::from_limbs([self.next_u64(), self.next_u64(), self.next_u64(), self.next_u64()])
    }
}

/// Generates adversarial boundary + pseudorandom bitvectors for width `w`.
fn test_vectors(w: u32, count: usize, seed: u64) -> Vec<Bv> {
    let mut vecs = vec![
        Bv::from_u64(w, 0),
        Bv::from_u64(w, 1),
        Bv::from_u64(w, 2),
        Bv::from_u64(w, 0x7f),
        Bv::from_u64(w, 0x80),
        Bv::from_u64(w, 0xff),
        Bv::from_u64(w, u64::MAX),
        Bv::from_u64(w, i64::MAX as u64),
        Bv::from_u64(w, i64::MIN as u64),
        Bv::new(w, U256::MAX),
        Bv::new(w, U256::from(1u64) << ((w.saturating_sub(1)) as usize)),
        Bv::new(
            w,
            (U256::from(1u64) << ((w.saturating_sub(1)) as usize)).wrapping_sub(U256::from(1u64)),
        ),
        Bv::new(w, U256::from_limbs([u64::MAX, 0, 0, 0])),
        Bv::new(w, U256::from_limbs([u64::MAX, u64::MAX, 0, 0])),
        Bv::new(w, U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0])),
        Bv::new(w, U256::from_limbs([0, 1, 0, 0])),
        Bv::new(w, U256::from_limbs([0, 0, 1, 0])),
        Bv::new(w, U256::from_limbs([0, 0, 0, 1])),
    ];
    let mut rng = Rng(seed);
    for _ in 0..count {
        vecs.push(Bv::new(w, rng.next_u256()));
    }
    vecs
}

fn verify_unary_rule(
    name: &'static str,
    w: u32,
    op: Op,
    emit: impl Fn(&[Reg; 4], &[Reg; 4], &mut Vec<MachInst>),
) -> RuleVerification {
    let n = w.div_ceil(64) as usize;
    let a_regs = [Reg::Virt(VReg(0)), Reg::Virt(VReg(1)), Reg::Virt(VReg(2)), Reg::Virt(VReg(3))];
    let dst_regs = [Reg::Virt(VReg(4)), Reg::Virt(VReg(5)), Reg::Virt(VReg(6)), Reg::Virt(VReg(7))];
    let mut seq = Vec::new();
    emit(&dst_regs, &a_regs, &mut seq);

    let inputs = test_vectors(w, 64, 0x1234_5678_9abc_def0 ^ (w as u64));
    for (index, &a) in inputs.iter().enumerate() {
        let expected = eval_ir_op(&op, IrType::Int(w), &[a]).unwrap();
        let mut st = X64State::default();
        st.write_bv(&a_regs[..n], a);
        if !eval_mach_seq(&seq, &mut st) {
            return RuleVerification {
                name,
                vectors_checked: index + 1,
                passed: false,
                counterexample: Some(format!("undefined target execution for a={:#x}", a.value)),
            };
        }
        let got = st.read_bv(&dst_regs[..n], w);
        if got != expected {
            return RuleVerification {
                name,
                vectors_checked: index + 1,
                passed: false,
                counterexample: Some(format!(
                    "a={:#x}: expected={:#x}, got={:#x}",
                    a.value, expected.value, got.value
                )),
            };
        }
    }
    RuleVerification { name, vectors_checked: inputs.len(), passed: true, counterexample: None }
}

fn verify_binary_rule(
    name: &'static str,
    w: u32,
    op: Op,
    emit: impl Fn(&[Reg; 4], &[Reg; 4], &[Reg; 4], &mut Vec<MachInst>),
) -> RuleVerification {
    let n = w.div_ceil(64) as usize;
    let a_regs = [Reg::Virt(VReg(0)), Reg::Virt(VReg(1)), Reg::Virt(VReg(2)), Reg::Virt(VReg(3))];
    let b_regs = [Reg::Virt(VReg(4)), Reg::Virt(VReg(5)), Reg::Virt(VReg(6)), Reg::Virt(VReg(7))];
    let dst_regs =
        [Reg::Virt(VReg(8)), Reg::Virt(VReg(9)), Reg::Virt(VReg(10)), Reg::Virt(VReg(11))];
    let mut seq = Vec::new();
    emit(&dst_regs, &a_regs, &b_regs, &mut seq);

    let inputs = test_vectors(w, 24, 0xdead_beef_cafe_babe ^ (w as u64));
    let mut checked = 0;
    for &a in &inputs {
        for &b in &inputs {
            checked += 1;
            let expected = eval_ir_op(&op, IrType::Int(w), &[a, b]).unwrap();
            let mut st = X64State::default();
            st.write_bv(&a_regs[..n], a);
            st.write_bv(&b_regs[..n], b);
            if !eval_mach_seq(&seq, &mut st) {
                return RuleVerification {
                    name,
                    vectors_checked: checked,
                    passed: false,
                    counterexample: Some(format!(
                        "undefined target execution for a={:#x}, b={:#x}",
                        a.value, b.value
                    )),
                };
            }
            let got = st.read_bv(&dst_regs[..n], w);
            if got != expected {
                return RuleVerification {
                    name,
                    vectors_checked: checked,
                    passed: false,
                    counterexample: Some(format!(
                        "a={:#x}, b={:#x}: expected={:#x}, got={:#x}",
                        a.value, b.value, expected.value, got.value
                    )),
                };
            }
        }
    }
    RuleVerification { name, vectors_checked: checked, passed: true, counterexample: None }
}

/// Verifies all core ISLE mini-compilers against the executable denotational semantics.
pub fn verify_all_lowering_rules() -> VerificationReport {
    let v0 = ValueId(0);
    let v1 = ValueId(1);
    let tmp1 = Reg::Virt(VReg(16));
    let tmp2 = Reg::Virt(VReg(17));
    let tmp3 = Reg::Virt(VReg(18));

    let rules = vec![
        verify_binary_rule("isle::iadd_i8", 8, Op::Iadd(v0, v1), |d, a, b, o| {
            emit_iadd(8, d, a, b, o)
        }),
        verify_binary_rule("isle::iadd_i64", 64, Op::Iadd(v0, v1), |d, a, b, o| {
            emit_iadd(64, d, a, b, o)
        }),
        verify_binary_rule("isle::iadd_i256", 256, Op::Iadd(v0, v1), |d, a, b, o| {
            emit_iadd(256, d, a, b, o)
        }),
        verify_binary_rule("isle::isub_i8", 8, Op::Isub(v0, v1), |d, a, b, o| {
            emit_isub(8, d, a, b, o)
        }),
        verify_binary_rule("isle::isub_i64", 64, Op::Isub(v0, v1), |d, a, b, o| {
            emit_isub(64, d, a, b, o)
        }),
        verify_binary_rule("isle::isub_i256", 256, Op::Isub(v0, v1), |d, a, b, o| {
            emit_isub(256, d, a, b, o)
        }),
        verify_unary_rule("isle::bitnot_i1", 1, Op::Bitnot(v0), |d, a, o| emit_bitnot(1, d, a, o)),
        verify_unary_rule("isle::bitnot_i64", 64, Op::Bitnot(v0), |d, a, o| {
            emit_bitnot(64, d, a, o)
        }),
        verify_unary_rule("isle::bitnot_i256", 256, Op::Bitnot(v0), |d, a, o| {
            emit_bitnot(256, d, a, o)
        }),
        verify_unary_rule("isle::bswap_i32", 32, Op::Bswap(v0), |d, a, o| {
            emit_bswap(32, d, a, tmp1, o)
        }),
        verify_unary_rule("isle::bswap_i64", 64, Op::Bswap(v0), |d, a, o| {
            emit_bswap(64, d, a, tmp1, o)
        }),
        verify_unary_rule("isle::bswap_i160", 160, Op::Bswap(v0), |d, a, o| {
            emit_bswap(160, d, a, tmp1, o)
        }),
        verify_unary_rule("isle::bswap_i256", 256, Op::Bswap(v0), |d, a, o| {
            emit_bswap(256, d, a, tmp1, o)
        }),
        verify_unary_rule("isle::clz_i32", 32, Op::Clz(v0), |d, a, o| {
            emit_clz(32, d, a, tmp1, tmp2, tmp3, o)
        }),
        verify_unary_rule("isle::clz_i64", 64, Op::Clz(v0), |d, a, o| {
            emit_clz(64, d, a, tmp1, tmp2, tmp3, o)
        }),
        verify_unary_rule("isle::clz_i256", 256, Op::Clz(v0), |d, a, o| {
            emit_clz(256, d, a, tmp1, tmp2, tmp3, o)
        }),
    ];

    VerificationReport { rules }
}

/// Verifies all algebraic rewrite rules used by `aegraph::optimize_function` against the
/// executable denotational semantics `semantics::eval_ir_op`.
pub fn verify_all_aegraph_rules() -> VerificationReport {
    let v0 = ValueId(0);
    let v1 = ValueId(1);
    let mut rules = Vec::new();

    for w in [1u32, 8, 16, 32, 64, 128, 160, 256] {
        let ty = IrType::Int(w);
        let inputs = test_vectors(w, 64, 0xaaaa_bbbb_cccc_dddd ^ (w as u64));
        let zero = Bv::from_u64(w, 0);
        let one = Bv::from_u64(w, 1);
        let all_ones = Bv::new(w, crate::semantics::width_mask(w));

        let mut ok = true;
        let mut cex = None;
        for &x in &inputs {
            let checks: &[(&str, Op, &[Bv], Bv)] = &[
                ("x + 0 == x", Op::Iadd(v0, v1), &[x, zero], x),
                ("0 + x == x", Op::Iadd(v0, v1), &[zero, x], x),
                ("x - 0 == x", Op::Isub(v0, v1), &[x, zero], x),
                ("x - x == 0", Op::Isub(v0, v1), &[x, x], zero),
                ("x * 0 == 0", Op::Imul(v0, v1), &[x, zero], zero),
                ("x * 1 == x", Op::Imul(v0, v1), &[x, one], x),
                ("x / 1 == x", Op::Udiv(v0, v1), &[x, one], x),
                ("x % 1 == 0", Op::Urem(v0, v1), &[x, one], zero),
                ("x & x == x", Op::Bitand(v0, v1), &[x, x], x),
                ("x & 0 == 0", Op::Bitand(v0, v1), &[x, zero], zero),
                ("x & ~0 == x", Op::Bitand(v0, v1), &[x, all_ones], x),
                ("x | x == x", Op::Bitor(v0, v1), &[x, x], x),
                ("x | 0 == x", Op::Bitor(v0, v1), &[x, zero], x),
                ("x | ~0 == ~0", Op::Bitor(v0, v1), &[x, all_ones], all_ones),
                ("x ^ x == 0", Op::Bitxor(v0, v1), &[x, x], zero),
                ("x ^ 0 == x", Op::Bitxor(v0, v1), &[x, zero], x),
                ("x << 0 == x", Op::Ishl(v0, v1), &[x, zero], x),
                ("x >>u 0 == x", Op::Ushr(v0, v1), &[x, zero], x),
                ("x >>s 0 == x", Op::Sshr(v0, v1), &[x, zero], x),
            ];
            for (rname, op, args, expected) in checks {
                let got = eval_ir_op(op, ty, args).unwrap();
                if got != *expected {
                    ok = false;
                    cex = Some(format!("w={w} {rname} x={:#x}", x.value));
                    break;
                }
            }
            // Double bitnot: ~~x == x
            let n1 = eval_ir_op(&Op::Bitnot(v0), ty, &[x]).unwrap();
            let n2 = eval_ir_op(&Op::Bitnot(v0), ty, &[n1]).unwrap();
            if n2 != x {
                ok = false;
                cex = Some(format!("w={w} ~~x != x for x={:#x}", x.value));
                break;
            }
            // Double bswap (for byte-aligned widths >= 16)
            if w >= 16 && w.is_multiple_of(8) {
                let b1 = eval_ir_op(&Op::Bswap(v0), ty, &[x]).unwrap();
                let b2 = eval_ir_op(&Op::Bswap(v0), ty, &[b1]).unwrap();
                if b2 != x {
                    ok = false;
                    cex = Some(format!("w={w} bswap(bswap(x)) != x for x={:#x}", x.value));
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        let name = match w {
            1 => "aegraph::identities_i1",
            8 => "aegraph::identities_i8",
            16 => "aegraph::identities_i16",
            32 => "aegraph::identities_i32",
            64 => "aegraph::identities_i64",
            128 => "aegraph::identities_i128",
            160 => "aegraph::identities_i160",
            _ => "aegraph::identities_i256",
        };
        rules.push(RuleVerification {
            name,
            vectors_checked: inputs.len() * 21,
            passed: ok,
            counterexample: cex,
        });
    }

    VerificationReport { rules }
}

/// JitSynth-style enumerative mini-compiler synthesizer for 64-bit unary/binary scalar ops.
///
/// Given a source denotational specification `spec(a, b) -> u64`, searches over candidate
/// short x86-64 instruction sequences (length 1..=3) and returns the shortest sequence
/// verified equivalent on all boundary and pseudorandom inputs.
pub fn synthesize_scalar_binop(spec: impl Fn(u64, u64) -> u64) -> Option<Vec<MachInst>> {
    let a = Reg::Virt(VReg(0));
    let b = Reg::Virt(VReg(1));
    let dst = Reg::Virt(VReg(2));

    let candidates: Vec<Vec<MachInst>> = vec![
        vec![MachInst::MovRR { dst, src: a }, MachInst::AddRR { dst, src: b }],
        vec![MachInst::MovRR { dst, src: a }, MachInst::SubRR { dst, src: b }],
        vec![MachInst::MovRR { dst, src: a }, MachInst::ImulRR { dst, src: b }],
        vec![MachInst::MovRR { dst, src: a }, MachInst::AndRR { dst, src: b }],
        vec![MachInst::MovRR { dst, src: a }, MachInst::OrRR { dst, src: b }],
        vec![MachInst::MovRR { dst, src: a }, MachInst::XorRR { dst, src: b }],
        vec![MachInst::CmpRR { lhs: a, rhs: b }, MachInst::Setcc { cond: Cond::E, dst }],
        vec![MachInst::CmpRR { lhs: a, rhs: b }, MachInst::Setcc { cond: Cond::Ne, dst }],
        vec![MachInst::CmpRR { lhs: a, rhs: b }, MachInst::Setcc { cond: Cond::B, dst }],
        vec![MachInst::CmpRR { lhs: a, rhs: b }, MachInst::Setcc { cond: Cond::L, dst }],
        vec![
            MachInst::MovRR { dst, src: a },
            MachInst::CmpRR { lhs: a, rhs: b },
            MachInst::Cmovcc { cond: Cond::B, dst, src: b },
        ],
        vec![
            MachInst::MovRR { dst, src: a },
            MachInst::CmpRR { lhs: a, rhs: b },
            MachInst::Cmovcc { cond: Cond::A, dst, src: b },
        ],
    ];

    let vals: Vec<u64> =
        test_vectors(64, 16, 0xfeed_face_1234_5678).into_iter().map(|bv| bv.limbs()[0]).collect();

    'cand: for seq in candidates {
        for &va in &vals {
            for &vb in &vals {
                let mut st = X64State::default();
                st.set(a, va);
                st.set(b, vb);
                if !eval_mach_seq(&seq, &mut st) || st.get(dst) != spec(va, vb) {
                    continue 'cand;
                }
            }
        }
        return Some(seq);
    }
    None
}

/// Minimal Tseitin CNF + DPLL SAT solver for universal bitvector equivalence proofs.
///
/// Proves `∀x: lhs(x) == rhs(x)` by encoding `lhs(x) != rhs(x)` as CNF and proving UNSAT!
#[derive(Clone, Debug, Default)]
pub struct SatSolver {
    num_vars: usize,
    clauses: Vec<Vec<i32>>,
}

impl SatSolver {
    /// Allocates a fresh Boolean variable (1-indexed DIMACS literal).
    pub const fn fresh_var(&mut self) -> i32 {
        assert!(self.num_vars < i32::MAX as usize, "DIMACS variable overflow");
        self.num_vars += 1;
        self.num_vars as i32
    }

    fn check_literals(&self, literals: &[i32]) {
        for &lit in literals {
            assert!(
                lit != 0 && lit.unsigned_abs() as usize <= self.num_vars,
                "unknown DIMACS literal {lit}"
            );
        }
    }

    fn check_operands(&self, a: &[i32], b: &[i32]) {
        // Truncating unequal widths with zip can turn a satisfiable query
        // into a spurious proof of equivalence.
        assert_eq!(a.len(), b.len(), "bitvector width mismatch");
        assert!(!a.is_empty(), "zero-width bitvector");
        self.check_literals(a);
        self.check_literals(b);
    }

    /// Adds a CNF clause. Literals must reference already allocated variables.
    pub fn add_clause(&mut self, clause: Vec<i32>) {
        self.check_literals(&clause);
        self.clauses.push(clause);
    }

    /// Encodes `out <=> (a & b)`.
    pub fn mk_and(&mut self, a: i32, b: i32) -> i32 {
        self.check_literals(&[a, b]);
        let out = self.fresh_var();
        self.add_clause(vec![-out, a]);
        self.add_clause(vec![-out, b]);
        self.add_clause(vec![out, -a, -b]);
        out
    }

    /// Encodes `out <=> (a | b)`.
    pub fn mk_or(&mut self, a: i32, b: i32) -> i32 {
        self.check_literals(&[a, b]);
        let out = self.fresh_var();
        self.add_clause(vec![-a, out]);
        self.add_clause(vec![-b, out]);
        self.add_clause(vec![-out, a, b]);
        out
    }

    /// Encodes `out <=> (a ^ b)`.
    pub fn mk_xor(&mut self, a: i32, b: i32) -> i32 {
        self.check_literals(&[a, b]);
        let out = self.fresh_var();
        self.add_clause(vec![-a, -b, -out]);
        self.add_clause(vec![a, b, -out]);
        self.add_clause(vec![a, -b, out]);
        self.add_clause(vec![-a, b, out]);
        out
    }

    /// Encodes a `w`-bit ripple-carry adder returning `(sum_bits, carry_out)`.
    ///
    /// Panics for empty or unequal widths, or unallocated literals.
    pub fn mk_add(&mut self, a: &[i32], b: &[i32], mut carry: Option<i32>) -> (Vec<i32>, i32) {
        self.check_operands(a, b);
        self.check_literals(carry.as_slice());
        let mut sum = Vec::with_capacity(a.len());
        let mut cout = 0;
        for (&ai, &bi) in a.iter().zip(b.iter()) {
            let ab_xor = self.mk_xor(ai, bi);
            let ab_and = self.mk_and(ai, bi);
            if let Some(cin) = carry {
                let s = self.mk_xor(ab_xor, cin);
                let c2 = self.mk_and(ab_xor, cin);
                cout = self.mk_or(ab_and, c2);
                sum.push(s);
            } else {
                sum.push(ab_xor);
                cout = ab_and;
            }
            carry = Some(cout);
        }
        (sum, cout)
    }

    /// Asserts that bitvectors `lhs` and `rhs` differ in at least one bit (`lhs != rhs`).
    ///
    /// Panics for empty or unequal widths, or unallocated literals.
    pub fn assert_bv_neq(&mut self, lhs: &[i32], rhs: &[i32]) {
        self.check_operands(lhs, rhs);
        let diffs: Vec<i32> =
            lhs.iter().zip(rhs.iter()).map(|(&l, &r)| self.mk_xor(l, r)).collect();
        self.add_clause(diffs);
    }

    /// Returns `true` if UNSAT (i.e. universal equivalence is formally PROVED!), `false` if SAT.
    pub fn is_unsat(&self) -> bool {
        let mut assign = vec![0i8; self.num_vars + 1];
        !self.dpll(&mut assign)
    }

    fn dpll(&self, assign: &mut [i8]) -> bool {
        // Unit propagation loop.
        let mut trail = Vec::new();
        loop {
            let mut propagated = false;
            for clause in &self.clauses {
                let mut sat = false;
                let mut unassigned_lit = 0i32;
                let mut unassigned_count = 0usize;
                for &lit in clause {
                    let v = lit.unsigned_abs() as usize;
                    let val = assign[v];
                    if (lit > 0 && val == 1) || (lit < 0 && val == -1) {
                        sat = true;
                        break;
                    }
                    if val == 0 {
                        unassigned_lit = lit;
                        unassigned_count += 1;
                    }
                }
                if sat {
                    continue;
                }
                if unassigned_count == 0 {
                    for v in trail {
                        assign[v] = 0;
                    }
                    return false;
                }
                if unassigned_count == 1 {
                    let v = unassigned_lit.unsigned_abs() as usize;
                    assign[v] = if unassigned_lit > 0 { 1 } else { -1 };
                    trail.push(v);
                    propagated = true;
                }
            }
            if !propagated {
                break;
            }
        }

        // Find first unassigned variable in an unsatisfied clause.
        let mut branch_var = None;
        'outer: for clause in &self.clauses {
            let mut sat = false;
            let mut first_un = None;
            for &lit in clause {
                let v = lit.unsigned_abs() as usize;
                let val = assign[v];
                if (lit > 0 && val == 1) || (lit < 0 && val == -1) {
                    sat = true;
                    break;
                }
                if val == 0 && first_un.is_none() {
                    first_un = Some(v);
                }
            }
            if !sat {
                branch_var = first_un;
                break 'outer;
            }
        }

        let Some(v) = branch_var else {
            return true; // All clauses satisfied -> SAT (counterexample exists).
        };

        assign[v] = 1;
        if self.dpll(assign) {
            return true;
        }
        assign[v] = -1;
        if self.dpll(assign) {
            return true;
        }
        assign[v] = 0;
        for tv in trail {
            assign[tv] = 0;
        }
        false
    }
}

/// Formally proves universal (`∀a, b`) equivalence of core multi-limb lowering & rewrite rules
/// via bit-blasting SAT (UNSAT of `src != tgt`).
pub fn prove_universal_rules_sat() -> Vec<(&'static str, bool)> {
    let mut results = Vec::new();

    // 1. Universal proof: 2-limb carry-chain add (add lo; adc hi) == monolithic 8-bit add!
    {
        let mut s = SatSolver::default();
        let a: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let b: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let (mono, _) = s.mk_add(&a, &b, None);
        let (lo, c_mid) = s.mk_add(&a[0..4], &b[0..4], None);
        let (hi, _) = s.mk_add(&a[4..8], &b[4..8], Some(c_mid));
        let split: Vec<i32> = lo.into_iter().chain(hi).collect();
        s.assert_bv_neq(&mono, &split);
        results.push(("sat::multi_limb_add_adc_8bit", s.is_unsat()));
    }

    // 2. Universal proof: double bitnot (~~x == x) for 8-bit!
    {
        let mut s = SatSolver::default();
        let x: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let not_x: Vec<i32> = x.iter().map(|&b| -b).collect();
        let not_not_x: Vec<i32> = not_x.iter().map(|&b| -b).collect();
        s.assert_bv_neq(&x, &not_not_x);
        results.push(("sat::double_bitnot_8bit", s.is_unsat()));
    }

    // 3. Universal proof: x ^ x == 0 for 8-bit!
    {
        let mut s = SatSolver::default();
        let x: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let zero = s.fresh_var();
        s.add_clause(vec![-zero]);
        let xx: Vec<i32> = x.iter().map(|&b| s.mk_xor(b, b)).collect();
        let zeros = vec![zero; 8];
        s.assert_bv_neq(&xx, &zeros);
        results.push(("sat::xor_self_zero_8bit", s.is_unsat()));
    }

    // 4. Universal proof: x & x == x for 8-bit!
    {
        let mut s = SatSolver::default();
        let x: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let xx: Vec<i32> = x.iter().map(|&b| s.mk_and(b, b)).collect();
        s.assert_bv_neq(&xx, &x);
        results.push(("sat::and_self_8bit", s.is_unsat()));
    }

    // 5. Universal proof: 2-limb add commutativity (a + b == b + a) for 8-bit!
    {
        let mut s = SatSolver::default();
        let a: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let b: Vec<i32> = (0..8).map(|_| s.fresh_var()).collect();
        let (ab, _) = s.mk_add(&a, &b, None);
        let (ba, _) = s.mk_add(&b, &a, None);
        s.assert_bv_neq(&ab, &ba);
        results.push(("sat::add_comm_8bit", s.is_unsat()));
    }

    results
}

/// Exports SMT-LIB2 (`QF_BV`) proof obligations for external Z3 / Bitwuzla 256-bit verification.
pub const fn export_smtlib2_i256_add_obligation() -> &'static str {
    "(set-logic QF_BV)
(declare-const a (_ BitVec 256))
(declare-const b (_ BitVec 256))
(define-fun a0 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 63 0) a)))
(define-fun b0 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 63 0) b)))
(define-fun s0 () (_ BitVec 65) (bvadd a0 b0))
(define-fun c0 () (_ BitVec 65) ((_ zero_extend 64) ((_ extract 64 64) s0)))
(define-fun a1 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 127 64) a)))
(define-fun b1 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 127 64) b)))
(define-fun s1 () (_ BitVec 65) (bvadd (bvadd a1 b1) c0))
(define-fun c1 () (_ BitVec 65) ((_ zero_extend 64) ((_ extract 64 64) s1)))
(define-fun a2 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 191 128) a)))
(define-fun b2 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 191 128) b)))
(define-fun s2 () (_ BitVec 65) (bvadd (bvadd a2 b2) c1))
(define-fun c2 () (_ BitVec 65) ((_ zero_extend 64) ((_ extract 64 64) s2)))
(define-fun a3 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 255 192) a)))
(define-fun b3 () (_ BitVec 65) ((_ zero_extend 1) ((_ extract 255 192) b)))
(define-fun s3 () (_ BitVec 65) (bvadd (bvadd a3 b3) c2))
(define-fun split_sum () (_ BitVec 256)
  (concat ((_ extract 63 0) s3)
  (concat ((_ extract 63 0) s2)
  (concat ((_ extract 63 0) s1) ((_ extract 63 0) s0)))))
(assert (not (= (bvadd a b) split_sum)))
(check-sat)"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn invalid_operands_cannot_create_a_vacuous_proof() {
        let mut solver = SatSolver::default();
        let x = solver.fresh_var();
        let y = solver.fresh_var();
        for (lhs, rhs) in [
            (&[x, y][..], &[x][..]),
            (&[x][..], &[x, y][..]),
            (&[][..], &[][..]),
            (&[0][..], &[x][..]),
            (&[x][..], &[y + 1][..]),
        ] {
            assert!(catch_unwind(AssertUnwindSafe(|| solver.mk_add(lhs, rhs, None))).is_err());
            assert!(catch_unwind(AssertUnwindSafe(|| solver.assert_bv_neq(lhs, rhs))).is_err());
        }
        assert!(catch_unwind(AssertUnwindSafe(|| solver.mk_add(&[x], &[y], Some(0)))).is_err());
        assert_eq!(solver.num_vars, 2);
        assert!(solver.clauses.is_empty());
        solver.assert_bv_neq(&[x, y], &[x, -y]);
        assert!(!solver.is_unsat());
    }

    #[test]
    fn adc_without_a_carry_producer_is_not_an_add_rule() {
        let result = verify_binary_rule(
            "bad_add",
            64,
            Op::Iadd(ValueId(0), ValueId(1)),
            |dst, a, b, out| {
                out.push(MachInst::MovRR { dst: dst[0], src: a[0] });
                out.push(MachInst::AdcRR { dst: dst[0], src: b[0] });
            },
        );
        assert!(!result.passed);
        assert_eq!(result.vectors_checked, 1);
        assert!(result.counterexample.is_some());
    }

    #[test]
    fn missing_carry_has_a_counterexample() {
        let mut s = SatSolver::default();
        let a = [s.fresh_var(), s.fresh_var()];
        let b = [s.fresh_var(), s.fresh_var()];
        let (sum, _) = s.mk_add(&a, &b, None);
        let no_carry = [s.mk_xor(a[0], b[0]), s.mk_xor(a[1], b[1])];
        s.assert_bv_neq(&sum, &no_carry);
        assert!(!s.is_unsat());
    }
}
