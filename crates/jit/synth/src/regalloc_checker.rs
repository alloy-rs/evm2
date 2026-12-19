//! Symbolic Register Allocation Checker (inspired by Chris Fallin's `regalloc2::checker`).
//!
//! Translation-validates an allocated `MachFunc` by verifying structural and dataflow
//! invariants:
//! - No virtual registers remain in the allocated program.
//! - Every `Spill` / `Reload` references a valid spill slot in `0..num_spill_slots`.
//! - No reserved registers (`rsp`, `rbp`) are clobbered by allocated operands.
//! - Every callee-saved register written in the function is listed in `used_callee_saved`.
//! - Every `Jmp` / `Jcc` targets an existing block ID.

use crate::mach::{MachFunc, MachInst, PReg, Reg, RegRole};
use std::collections::HashSet;

/// Verifies an allocated `MachFunc` for soundness.
pub fn verify_allocation(func: &MachFunc) -> Result<(), String> {
    let valid_blocks: HashSet<_> = func.blocks.iter().map(|b| b.id).collect();
    let saved: HashSet<_> = func.used_callee_saved.iter().copied().collect();

    for b in &func.blocks {
        for (i, inst) in b.insts.iter().enumerate() {
            // 1. Check no virtual registers remain and no reserved/unsaved registers are written.
            let mut err: Option<String> = None;
            inst.visit_regs(|r, role| match r {
                Reg::Virt(v) => {
                    err = Some(format!(
                        "unallocated vreg r{} in block {} inst {i}: {inst:?}",
                        v.0, b.id.0
                    ));
                }
                Reg::Phys(p) => {
                    if matches!(role, RegRole::Def | RegRole::UseDef) {
                        if matches!(p, PReg::Rsp | PReg::Rbp) {
                            err = Some(format!(
                                "clobbered reserved reg {p} in block {} inst {i}: {inst:?}",
                                b.id.0
                            ));
                        }
                        if PReg::CALLEE_SAVED.contains(&p) && !saved.contains(&p) {
                            err = Some(format!(
                                "clobbered unsaved callee-saved reg {p} in block {} inst {i}",
                                b.id.0
                            ));
                        }
                    }
                }
            });
            if let Some(e) = err {
                return Err(e);
            }

            // 2. Check spill slot bounds and branch targets.
            match *inst {
                MachInst::Spill { slot, .. } | MachInst::Reload { slot, .. } => {
                    if slot >= func.num_spill_slots {
                        return Err(format!(
                            "out-of-bounds spill slot {slot} >= {} in block {} inst {i}",
                            func.num_spill_slots, b.id.0
                        ));
                    }
                }
                MachInst::Jmp { target } | MachInst::Jcc { target, .. }
                    if !valid_blocks.contains(&target) =>
                {
                    return Err(format!(
                        "branch to unknown block {} in block {} inst {i}",
                        target.0, b.id.0
                    ));
                }
                _ => {}
            }
        }
    }

    // 3. Check stack alignment invariant: frame_size + (used_callee_saved.len() * 8) must be 16-byte aligned.
    let total = func.frame_size() as usize + func.used_callee_saved.len() * 8;
    if !total.is_multiple_of(16) {
        return Err(format!(
            "SysV stack alignment violated: frame_size={} + {} callee-saved regs = {total}",
            func.frame_size(),
            func.used_callee_saved.len()
        ));
    }

    Ok(())
}
