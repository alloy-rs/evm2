//! Direct x86-64 machine code emitter (`MachBuffer`-style, zero external dependencies).

use crate::{
    ir::{BlockId, DataId, Module},
    mach::{Cond, MachFunc, MachInst, MemWidth, PReg, Reg},
};
use std::collections::{HashMap, hash_map::Entry};

/// Emitted machine code buffer ready to be copied into executable memory.
#[derive(Clone, Debug)]
pub struct EmittedCode {
    /// Raw x86-64 machine code + appended `.rodata` constant pool.
    pub bytes: Vec<u8>,
    /// Size of the code section (before `.rodata`).
    pub code_size: usize,
}

const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;

#[inline]
fn physical(reg: Reg) -> Result<PReg, String> {
    match reg {
        Reg::Phys(p) => Ok(p),
        Reg::Virt(v) => Err(format!("unallocated register r{} at emission", v.0)),
    }
}

fn check_size(offset: usize, size: usize) -> Result<usize, String> {
    offset
        .checked_add(size)
        .filter(|&n| n <= MAX_IMAGE_BYTES)
        .ok_or_else(|| "x86-64 code and data exceed 8 MiB".into())
}

fn rel32(target: usize, base: usize) -> Result<[u8; 4], String> {
    let target = i64::try_from(target).map_err(|_| "invalid relative target")?;
    let base = i64::try_from(base).map_err(|_| "invalid relative base")?;
    let delta = i32::try_from(target - base).map_err(|_| "target out of rel32 range")?;
    Ok(delta.to_le_bytes())
}

fn patch(buf: &mut [u8], pos: usize, target: usize) -> Result<(), String> {
    let end = check_size(pos, 4)?;
    let bytes = buf.get_mut(pos..end).ok_or("invalid fixup offset")?;
    bytes.copy_from_slice(&rel32(target, end)?);
    Ok(())
}

/// Emits x86-64 machine code for an allocated `MachFunc`.
pub fn emit_function(module: &Module, func: &MachFunc) -> Result<EmittedCode, String> {
    let mut e = Emitter::new(func);
    e.emit_prologue(func.frame_size()?);
    let mut table_bytes = 0;
    for (idx, b) in func.blocks.iter().enumerate() {
        if e.block_offsets.insert(b.id, e.buf.len()).is_some() {
            return Err("duplicate block id".into());
        }
        let next_bb = func.blocks.get(idx + 1).map(|nb| nb.id);
        for (i, inst) in b.insts.iter().enumerate() {
            if let MachInst::Jmp { target } = *inst
                && i + 1 == b.insts.len()
                && next_bb == Some(target)
            {
                continue;
            }
            if let MachInst::JumpTable { targets, .. } = inst {
                table_bytes = check_size(
                    table_bytes,
                    targets.len().checked_mul(4).ok_or("table size overflow")?,
                )?;
            }
            e.emit_inst(inst)?;
            check_size(e.buf.len(), table_bytes)?;
        }
    }
    let code_size = e.buf.len();

    let mut data_offsets = HashMap::new();
    for (pos, id) in e.data_fixups {
        let off = match data_offsets.entry(id) {
            Entry::Occupied(ent) => *ent.get(),
            Entry::Vacant(ent) => {
                let blob = module.data.get(id.0 as usize).ok_or("invalid data id")?;
                let align = (blob.align as usize).max(1);
                let off =
                    e.buf.len().checked_next_multiple_of(align).ok_or("data alignment overflow")?;
                check_size(check_size(off, blob.bytes.len())?, table_bytes)?;
                e.buf.resize(off, 0);
                e.buf.extend_from_slice(&blob.bytes);
                ent.insert(off);
                off
            }
        };
        patch(&mut e.buf, pos, off)?;
    }
    let block = |id: BlockId| {
        e.block_offsets.get(&id).copied().ok_or_else(|| format!("unknown block {}", id.0))
    };
    for (pos, target) in e.block_fixups {
        patch(&mut e.buf, pos, block(target)?)?;
    }
    // Table entries are relative to the table base, not the end of each entry.
    for (pos, targets) in e.jump_tables {
        let off = e.buf.len().checked_next_multiple_of(4).ok_or("table alignment overflow")?;
        check_size(off, targets.len().checked_mul(4).ok_or("table size overflow")?)?;
        e.buf.resize(off, 0);
        patch(&mut e.buf, pos, off)?;
        for &target in targets {
            e.buf.extend_from_slice(&rel32(block(target)?, off)?);
        }
    }
    Ok(EmittedCode { bytes: e.buf, code_size })
}

struct Emitter<'a> {
    func: &'a MachFunc,
    buf: Vec<u8>,
    block_offsets: HashMap<BlockId, usize>,
    block_fixups: Vec<(usize, BlockId)>,
    data_fixups: Vec<(usize, DataId)>,
    jump_tables: Vec<(usize, &'a [BlockId])>,
}

impl<'a> Emitter<'a> {
    fn new(func: &'a MachFunc) -> Self {
        Self {
            func,
            buf: Vec::with_capacity(func.blocks.len().min(MAX_IMAGE_BYTES / 32) * 32),
            block_offsets: HashMap::with_capacity(func.blocks.len()),
            block_fixups: Vec::new(),
            data_fixups: Vec::new(),
            jump_tables: Vec::new(),
        }
    }

    #[inline]
    fn rex(&mut self, w: bool, r: u8, x: u8, b: u8) {
        let byte = 0x40
            | ((w as u8) << 3)
            | (((r >> 3) & 1) << 2)
            | (((x >> 3) & 1) << 1)
            | ((b >> 3) & 1);
        if byte != 0x40 {
            self.buf.push(byte);
        }
    }

    #[inline]
    fn rex_always(&mut self, w: bool, r: u8, x: u8, b: u8) {
        let byte = 0x40
            | ((w as u8) << 3)
            | (((r >> 3) & 1) << 2)
            | (((x >> 3) & 1) << 1)
            | ((b >> 3) & 1);
        self.buf.push(byte);
    }

    #[inline]
    fn modrm(&mut self, mode: u8, reg: u8, rm: u8) {
        self.buf.push((mode << 6) | ((reg & 7) << 3) | (rm & 7));
    }

    fn emit_mem_disp(&mut self, reg: u8, base: PReg, disp: i32) {
        let b = base.hw_enc();
        let needs_sib = (b & 7) == 4;
        if disp == 0 && (b & 7) != 5 {
            self.modrm(0, reg, b);
            if needs_sib {
                self.buf.push(0x24);
            }
        } else if let Ok(d8) = i8::try_from(disp) {
            self.modrm(1, reg, b);
            if needs_sib {
                self.buf.push(0x24);
            }
            self.buf.push(d8 as u8);
        } else {
            self.modrm(2, reg, b);
            if needs_sib {
                self.buf.push(0x24);
            }
            self.buf.extend_from_slice(&disp.to_le_bytes());
        }
    }

    fn emit_push(&mut self, p: PReg) {
        let enc = p.hw_enc();
        if enc >= 8 {
            self.buf.push(0x41);
        }
        self.buf.push(0x50 | (enc & 7));
    }

    fn emit_pop(&mut self, p: PReg) {
        let enc = p.hw_enc();
        if enc >= 8 {
            self.buf.push(0x41);
        }
        self.buf.push(0x58 | (enc & 7));
    }

    fn emit_prologue(&mut self, frame: u32) {
        // push rbp; mov rbp, rsp
        self.emit_push(PReg::Rbp);
        self.buf.extend_from_slice(&[0x48, 0x89, 0xe5]);

        // sub rsp, frame_size with 4 KiB stack probes so large frames never skip the guard page.
        if frame >= 4096 {
            self.emit_mov_imm64(PReg::R11, frame as u64);
            let loop_start = self.buf.len();
            self.emit_alu_ri(5, PReg::Rsp, 4096);
            // test qword ptr [rsp], r11
            self.buf.extend_from_slice(&[0x4c, 0x85, 0x1c, 0x24]);
            self.emit_alu_ri(5, PReg::R11, 4096);
            self.emit_alu_ri(7, PReg::R11, 4096);
            let rel = (loop_start as isize) - ((self.buf.len() + 2) as isize);
            self.buf.extend_from_slice(&[0x73, rel as i8 as u8]);
            // sub rsp, r11; test qword ptr [rsp], r11
            self.emit_alu_rr(0x29, PReg::Rsp, PReg::R11);
            self.buf.extend_from_slice(&[0x4c, 0x85, 0x1c, 0x24]);
        } else if frame > 0 {
            self.emit_alu_ri(5, PReg::Rsp, frame as i32);
        }

        // RSP always points to the first outgoing argument. Save registers
        // just above that area, below spill slots and within the probed frame.
        self.emit_saves(0x89);
    }

    fn emit_saves(&mut self, opcode: u8) {
        for (i, p) in self.func.used_callee_saved.iter().enumerate() {
            let disp = self.func.outgoing_bytes as i32 + 8 * i as i32;
            self.rex_always(true, p.hw_enc(), 0, PReg::Rsp.hw_enc());
            self.buf.push(opcode);
            self.emit_mem_disp(p.hw_enc(), PReg::Rsp, disp);
        }
    }

    fn emit_epilogue(&mut self) {
        self.emit_saves(0x8b);
        // mov rsp, rbp; pop rbp; ret
        self.buf.extend_from_slice(&[0x48, 0x89, 0xec]);
        self.emit_pop(PReg::Rbp);
        self.buf.push(0xc3);
    }

    fn emit_alu_rr(&mut self, opcode: u8, dst: PReg, src: PReg) {
        self.rex_always(true, src.hw_enc(), 0, dst.hw_enc());
        self.buf.push(opcode);
        self.modrm(3, src.hw_enc(), dst.hw_enc());
    }

    fn emit_alu_ri(&mut self, ext: u8, dst: PReg, imm: i32) {
        self.rex_always(true, 0, 0, dst.hw_enc());
        if let Ok(imm8) = i8::try_from(imm) {
            self.buf.push(0x83);
            self.modrm(3, ext, dst.hw_enc());
            self.buf.push(imm8 as u8);
        } else {
            self.buf.push(0x81);
            self.modrm(3, ext, dst.hw_enc());
            self.buf.extend_from_slice(&imm.to_le_bytes());
        }
    }

    fn emit_shift_ri(&mut self, ext: u8, dst: PReg, imm: u8) {
        let c = imm & 63;
        if c == 0 {
            return;
        }
        self.rex_always(true, 0, 0, dst.hw_enc());
        if c == 1 {
            self.buf.push(0xd1);
            self.modrm(3, ext, dst.hw_enc());
        } else {
            self.buf.push(0xc1);
            self.modrm(3, ext, dst.hw_enc());
            self.buf.push(c);
        }
    }

    fn emit_shift_cl(&mut self, ext: u8, dst: PReg) {
        self.rex_always(true, 0, 0, dst.hw_enc());
        self.buf.push(0xd3);
        self.modrm(3, ext, dst.hw_enc());
    }

    fn emit_mov_imm64(&mut self, dst: PReg, imm: u64) {
        let d = dst.hw_enc();
        // Zero must preserve RFLAGS too (e.g. between ADD and ADC).
        if imm <= u32::MAX as u64 {
            // mov dst32, imm32 (5-6 bytes, zero-extends to 64!)
            self.rex(false, 0, 0, d);
            self.buf.push(0xb8 | (d & 7));
            self.buf.extend_from_slice(&(imm as u32).to_le_bytes());
        } else if let Ok(s32) = i32::try_from(imm as i64) {
            // mov dst64, sign-extended imm32 (7 bytes)
            self.rex_always(true, 0, 0, d);
            self.buf.push(0xc7);
            self.modrm(3, 0, d);
            self.buf.extend_from_slice(&s32.to_le_bytes());
        } else {
            // movabs dst64, imm64 (10 bytes)
            self.rex_always(true, 0, 0, d);
            self.buf.push(0xb8 | (d & 7));
            self.buf.extend_from_slice(&imm.to_le_bytes());
        }
    }

    fn emit_inst(&mut self, inst: &'a MachInst) -> Result<(), String> {
        match *inst {
            MachInst::Nop => {}
            MachInst::MovImm64 { dst, imm } => self.emit_mov_imm64(physical(dst)?, imm),
            MachInst::MovRR { dst, src } => {
                let d = physical(dst)?;
                let s = physical(src)?;
                if d != s {
                    self.emit_alu_rr(0x89, d, s);
                }
            }
            MachInst::Load { dst, base, disp, width } => {
                let d = physical(dst)?.hw_enc();
                let b = physical(base)?;
                match width {
                    MemWidth::B1 => {
                        // movzx r64, byte ptr [base + disp]
                        self.rex_always(true, d, 0, b.hw_enc());
                        self.buf.extend_from_slice(&[0x0f, 0xb6]);
                        self.emit_mem_disp(d, b, disp);
                    }
                    MemWidth::B2 => {
                        // movzx r64, word ptr [base + disp]
                        self.rex_always(true, d, 0, b.hw_enc());
                        self.buf.extend_from_slice(&[0x0f, 0xb7]);
                        self.emit_mem_disp(d, b, disp);
                    }
                    MemWidth::B4 => {
                        // mov r32, dword ptr [base + disp] (zero-extends to 64!)
                        self.rex(false, d, 0, b.hw_enc());
                        self.buf.push(0x8b);
                        self.emit_mem_disp(d, b, disp);
                    }
                    MemWidth::B8 => {
                        // mov r64, qword ptr [base + disp]
                        self.rex_always(true, d, 0, b.hw_enc());
                        self.buf.push(0x8b);
                        self.emit_mem_disp(d, b, disp);
                    }
                }
            }
            MachInst::Store { src, base, disp, width } => {
                let s = physical(src)?.hw_enc();
                let b = physical(base)?;
                match width {
                    MemWidth::B1 => {
                        if s >= 4 || b.hw_enc() >= 8 {
                            self.rex_always(false, s, 0, b.hw_enc());
                        }
                        self.buf.push(0x88);
                        self.emit_mem_disp(s, b, disp);
                    }
                    MemWidth::B2 => {
                        self.buf.push(0x66);
                        self.rex(false, s, 0, b.hw_enc());
                        self.buf.push(0x89);
                        self.emit_mem_disp(s, b, disp);
                    }
                    MemWidth::B4 => {
                        self.rex(false, s, 0, b.hw_enc());
                        self.buf.push(0x89);
                        self.emit_mem_disp(s, b, disp);
                    }
                    MemWidth::B8 => {
                        self.rex_always(true, s, 0, b.hw_enc());
                        self.buf.push(0x89);
                        self.emit_mem_disp(s, b, disp);
                    }
                }
            }
            MachInst::Reload { dst, slot } => {
                let disp = self.func.spill_offset(slot)?;
                let d = dst.hw_enc();
                self.rex_always(true, d, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x8b);
                self.emit_mem_disp(d, PReg::Rbp, disp);
            }
            MachInst::Spill { src, slot } => {
                let disp = self.func.spill_offset(slot)?;
                let s = src.hw_enc();
                self.rex_always(true, s, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x89);
                self.emit_mem_disp(s, PReg::Rbp, disp);
            }
            MachInst::StackSlotAddr { dst, slot } => {
                let disp = *self
                    .func
                    .stack_slot_offsets
                    .get(slot.0 as usize)
                    .ok_or("invalid stack slot")?;
                let d = physical(dst)?.hw_enc();
                self.rex_always(true, d, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x8d);
                self.emit_mem_disp(d, PReg::Rbp, disp);
            }
            MachInst::DataAddr { dst, data } => {
                let d = physical(dst)?.hw_enc();
                // lea dst, [rip + disp32]
                self.rex_always(true, d, 0, 0);
                self.buf.push(0x8d);
                self.modrm(0, d, 5);
                let patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.data_fixups.push((patch, data));
            }
            MachInst::Lea { dst, base, disp } => {
                let d = physical(dst)?.hw_enc();
                let b = physical(base)?;
                self.rex_always(true, d, 0, b.hw_enc());
                self.buf.push(0x8d);
                self.emit_mem_disp(d, b, disp);
            }
            MachInst::AddRR { dst, src } => self.emit_alu_rr(0x01, physical(dst)?, physical(src)?),
            MachInst::AddRI { dst, imm } => self.emit_alu_ri(0, physical(dst)?, imm),
            MachInst::AdcRR { dst, src } => self.emit_alu_rr(0x11, physical(dst)?, physical(src)?),
            MachInst::AdcRI { dst, imm } => self.emit_alu_ri(2, physical(dst)?, imm),
            MachInst::SubRR { dst, src } => self.emit_alu_rr(0x29, physical(dst)?, physical(src)?),
            MachInst::SubRI { dst, imm } => self.emit_alu_ri(5, physical(dst)?, imm),
            MachInst::SbbRR { dst, src } => self.emit_alu_rr(0x19, physical(dst)?, physical(src)?),
            MachInst::SbbRI { dst, imm } => self.emit_alu_ri(3, physical(dst)?, imm),
            MachInst::ImulRR { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xaf]);
                self.modrm(3, d, s);
            }
            MachInst::MulR { src } => {
                let s = physical(src)?.hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 4, s);
            }
            MachInst::DivR { src } => {
                let s = physical(src)?.hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 6, s);
            }
            MachInst::IdivR { src } => {
                let s = physical(src)?.hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 7, s);
            }
            MachInst::Cqo => {
                self.buf.extend_from_slice(&[0x48, 0x99]);
            }
            MachInst::AndRR { dst, src } => self.emit_alu_rr(0x21, physical(dst)?, physical(src)?),
            MachInst::AndRI { dst, imm } => self.emit_alu_ri(4, physical(dst)?, imm),
            MachInst::OrRR { dst, src } => self.emit_alu_rr(0x09, physical(dst)?, physical(src)?),
            MachInst::OrRI { dst, imm } => self.emit_alu_ri(1, physical(dst)?, imm),
            MachInst::XorRR { dst, src } => self.emit_alu_rr(0x31, physical(dst)?, physical(src)?),
            MachInst::XorRI { dst, imm } => self.emit_alu_ri(6, physical(dst)?, imm),
            MachInst::NotR { dst } => {
                let d = physical(dst)?.hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.push(0xf7);
                self.modrm(3, 2, d);
            }
            MachInst::NegR { dst } => {
                let d = physical(dst)?.hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.push(0xf7);
                self.modrm(3, 3, d);
            }
            MachInst::ShlRI { dst, imm } => self.emit_shift_ri(4, physical(dst)?, imm),
            MachInst::ShrRI { dst, imm } => self.emit_shift_ri(5, physical(dst)?, imm),
            MachInst::SarRI { dst, imm } => self.emit_shift_ri(7, physical(dst)?, imm),
            MachInst::ShlCl { dst } => self.emit_shift_cl(4, physical(dst)?),
            MachInst::ShrCl { dst } => self.emit_shift_cl(5, physical(dst)?),
            MachInst::SarCl { dst } => self.emit_shift_cl(7, physical(dst)?),
            MachInst::ShldRI { dst, src, imm } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xa4]);
                self.modrm(3, s, d);
                self.buf.push(imm & 63);
            }
            MachInst::ShrdRI { dst, src, imm } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xac]);
                self.modrm(3, s, d);
                self.buf.push(imm & 63);
            }
            MachInst::ShldCl { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xa5]);
                self.modrm(3, s, d);
            }
            MachInst::ShrdCl { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xad]);
                self.modrm(3, s, d);
            }
            MachInst::Bswap64 { dst } => {
                let d = physical(dst)?.hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xc8 | (d & 7)]);
            }
            MachInst::Bswap32 { dst } => {
                let d = physical(dst)?.hw_enc();
                self.rex(false, 0, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xc8 | (d & 7)]);
            }
            MachInst::Popcnt64 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.buf.push(0xf3);
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb8]);
                self.modrm(3, d, s);
            }
            MachInst::Bsr64 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbd]);
                self.modrm(3, d, s);
            }
            MachInst::CmpRR { lhs, rhs } => self.emit_alu_rr(0x39, physical(lhs)?, physical(rhs)?),
            MachInst::CmpRI { lhs, imm } => self.emit_alu_ri(7, physical(lhs)?, imm),
            MachInst::TestRR { lhs, rhs } => self.emit_alu_rr(0x85, physical(lhs)?, physical(rhs)?),
            MachInst::Setcc { cond, dst } => {
                let d = physical(dst)?.hw_enc();
                // Always emit REX so sil/dil/spl/bpl/r8b..r15b encode properly!
                self.rex_always(false, 0, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0x90 | cond.cc_enc()]);
                self.modrm(3, 0, d);
                // movzx dst64, dst8
                self.rex_always(true, d, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xb6]);
                self.modrm(3, d, d);
            }
            MachInst::Cmovcc { cond, dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0x40 | cond.cc_enc()]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx8 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb6]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx16 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb7]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx32 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex(false, s, 0, d);
                self.buf.push(0x89);
                self.modrm(3, s, d);
            }
            MachInst::Movsx8 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbe]);
                self.modrm(3, d, s);
            }
            MachInst::Movsx16 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbf]);
                self.modrm(3, d, s);
            }
            MachInst::Movsx32 { dst, src } => {
                let d = physical(dst)?.hw_enc();
                let s = physical(src)?.hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.push(0x63);
                self.modrm(3, d, s);
            }
            MachInst::RepMovsb => {
                self.buf.extend_from_slice(&[0xf3, 0xa4]);
            }
            MachInst::CallAbs { addr, variadic, .. } => {
                // mov r11, addr; call r11
                self.emit_mov_imm64(PReg::R11, addr as u64);
                if variadic {
                    self.emit_mov_imm64(PReg::Rax, 0);
                }
                self.buf.extend_from_slice(&[0x41, 0xff, 0xd3]);
            }
            MachInst::Jmp { target } => {
                self.buf.push(0xe9);
                let patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.block_fixups.push((patch, target));
            }
            MachInst::Jcc { cond, target } => {
                self.buf.extend_from_slice(&[0x0f, 0x80 | cond.cc_enc()]);
                let patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.block_fixups.push((patch, target));
            }
            MachInst::JumpTable { idx, default_bb, ref targets } => {
                let p_idx = physical(idx)?;
                // cmp p_idx, targets.len(); jae default_bb
                self.emit_alu_ri(7, p_idx, targets.len() as i32);
                self.buf.extend_from_slice(&[0x0f, 0x80 | Cond::Ae.cc_enc()]);
                let def_patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.block_fixups.push((def_patch, default_bb));
                // lea r11, [rip + table_rel32]
                self.buf.extend_from_slice(&[0x4c, 0x8d, 0x1d]);
                let lea_patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.jump_tables.push((lea_patch, targets));
                // movsxd tmp, dword ptr [r11 + p_idx*4] (tmp is rax or rcx, distinct from p_idx)
                let tmp = if p_idx != PReg::Rax { PReg::Rax } else { PReg::Rcx };
                let t_enc = tmp.hw_enc();
                let i_enc = p_idx.hw_enc();
                self.rex_always(true, t_enc, i_enc, PReg::R11.hw_enc());
                self.buf.push(0x63);
                self.modrm(0, t_enc, 4);
                // SIB: scale=2 (*4), index=i_enc&7, base=r11&7 (=3)
                self.buf.push((2 << 6) | ((i_enc & 7) << 3) | 3);
                // add r11, tmp; jmp r11
                self.emit_alu_rr(0x01, PReg::R11, tmp);
                self.buf.extend_from_slice(&[0x41, 0xff, 0xe3]);
            }
            MachInst::Ret { .. } => {
                self.emit_epilogue();
            }
            MachInst::Ud2 => {
                self.buf.extend_from_slice(&[0x0f, 0x0b]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mach::MachBlock;

    fn machine(insts: Vec<MachInst>) -> MachFunc {
        MachFunc {
            name: String::new(),
            params: vec![],
            outgoing_bytes: 0,
            num_vregs: 0,
            stack_slot_offsets: vec![],
            ir_stack_bytes: 0,
            num_spill_slots: 0,
            used_callee_saved: vec![],
            blocks: vec![MachBlock {
                id: BlockId(0),
                name: String::new(),
                insts,
                succs: vec![],
                edge_moves: vec![],
            }],
        }
    }

    #[test]
    fn zero_and_variadic_count_use_flag_preserving_mov() {
        let mf = machine(vec![]);
        let mut e = Emitter::new(&mf);
        e.emit_mov_imm64(PReg::R9, 0);
        assert_eq!(e.buf, [0x41, 0xb9, 0, 0, 0, 0]);
        let mf = machine(vec![MachInst::CallAbs {
            addr: 1,
            name: String::new(),
            args: vec![],
            ret: vec![],
            ret_bits: 0,
            variadic: true,
        }]);
        let code = emit_function(&Module::default(), &mf).unwrap();
        assert!(code.bytes.ends_with(&[0xb8, 0, 0, 0, 0, 0x41, 0xff, 0xd3]));
    }

    #[test]
    fn fixups_and_image_size_are_checked() {
        assert!(rel32(i32::MAX as usize + 1, 0).is_err());
        assert!(patch(&mut [0; 4], usize::MAX, 0).is_err());
        let mut module = Module::default();
        let data = module.add_data(vec![1, 2, 3], 16);
        let mut mf = machine(vec![
            MachInst::DataAddr { dst: Reg::Phys(PReg::Rax), data },
            MachInst::JumpTable {
                idx: Reg::Phys(PReg::Rdi),
                default_bb: BlockId(0),
                targets: vec![BlockId(0); 4],
            },
        ]);
        let code = emit_function(&module, &mf).unwrap();
        assert_eq!(code.bytes.len(), code.code_size.next_multiple_of(16) + 4 + 16);
        module.data[0].align = u32::MAX;
        assert!(emit_function(&module, &mf).is_err());
        module.data[0].align = 1;
        module.data[0].bytes.resize(MAX_IMAGE_BYTES, 0);
        assert!(emit_function(&module, &mf).is_err());
        mf.blocks[0].insts.remove(0);
        mf.blocks[0].insts.push(MachInst::Jmp { target: BlockId(99) });
        assert!(emit_function(&module, &mf).is_err());
    }
}
