//! Direct x86-64 machine code emitter (`MachBuffer`-style, zero external dependencies).

use crate::{
    ir::{BlockId, DataId, Module},
    mach::{Cond, MachFunc, MachInst, MemWidth, PReg},
};
use std::collections::HashMap;

/// Emitted machine code buffer ready to be copied into executable memory.
#[derive(Clone, Debug)]
pub struct EmittedCode {
    /// Raw x86-64 machine code + appended `.rodata` constant pool.
    pub bytes: Vec<u8>,
    /// Size of the code section (before `.rodata`).
    pub code_size: usize,
}

/// Emits x86-64 machine code for an allocated `MachFunc`.
pub fn emit_function(module: &Module, func: &MachFunc) -> EmittedCode {
    let mut e = Emitter::new(func);
    e.emit_prologue();

    for (idx, b) in func.blocks.iter().enumerate() {
        e.bind_block(b.id);
        let next_bb = func.blocks.get(idx + 1).map(|nb| nb.id);
        for inst in &b.insts {
            // Elide redundant jump to immediately following block!
            if let MachInst::Jmp { target } = *inst
                && next_bb == Some(target)
            {
                continue;
            }
            e.emit_inst(inst);
        }
    }

    let code_size = e.buf.len();

    // Append read-only constant data blobs referenced by this function.
    let mut data_offsets: HashMap<DataId, usize> = HashMap::new();
    for &(_, data_id) in &e.data_fixups {
        if let std::collections::hash_map::Entry::Vacant(ent) = data_offsets.entry(data_id) {
            let blob = &module.data[data_id.0 as usize];
            let align = (blob.align as usize).max(1);
            while !e.buf.len().is_multiple_of(align) {
                e.buf.push(0);
            }
            let off = e.buf.len();
            e.buf.extend_from_slice(&blob.bytes);
            ent.insert(off);
        }
    }

    // Patch block branch fixups.
    for (patch_off, target) in e.block_fixups {
        let target_off = e.block_offsets[&target];
        let rel = (target_off as isize) - ((patch_off + 4) as isize);
        let rel32 = i32::try_from(rel).expect("branch target out of rel32 range");
        e.buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    // Append 4-byte-aligned RIP-relative jump tables in .rodata and patch their LEA fixups.
    for (lea_patch_off, targets) in e.jump_tables {
        while !e.buf.len().is_multiple_of(4) {
            e.buf.push(0);
        }
        let table_off = e.buf.len();
        let lea_rel = (table_off as isize) - ((lea_patch_off + 4) as isize);
        let lea_rel32 = i32::try_from(lea_rel).expect("jump table out of rel32 range");
        e.buf[lea_patch_off..lea_patch_off + 4].copy_from_slice(&lea_rel32.to_le_bytes());
        for target in targets {
            let target_off = e.block_offsets[&target];
            let rel = (target_off as isize) - (table_off as isize);
            let rel32 = i32::try_from(rel).expect("jump table target out of rel32 range");
            e.buf.extend_from_slice(&rel32.to_le_bytes());
        }
    }

    // Patch RIP-relative .rodata fixups.
    for (patch_off, data_id) in e.data_fixups {
        let target_off = data_offsets[&data_id];
        let rel = (target_off as isize) - ((patch_off + 4) as isize);
        let rel32 = i32::try_from(rel).expect("data blob out of rel32 range");
        e.buf[patch_off..patch_off + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    EmittedCode { bytes: e.buf, code_size }
}

struct Emitter<'a> {
    func: &'a MachFunc,
    buf: Vec<u8>,
    block_offsets: HashMap<BlockId, usize>,
    block_fixups: Vec<(usize, BlockId)>,
    data_fixups: Vec<(usize, DataId)>,
    jump_tables: Vec<(usize, Vec<BlockId>)>,
}

impl<'a> Emitter<'a> {
    fn new(func: &'a MachFunc) -> Self {
        Self {
            func,
            buf: Vec::with_capacity(func.blocks.len() * 32 + 64),
            block_offsets: HashMap::with_capacity(func.blocks.len()),
            block_fixups: Vec::new(),
            data_fixups: Vec::new(),
            jump_tables: Vec::new(),
        }
    }

    fn bind_block(&mut self, id: BlockId) {
        self.block_offsets.insert(id, self.buf.len());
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

    fn emit_prologue(&mut self) {
        // push rbp; mov rbp, rsp
        self.emit_push(PReg::Rbp);
        self.buf.extend_from_slice(&[0x48, 0x89, 0xe5]);

        // sub rsp, frame_size with 4 KiB stack probes so large frames never skip the guard page.
        let frame = self.func.frame_size();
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

        // push callee-saved regs (below frame so [rbp - off] never overlaps them)
        for &p in &self.func.used_callee_saved {
            self.emit_push(p);
        }
    }

    fn emit_epilogue(&mut self) {
        // pop callee-saved regs in reverse order
        for &p in self.func.used_callee_saved.iter().rev() {
            self.emit_pop(p);
        }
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
        if imm == 0 {
            // xor dst32, dst32 (2-3 bytes, zero-extends to 64!)
            self.rex(false, d, 0, d);
            self.buf.push(0x31);
            self.modrm(3, d, d);
        } else if imm <= u32::MAX as u64 {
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

    fn emit_inst(&mut self, inst: &MachInst) {
        match *inst {
            MachInst::Nop => {}
            MachInst::MovImm64 { dst, imm } => self.emit_mov_imm64(dst.as_phys(), imm),
            MachInst::MovRR { dst, src } => {
                let d = dst.as_phys();
                let s = src.as_phys();
                if d != s {
                    self.emit_alu_rr(0x89, d, s);
                }
            }
            MachInst::Load { dst, base, disp, width } => {
                let d = dst.as_phys().hw_enc();
                let b = base.as_phys();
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
                let s = src.as_phys().hw_enc();
                let b = base.as_phys();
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
                let disp = self.func.spill_offset(slot);
                let d = dst.hw_enc();
                self.rex_always(true, d, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x8b);
                self.emit_mem_disp(d, PReg::Rbp, disp);
            }
            MachInst::Spill { src, slot } => {
                let disp = self.func.spill_offset(slot);
                let s = src.hw_enc();
                self.rex_always(true, s, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x89);
                self.emit_mem_disp(s, PReg::Rbp, disp);
            }
            MachInst::StackSlotAddr { dst, slot } => {
                let disp = self.func.stack_slot_offsets[slot.0 as usize];
                let d = dst.as_phys().hw_enc();
                self.rex_always(true, d, 0, PReg::Rbp.hw_enc());
                self.buf.push(0x8d);
                self.emit_mem_disp(d, PReg::Rbp, disp);
            }
            MachInst::DataAddr { dst, data } => {
                let d = dst.as_phys().hw_enc();
                // lea dst, [rip + disp32]
                self.rex_always(true, d, 0, 0);
                self.buf.push(0x8d);
                self.modrm(0, d, 5);
                let patch = self.buf.len();
                self.buf.extend_from_slice(&0i32.to_le_bytes());
                self.data_fixups.push((patch, data));
            }
            MachInst::Lea { dst, base, disp } => {
                let d = dst.as_phys().hw_enc();
                let b = base.as_phys();
                self.rex_always(true, d, 0, b.hw_enc());
                self.buf.push(0x8d);
                self.emit_mem_disp(d, b, disp);
            }
            MachInst::AddRR { dst, src } => self.emit_alu_rr(0x01, dst.as_phys(), src.as_phys()),
            MachInst::AddRI { dst, imm } => self.emit_alu_ri(0, dst.as_phys(), imm),
            MachInst::AdcRR { dst, src } => self.emit_alu_rr(0x11, dst.as_phys(), src.as_phys()),
            MachInst::AdcRI { dst, imm } => self.emit_alu_ri(2, dst.as_phys(), imm),
            MachInst::SubRR { dst, src } => self.emit_alu_rr(0x29, dst.as_phys(), src.as_phys()),
            MachInst::SubRI { dst, imm } => self.emit_alu_ri(5, dst.as_phys(), imm),
            MachInst::SbbRR { dst, src } => self.emit_alu_rr(0x19, dst.as_phys(), src.as_phys()),
            MachInst::SbbRI { dst, imm } => self.emit_alu_ri(3, dst.as_phys(), imm),
            MachInst::ImulRR { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xaf]);
                self.modrm(3, d, s);
            }
            MachInst::MulR { src } => {
                let s = src.as_phys().hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 4, s);
            }
            MachInst::DivR { src } => {
                let s = src.as_phys().hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 6, s);
            }
            MachInst::IdivR { src } => {
                let s = src.as_phys().hw_enc();
                self.rex_always(true, 0, 0, s);
                self.buf.push(0xf7);
                self.modrm(3, 7, s);
            }
            MachInst::Cqo => {
                self.buf.extend_from_slice(&[0x48, 0x99]);
            }
            MachInst::AndRR { dst, src } => self.emit_alu_rr(0x21, dst.as_phys(), src.as_phys()),
            MachInst::AndRI { dst, imm } => self.emit_alu_ri(4, dst.as_phys(), imm),
            MachInst::OrRR { dst, src } => self.emit_alu_rr(0x09, dst.as_phys(), src.as_phys()),
            MachInst::OrRI { dst, imm } => self.emit_alu_ri(1, dst.as_phys(), imm),
            MachInst::XorRR { dst, src } => self.emit_alu_rr(0x31, dst.as_phys(), src.as_phys()),
            MachInst::XorRI { dst, imm } => self.emit_alu_ri(6, dst.as_phys(), imm),
            MachInst::NotR { dst } => {
                let d = dst.as_phys().hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.push(0xf7);
                self.modrm(3, 2, d);
            }
            MachInst::NegR { dst } => {
                let d = dst.as_phys().hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.push(0xf7);
                self.modrm(3, 3, d);
            }
            MachInst::ShlRI { dst, imm } => self.emit_shift_ri(4, dst.as_phys(), imm),
            MachInst::ShrRI { dst, imm } => self.emit_shift_ri(5, dst.as_phys(), imm),
            MachInst::SarRI { dst, imm } => self.emit_shift_ri(7, dst.as_phys(), imm),
            MachInst::ShlCl { dst } => self.emit_shift_cl(4, dst.as_phys()),
            MachInst::ShrCl { dst } => self.emit_shift_cl(5, dst.as_phys()),
            MachInst::SarCl { dst } => self.emit_shift_cl(7, dst.as_phys()),
            MachInst::ShldRI { dst, src, imm } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xa4]);
                self.modrm(3, s, d);
                self.buf.push(imm & 63);
            }
            MachInst::ShrdRI { dst, src, imm } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xac]);
                self.modrm(3, s, d);
                self.buf.push(imm & 63);
            }
            MachInst::ShldCl { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xa5]);
                self.modrm(3, s, d);
            }
            MachInst::ShrdCl { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, s, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xad]);
                self.modrm(3, s, d);
            }
            MachInst::Bswap64 { dst } => {
                let d = dst.as_phys().hw_enc();
                self.rex_always(true, 0, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xc8 | (d & 7)]);
            }
            MachInst::Bswap32 { dst } => {
                let d = dst.as_phys().hw_enc();
                self.rex(false, 0, 0, d);
                self.buf.extend_from_slice(&[0x0f, 0xc8 | (d & 7)]);
            }
            MachInst::Popcnt64 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.buf.push(0xf3);
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb8]);
                self.modrm(3, d, s);
            }
            MachInst::Bsr64 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbd]);
                self.modrm(3, d, s);
            }
            MachInst::CmpRR { lhs, rhs } => self.emit_alu_rr(0x39, lhs.as_phys(), rhs.as_phys()),
            MachInst::CmpRI { lhs, imm } => self.emit_alu_ri(7, lhs.as_phys(), imm),
            MachInst::TestRR { lhs, rhs } => self.emit_alu_rr(0x85, lhs.as_phys(), rhs.as_phys()),
            MachInst::Setcc { cond, dst } => {
                let d = dst.as_phys().hw_enc();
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
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0x40 | cond.cc_enc()]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx8 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb6]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx16 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xb7]);
                self.modrm(3, d, s);
            }
            MachInst::Movzx32 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex(false, s, 0, d);
                self.buf.push(0x89);
                self.modrm(3, s, d);
            }
            MachInst::Movsx8 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbe]);
                self.modrm(3, d, s);
            }
            MachInst::Movsx16 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.extend_from_slice(&[0x0f, 0xbf]);
                self.modrm(3, d, s);
            }
            MachInst::Movsx32 { dst, src } => {
                let d = dst.as_phys().hw_enc();
                let s = src.as_phys().hw_enc();
                self.rex_always(true, d, 0, s);
                self.buf.push(0x63);
                self.modrm(3, d, s);
            }
            MachInst::RepMovsb => {
                self.buf.extend_from_slice(&[0xf3, 0xa4]);
            }
            MachInst::CallAbs { addr, .. } => {
                // mov r11, addr; call r11
                self.emit_mov_imm64(PReg::R11, addr as u64);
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
                let p_idx = idx.as_phys();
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
                self.jump_tables.push((lea_patch, targets.clone()));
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
    }
}

#[allow(dead_code)]
const fn _assert_cond_used(_: Cond) {}
