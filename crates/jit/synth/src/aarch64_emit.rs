//! Little-endian A64 encoder. All patches are relative to the instruction itself, not PC+4.

use crate::{
    aarch64_isle::lower_function,
    aarch64_mach::{
        A64Func,
        A64Inst::{self, *},
        A64Reg::{self, *},
        Reg, Width,
    },
    aarch64_regalloc::allocate_registers,
    ir::{BlockId, DataId, Function, Module},
};
use std::collections::HashMap;

/// A relocatable image; the code prefix is followed by tables and read-only data.
#[derive(Clone, Debug)]
pub struct A64EmittedCode {
    /// Image bytes.
    pub bytes: Vec<u8>,
    /// Length of the executable prefix.
    pub code_size: usize,
}

/// Select, allocate, verify and encode; Darwin selects the Apple integer calling convention.
pub fn compile_aarch64(
    module: &Module,
    func: &Function,
    darwin: bool,
) -> Result<(A64Func, A64EmittedCode), String> {
    let mut machine = lower_function(module, func, darwin)?;
    allocate_registers(&mut machine)?;
    let code = emit_function(module, &machine)?;
    Ok((machine, code))
}

#[derive(Default)]
struct Encoder {
    bytes: Vec<u8>,
    labels: HashMap<BlockId, usize>,
    branches: Vec<(usize, BlockId)>,
    data: Vec<(usize, DataId)>,
    tables: Vec<(usize, Vec<BlockId>)>,
}

fn physical(r: Reg) -> Result<A64Reg, String> {
    match r {
        Reg::P(x) => Ok(x),
        Reg::V(_) => Err("unallocated register".into()),
    }
}

fn x(r: Reg) -> Result<u32, String> {
    match physical(r)? {
        Sp => Err("SP in zero-register operand".into()),
        p => Ok(p.bits()),
    }
}

fn base(r: Reg) -> Result<u32, String> {
    match physical(r)? {
        Xzr => Err("XZR in stack-pointer operand".into()),
        p => Ok(p.bits()),
    }
}

fn rr(op: u32, d: u32, a: u32, b: u32) -> u32 {
    op | d | (a << 5) | (b << 16)
}

fn shift(op: u32, d: u32, a: u32, k: u8) -> Result<u32, String> {
    if k >= 64 {
        return Err("shift out of range".into());
    }
    let (r, s) =
        if op == 0 { ((64 - u32::from(k)) & 63, 63 - u32::from(k)) } else { (u32::from(k), 63) };
    Ok((if op == 2 { 0x93400000 } else { 0xd3400000 }) | (r << 16) | (s << 10) | (a << 5) | d)
}

fn delta(at: usize, to: usize) -> Result<i32, String> {
    i32::try_from(to as i128 - at as i128).map_err(|_| "image displacement out of range".into())
}

impl Encoder {
    fn word(&mut self, v: u32) {
        self.bytes.extend(v.to_le_bytes())
    }

    fn patch(&mut self, at: usize, v: u32) {
        self.bytes[at..at + 4].copy_from_slice(&v.to_le_bytes())
    }

    fn imm(&mut self, d: u32, v: u64) {
        for i in 0..4 {
            let h = (v >> (16 * i)) as u32 & 65535;
            if i == 0 || h != 0 {
                self.word(
                    (if i == 0 { 0xd2800000 } else { 0xf2800000 }) | (i << 21) | (h << 5) | d,
                );
            }
        }
    }

    fn add_imm(&mut self, op: u32, d: u32, a: u32, v: u64) {
        if v < 4096 {
            self.word(op | ((v as u32) << 10) | (a << 5) | d);
        } else {
            let t = if a == 16 { 17 } else { 16 };
            self.imm(t, v);
            // Extended register ADD/SUB admits SP as Rn and as non-flag-setting Rd.
            self.word(rr((op & 0xe0000000) | 0x0b206000, d, a, t));
        }
    }

    fn memory(&mut self, load: bool, r: u32, b: u32, disp: i64, w: Width) -> Result<(), String> {
        let s = w as u32;
        let op = (s << 30) | ((load as u32) << 22) | r;
        if disp >= 0 && disp < (4096 << s) && disp & ((1 << s) - 1) == 0 {
            self.word(0x39000000 | op | (b << 5) | (((disp as u32) >> s) << 10));
        } else if (-256..256).contains(&disp) {
            self.word(0x38000000 | op | (b << 5) | (((disp as u32) & 511) << 12));
        } else {
            let t = [16, 17]
                .into_iter()
                .find(|&t| t != b && (load || t != r))
                .ok_or("no address scratch register")?;
            self.imm(t, disp as u64);
            self.word(rr(0x8b206000, t, b, t));
            self.word(0x39000000 | op | (t << 5));
        }
        Ok(())
    }

    fn popcount(&mut self, d: u32, a: u32) -> Result<(), String> {
        if matches!(d, 16 | 17 | 31) || matches!(a, 16 | 17) {
            return Err("reserved popcount operand".into());
        }
        // Parallel sums of adjacent groups. No flags or SIMD state are clobbered.
        self.word(shift(1, 16, a, 1)?);
        self.imm(17, 0x5555555555555555);
        self.word(rr(0x8a000000, 16, 16, 17));
        self.word(rr(0xcb000000, d, a, 16));
        self.imm(17, 0x3333333333333333);
        self.word(shift(1, 16, d, 2)?);
        self.word(rr(0x8a000000, d, d, 17));
        self.word(rr(0x8a000000, 16, 16, 17));
        self.word(rr(0x8b000000, d, d, 16));
        self.word(shift(1, 16, d, 4)?);
        self.word(rr(0x8b000000, d, d, 16));
        self.imm(17, 0x0f0f0f0f0f0f0f0f);
        self.word(rr(0x8a000000, d, d, 17));
        self.imm(17, 0x0101010101010101);
        self.word(rr(0x9b007c00, d, d, 17));
        self.word(shift(1, d, d, 56)?);
        Ok(())
    }

    fn prologue(&mut self, f: &A64Func) -> Result<(), String> {
        self.word(0xa9bf7bfd);
        self.word(0x910003fd);
        let size = f.frame.size;
        if size >= 4096 {
            self.imm(16, u64::from(size >> 12));
            for w in [0xd14007ff, 0xf90003ff, 0xf1000610, 0x54ffffa1] {
                self.word(w);
            }
        }
        if size % 4096 != 0 {
            self.add_imm(0xd1000000, 31, 31, u64::from(size % 4096));
        }
        if f.frame.align > 16 {
            // Do not leave a probe gap when aligning a nearly page-sized tail downwards.
            if size % 4096 + f.frame.align - 16 >= 4096 {
                self.word(0xf90003ff);
            }
            let k = f.frame.align.trailing_zeros() as u8;
            self.word(0x910003f0);
            self.word(shift(1, 16, 16, k)?);
            self.word(shift(0, 16, 16, k)?);
            self.word(0x9100021f);
        }
        for (i, r) in f.saved.iter().enumerate() {
            self.memory(
                false,
                r.bits(),
                31,
                i64::from(f.frame.save_base) + 8 * i as i64,
                Width::B8,
            )?;
        }
        Ok(())
    }

    fn branch(&mut self, label: BlockId) {
        self.branches.push((self.bytes.len(), label));
        self.word(0x14000000);
    }

    // Four-word PC-relative address sequence. The long form remains position independent
    // even when the image is copied to a non-page-aligned base.
    fn address(&mut self, d: u32) {
        self.word(0x10000000 | d);
        for _ in 0..3 {
            self.word(0xd503201f);
        }
    }

    fn patch_address(&mut self, at: usize, to: usize) -> Result<(), String> {
        let d = u32::from(self.bytes[at] & 31);
        let offset = u32::try_from(to.checked_sub(at).ok_or("backwards pool reference")?)
            .map_err(|_| "constant pool too far")?;
        if offset < 1 << 20 {
            self.patch(at, 0x10000000 | d | ((offset & 3) << 29) | ((offset >> 2) << 5));
        } else {
            let t = if d == 17 { 16 } else { 17 };
            self.patch(at + 4, 0xd2800000 | ((offset & 65535) << 5) | t);
            self.patch(at + 8, 0xf2a00000 | ((offset >> 16) << 5) | t);
            self.patch(at + 12, rr(0x8b000000, d, d, t));
        }
        Ok(())
    }

    fn inst(&mut self, f: &A64Func, i: &A64Inst) -> Result<(), String> {
        match *i {
            AddRR(d, a, b) => self.word(rr(0x8b000000, x(d)?, x(a)?, x(b)?)),
            AddsRR(d, a, b) => self.word(rr(0xab000000, x(d)?, x(a)?, x(b)?)),
            AdcRR(d, a, b) => self.word(rr(0x9a000000, x(d)?, x(a)?, x(b)?)),
            AdcsRR(d, a, b) => self.word(rr(0xba000000, x(d)?, x(a)?, x(b)?)),
            SubRR(d, a, b) => self.word(rr(0xcb000000, x(d)?, x(a)?, x(b)?)),
            SubsRR(d, a, b) => self.word(rr(0xeb000000, x(d)?, x(a)?, x(b)?)),
            SbcRR(d, a, b) => self.word(rr(0xda000000, x(d)?, x(a)?, x(b)?)),
            SbcsRR(d, a, b) => self.word(rr(0xfa000000, x(d)?, x(a)?, x(b)?)),
            MulRR(d, a, b) => self.word(rr(0x9b007c00, x(d)?, x(a)?, x(b)?)),
            UmulhRR(d, a, b) => self.word(rr(0x9bc07c00, x(d)?, x(a)?, x(b)?)),
            UdivRR(d, a, b) => self.word(rr(0x9ac00800, x(d)?, x(a)?, x(b)?)),
            SdivRR(d, a, b) => self.word(rr(0x9ac00c00, x(d)?, x(a)?, x(b)?)),
            AndRR(d, a, b) => self.word(rr(0x8a000000, x(d)?, x(a)?, x(b)?)),
            OrrRR(d, a, b) => self.word(rr(0xaa000000, x(d)?, x(a)?, x(b)?)),
            EorRR(d, a, b) => self.word(rr(0xca000000, x(d)?, x(a)?, x(b)?)),
            LslRR(d, a, b) => self.word(rr(0x9ac02000, x(d)?, x(a)?, x(b)?)),
            LsrRR(d, a, b) => self.word(rr(0x9ac02400, x(d)?, x(a)?, x(b)?)),
            AsrRR(d, a, b) => self.word(rr(0x9ac02800, x(d)?, x(a)?, x(b)?)),
            MovImm64(d, v) => self.imm(x(d)?, v),
            MovRR(d, a) => self.word(rr(0xaa000000, x(d)?, 31, x(a)?)),
            MvnRR(d, a) => self.word(rr(0xaa200000, x(d)?, 31, x(a)?)),
            MsubRRR(d, a, b, c) => self.word(rr(0x9b008000 | (x(c)? << 10), x(d)?, x(a)?, x(b)?)),
            ClzR(d, a) => self.word(0xdac01000 | (x(a)? << 5) | x(d)?),
            Rev64R(d, a) => self.word(0xdac00c00 | (x(a)? << 5) | x(d)?),
            Rev32R(d, a) => self.word(0x5ac00800 | (x(a)? << 5) | x(d)?),
            Popcnt64R(d, a) => self.popcount(x(d)?, x(a)?)?,
            AddRI(d, a, v) => self.add_imm(0x91000000, base(d)?, base(a)?, v),
            SubRI(d, a, v) => self.add_imm(0xd1000000, base(d)?, base(a)?, v),
            AndRI(d, a, v) | OrrRI(d, a, v) | EorRI(d, a, v) => {
                let op = match i {
                    AndRI(..) => 0x8a000000,
                    OrrRI(..) => 0xaa000000,
                    _ => 0xca000000,
                };
                // A single run of ones (not all ones) has a 64-bit logical-immediate
                // encoding. This covers canonicalization and the limb selector bits.
                let len = v.count_ones();
                let zeros = v.trailing_zeros();
                if (1..64).contains(&len) && len + zeros + v.leading_zeros() == 64 && x(d)? != 31 {
                    let rotate = (64 - zeros) & 63;
                    self.word(
                        (op & 0x60000000)
                            | 0x92400000
                            | (rotate << 16)
                            | ((len - 1) << 10)
                            | (x(a)? << 5)
                            | x(d)?,
                    );
                } else {
                    let t = if x(a)? == 16 { 17 } else { 16 };
                    self.imm(t, v);
                    self.word(rr(op, x(d)?, x(a)?, t));
                }
            }
            LslRI(d, a, k) => self.word(shift(0, x(d)?, x(a)?, k)?),
            LsrRI(d, a, k) => self.word(shift(1, x(d)?, x(a)?, k)?),
            AsrRI(d, a, k) => self.word(shift(2, x(d)?, x(a)?, k)?),
            ExtrRRI(d, a, b, k) => {
                if k >= 64 {
                    return Err("extract out of range".into());
                }
                self.word(rr(0x93c00000 | (u32::from(k) << 10), x(d)?, x(a)?, x(b)?));
            }
            CmpRR(a, b) => self.word(rr(0xeb000000, 31, x(a)?, x(b)?)),
            CmpRI(a, v) => self.add_imm(0xf1000000, 31, base(a)?, v),
            TstRR(a, b) => self.word(rr(0xea000000, 31, x(a)?, x(b)?)),
            CselRRR(d, a, b, cc) => {
                self.word(rr(0x9a800000 | ((cc as u32) << 12), x(d)?, x(a)?, x(b)?))
            }
            CsetR(d, cc) => self.word(0x9a9f07e0 | (((cc as u32) ^ 1) << 12) | x(d)?),
            Load(r, b, off, w) | Store(r, b, off, w) => {
                self.memory(matches!(i, Load(..)), x(r)?, base(b)?, off, w)?
            }
            Spill(r, n) | Reload(r, n) => {
                if n >= f.spills {
                    return Err("spill outside frame".into());
                }
                self.memory(
                    matches!(i, Reload(..)),
                    x(r)?,
                    31,
                    i64::from(f.frame.spill_base) + 8 * i64::from(n),
                    Width::B8,
                )?;
            }
            StackSlotAddr(d, id) => self.add_imm(
                0x91000000,
                base(d)?,
                31,
                u64::from(*f.frame.offsets.get(id.0 as usize).ok_or("invalid stack slot")?),
            ),
            DataAddr(d, id) => {
                self.data.push((self.bytes.len(), id));
                self.address(x(d)?);
            }
            Label(l) => {
                if self.labels.insert(l, self.bytes.len()).is_some() {
                    return Err("duplicate label".into());
                }
            }
            B(l) => self.branch(l),
            Bcond(c, l) => {
                // Invert a short condition over a full-range B. This avoids the +-1 MiB limit.
                self.word(0x54000040 | ((c as u32) ^ 1));
                self.branch(l);
            }
            JumpTable(r, ref labels) => {
                if labels.is_empty() || matches!(x(r)?, 16 | 17) {
                    return Err("invalid jump table".into());
                }
                self.tables.push((self.bytes.len(), labels.clone()));
                self.address(16);
                self.word(0xb8a07a11 | (x(r)? << 16));
                self.word(rr(0x8b000000, 16, 16, 17));
                self.word(0xd61f0200);
            }
            CallAbs { addr, .. } => {
                self.imm(16, addr as u64);
                self.word(0xd63f0200);
            }
            Ret(_) => {
                for (i, r) in f.saved.iter().enumerate() {
                    self.memory(
                        true,
                        r.bits(),
                        31,
                        i64::from(f.frame.save_base) + 8 * i as i64,
                        Width::B8,
                    )?;
                }
                self.word(0x910003bf);
                self.word(0xa8c17bfd);
                self.word(0xd65f03c0);
            }
            Brk => self.word(0xd4200000),
            Parallel(_) => return Err("unallocated parallel copy".into()),
        }
        Ok(())
    }

    fn finish(mut self, module: &Module) -> Result<A64EmittedCode, String> {
        let code_size = self.bytes.len();
        for (at, l) in std::mem::take(&mut self.branches) {
            let off = delta(at, *self.labels.get(&l).ok_or("unknown branch label")?)?;
            if !(-(1 << 27)..1 << 27).contains(&off) {
                return Err("branch out of range".into());
            }
            self.patch(at, 0x14000000 | ((off as u32 >> 2) & 0x03ffffff));
        }
        for (at, labels) in std::mem::take(&mut self.tables) {
            let start = self.bytes.len();
            self.patch_address(at, start)?;
            for l in labels {
                self.word(delta(start, *self.labels.get(&l).ok_or("unknown table label")?)? as u32);
            }
        }
        let mut offsets = HashMap::new();
        for (at, id) in std::mem::take(&mut self.data) {
            let blob = module.data.get(id.0 as usize).ok_or("unknown data blob")?;
            let align = blob.align.max(1) as usize;
            if !align.is_power_of_two() || align > 4096 {
                return Err("unsupported data alignment".into());
            }
            let pos = offsets.entry(id).or_insert_with(|| {
                let pos = self.bytes.len().next_multiple_of(align);
                self.bytes.resize(pos, 0);
                self.bytes.extend_from_slice(&blob.bytes);
                pos
            });
            self.patch_address(at, *pos)?;
        }
        Ok(A64EmittedCode { bytes: self.bytes, code_size })
    }
}

/// Encode an allocated machine function, rejecting stale layouts and out-of-range fixups.
pub fn emit_function(module: &Module, func: &A64Func) -> Result<A64EmittedCode, String> {
    if func.layout()? != func.frame {
        return Err("stale AArch64 frame layout".into());
    }
    let mut e = Encoder::default();
    e.prologue(func)?;
    for i in &func.insts {
        e.inst(func, i)?;
    }
    e.finish(module)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aarch64_semantics::{Arm64State, StepResult, decode_a64, step_a64};

    #[test]
    fn llvm_mc_reference_words() {
        let [d, a, b, c] = [X3, X4, X5, X6].map(Reg::P);
        let mut e = Encoder::default();
        let f = A64Func::default();
        // Independent golden words from llvm-mc -triple=aarch64 -show-encoding.
        for (inst, word) in [
            (AddRR(d, a, b), 0x8b050083u32),
            (AddsRR(d, a, b), 0xab050083),
            (AdcRR(d, a, b), 0x9a050083),
            (AdcsRR(d, a, b), 0xba050083),
            (SubRR(d, a, b), 0xcb050083),
            (SubsRR(d, a, b), 0xeb050083),
            (SbcRR(d, a, b), 0xda050083),
            (SbcsRR(d, a, b), 0xfa050083),
            (MulRR(d, a, b), 0x9b057c83),
            (UmulhRR(d, a, b), 0x9bc57c83),
            (MsubRRR(d, a, b, c), 0x9b059883),
            (UdivRR(d, a, b), 0x9ac50883),
            (SdivRR(d, a, b), 0x9ac50c83),
            (Load(d, a, -256, Width::B8), 0xf8500083),
            (Store(d, a, 8190, Width::B2), 0x793ffc83),
        ] {
            e.bytes.clear();
            e.inst(&f, &inst).unwrap();
            assert_eq!(e.bytes, word.to_le_bytes());
            decode_a64(word).unwrap();
        }
    }

    #[test]
    fn full_displacements_and_rejected_overflows() {
        let mut e = Encoder::default();
        let mut s = Arm64State::default();
        s.x[2] = 4096;
        for off in [i64::MIN, -32768, -257, -256, -1, 1, 255, 256, 32760, 32768, i64::MAX] {
            e.bytes.clear();
            s.x[1] = off as u64;
            e.memory(false, 1, 2, off, Width::B8).unwrap();
            e.memory(true, 3, 2, off, Width::B8).unwrap();
            for &chunk in e.bytes.as_chunks::<4>().0 {
                let word = u32::from_le_bytes(chunk);
                assert_eq!(step_a64(word, &mut s), StepResult::Continue);
            }
            assert_eq!(s.load(4096u64.wrapping_add_signed(off), 8), off as u64);
            assert_eq!(s.x[3], off as u64);
        }
        let mut f = A64Func { slots: vec![(65520, 16)], ..A64Func::default() };
        assert_eq!(f.layout().unwrap().size, 65520);
        f.slots.push((1, 1));
        assert!(f.layout().is_err());
        f.spills = u32::MAX;
        assert!(f.layout().is_err());
        assert!(shift(0, 0, 0, 64).is_err());
        let mut branches = Encoder::default();
        branches.branch(BlockId(1));
        branches.labels.insert(BlockId(1), 1 << 27);
        assert!(branches.finish(&Module::default()).is_err());
    }
}
