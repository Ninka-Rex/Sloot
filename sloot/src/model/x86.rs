//! Approximate x86/x64 instruction-boundary tracker for modelling contexts (not a disassembler: a wrong parse only
//! costs compression, never correctness). Fed one byte at a time; exposes what the *next* byte is expected to be.

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum St {
    #[default]
    Start, // prefix or opcode
    Op2,   // after 0F
    Op3,   // after 0F 38 / 0F 3A
    ModRm,
    Sib,
    Disp,
    Imm,
}

#[derive(Default, Clone)]
pub struct X86 {
    pub st: St,
    pub op: u32,      // current opcode (0F xx -> 0x100 | xx, 0F 38/3A xx -> 0x200/0x300 | xx)
    pub prev_op: u32, // opcode of the previous instruction
    pub prev2_op: u32,
    pub prev3_op: u32,
    pub zmask: u32, // bit k set = byte k+1 back was zero (last 16 bytes)
    pub opnd: u32,  // bytes of the current displacement / immediate read so far
    pub modrm: u32, // 0x100 | modrm when known in this instruction, else 0
    pub pos: u32,   // bytes into the current instruction
    pub left: u32,  // bytes left in Disp / Imm
    imm: u32,       // immediate size still to come after ModRM/SIB/Disp
    opsize16: bool,
    rexw: bool,
}

fn modrm1(b: u8) -> bool {
    matches!(b, 0x00..=0x03 | 0x08..=0x0B | 0x10..=0x13 | 0x18..=0x1B | 0x20..=0x23 | 0x28..=0x2B | 0x30..=0x33
        | 0x38..=0x3B | 0x62 | 0x63 | 0x69 | 0x6B | 0x80..=0x8F | 0xC0 | 0xC1 | 0xC4..=0xC7 | 0xD0..=0xD3
        | 0xD8..=0xDF | 0xF6 | 0xF7 | 0xFE | 0xFF)
}

impl X86 {
    fn imm1(&self, b: u8) -> u32 {
        let z = if self.opsize16 { 2 } else { 4 };
        match b {
            0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0x6A | 0x6B | 0x70..=0x7F | 0x80 | 0x82 | 0x83
            | 0xA8 | 0xB0..=0xB7 | 0xC0 | 0xC1 | 0xC6 | 0xCD | 0xD4 | 0xD5 | 0xE0..=0xE7 | 0xEB => 1,
            0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0x68 | 0x69 | 0x81 | 0xA9 | 0xC7 => z,
            0xB8..=0xBF => if self.rexw { 8 } else { z },
            0xE8 | 0xE9 => 4,
            0xC2 | 0xCA => 2,
            0xC8 => 3,
            0x9A | 0xEA => 6,
            0xA0..=0xA3 => 8,
            _ => 0,
        }
    }

    fn begin_operands(&mut self, has_modrm: bool, imm: u32) {
        self.imm = imm;
        if has_modrm {
            self.st = St::ModRm;
        } else {
            self.after_disp();
        }
    }

    fn after_disp(&mut self) {
        if self.imm > 0 {
            self.left = self.imm;
            self.imm = 0;
            self.st = St::Imm;
        } else {
            self.end();
        }
    }

    fn end(&mut self) {
        self.prev3_op = self.prev2_op;
        self.prev2_op = self.prev_op;
        self.prev_op = self.op;
        self.st = St::Start;
        self.pos = 0;
        self.modrm = 0;
        self.opsize16 = false;
        self.rexw = false;
    }

    pub fn update(&mut self, b: u8, x64: bool) {
        self.pos += 1;
        self.zmask = (self.zmask << 1 | (b == 0) as u32) & 0xffff;
        if matches!(self.st, St::Disp | St::Imm) {
            self.opnd = self.opnd << 8 | b as u32;
        } else {
            self.opnd = 0;
        }
        match self.st {
            St::Start => match b {
                0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x67 | 0xF0 | 0xF2 | 0xF3 => {}
                0x66 => self.opsize16 = true,
                0x40..=0x4F if x64 => self.rexw = b & 8 != 0,
                0x0F => self.st = St::Op2,
                _ => {
                    self.op = b as u32;
                    let mut imm = self.imm1(b);
                    if (b == 0xF6 || b == 0xF7) && imm == 0 {
                        imm = 0x100 | if b == 0xF6 { 1 } else if self.opsize16 { 2 } else { 4 }; // resolved at ModRM
                    }
                    self.begin_operands(modrm1(b), imm);
                }
            },
            St::Op2 => {
                if b == 0x38 || b == 0x3A {
                    self.op = if b == 0x38 { 0x200 } else { 0x300 };
                    self.st = St::Op3;
                } else {
                    self.op = 0x100 | b as u32;
                    let no_modrm = matches!(b, 0x05..=0x09 | 0x0B | 0x0E | 0x30..=0x37 | 0x77 | 0x80..=0x8F | 0xA0 | 0xA1
                        | 0xA2 | 0xA8 | 0xA9 | 0xAA | 0xC8..=0xCF);
                    let imm = match b {
                        0x80..=0x8F => 4,
                        0x70..=0x73 | 0xA4 | 0xAC | 0xBA | 0xC2 | 0xC4..=0xC6 => 1,
                        _ => 0,
                    };
                    self.begin_operands(!no_modrm, imm);
                }
            }
            St::Op3 => {
                let imm = if self.op == 0x300 { 1 } else { 0 };
                self.op |= b as u32;
                self.begin_operands(true, imm);
            }
            St::ModRm => {
                self.modrm = 0x100 | b as u32;
                let (md, reg, rm) = (b >> 6, (b >> 3) & 7, b & 7);
                if self.imm & 0x100 != 0 {
                    self.imm = if reg <= 1 { self.imm & 0xff } else { 0 }; // F6/F7: only TEST has an immediate
                }
                if md != 3 && rm == 4 {
                    self.st = St::Sib;
                    return;
                }
                let disp = match md {
                    1 => 1,
                    2 => 4,
                    0 if rm == 5 => 4,
                    _ => 0,
                };
                if disp > 0 {
                    self.left = disp;
                    self.st = St::Disp;
                } else {
                    self.after_disp();
                }
            }
            St::Sib => {
                let md = (self.modrm >> 6) & 3;
                let disp = match md {
                    1 => 1,
                    2 => 4,
                    0 if b & 7 == 5 => 4,
                    _ => 0,
                };
                if disp > 0 {
                    self.left = disp;
                    self.st = St::Disp;
                } else {
                    self.after_disp();
                }
            }
            St::Disp => {
                self.left -= 1;
                if self.left == 0 {
                    self.after_disp();
                }
            }
            St::Imm => {
                self.left -= 1;
                if self.left == 0 {
                    self.end();
                }
            }
        }
    }

    pub fn state_id(&self) -> u32 {
        self.st as u32
    }
}

impl crate::cm::snap::Snap for X86 {
    fn snap(&mut self, s: &mut crate::cm::snap::Snapper) {
        let all = [St::Start, St::Op2, St::Op3, St::ModRm, St::Sib, St::Disp, St::Imm];
        let mut k = all.iter().position(|&x| x == self.st).unwrap() as u8;
        crate::cm::snap::Snap::snap(&mut k, s);
        self.st = all[(k as usize).min(6)];
        crate::snap_fields!(self, s, op, prev_op, prev2_op, prev3_op, zmask, opnd, modrm, pos, left, imm, opsize16, rexw);
    }
}
