//! Binary arithmetic coder, 32-bit carryless (paq-style), 16-bit probabilities.

pub struct Encoder {
    x1: u32,
    x2: u32,
    pub out: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Encoder { x1: 0, x2: u32::MAX, out: Vec::new() }
    }

    /// p1 = P(bit==1) * 65536, in [1, 65535].
    #[inline(always)]
    pub fn encode(&mut self, bit: u32, p1: u32) {
        let xmid = self.x1 + (((self.x2 - self.x1) as u64 * p1 as u64) >> 16) as u32;
        if bit != 0 {
            self.x2 = xmid;
        } else {
            self.x1 = xmid + 1;
        }
        while (self.x1 ^ self.x2) & 0xff00_0000 == 0 {
            self.out.push((self.x2 >> 24) as u8);
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        // Decoder pads with 0xFF, so x1's top byte followed by FFFFFF lies in [x1, x2].
        self.out.push((self.x1 >> 24) as u8);
        self.out
    }
}

pub struct Decoder<'a> {
    x1: u32,
    x2: u32,
    x: u32,
    src: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(src: &'a [u8]) -> Self {
        let mut d = Decoder { x1: 0, x2: u32::MAX, x: 0, src, pos: 0 };
        for _ in 0..4 {
            d.x = (d.x << 8) | d.byte();
        }
        d
    }

    /// Has the decoder read well past its data? An honest stream needs a few bytes of the 0xFF padding (see
    /// `Encoder::finish`), never more, so a stream that goes on is damaged. Its output is wrong then (the stream
    /// checksum says so), and the callers stop work on it instead of decoding endless padding.
    #[inline(always)]
    pub fn overrun(&self) -> bool {
        self.pos > self.src.len() + 16
    }

    #[inline(always)]
    fn byte(&mut self) -> u32 {
        let b = if self.pos < self.src.len() { self.src[self.pos] as u32 } else { 255 };
        self.pos += 1;
        b
    }

    #[inline(always)]
    pub fn decode(&mut self, p1: u32) -> u32 {
        let xmid = self.x1 + (((self.x2 - self.x1) as u64 * p1 as u64) >> 16) as u32;
        let bit = if self.x <= xmid {
            self.x2 = xmid;
            1
        } else {
            self.x1 = xmid + 1;
            0
        };
        while (self.x1 ^ self.x2) & 0xff00_0000 == 0 {
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
            self.x = (self.x << 8) | self.byte();
        }
        bit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An honest stream ends inside the padding allowance; one that is read on and on is flagged.
    #[test]
    fn reading_far_past_the_data_is_noticed() {
        let mut e = Encoder::new();
        let bits: Vec<u32> = (0..5000u32).map(|i| (i * 7 % 3 == 0) as u32).collect();
        for &b in &bits {
            e.encode(b, 20000);
        }
        let out = e.finish();
        let mut d = Decoder::new(&out);
        for &b in &bits {
            assert_eq!(d.decode(20000), b);
        }
        assert!(!d.overrun(), "an honest stream must not look damaged");
        for _ in 0..4000 {
            d.decode(32768);
        }
        assert!(d.overrun());
    }
}
