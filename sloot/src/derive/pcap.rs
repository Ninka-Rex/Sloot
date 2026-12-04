//! Network captures (classic `.pcap`, Ethernet, IPv4): lengths and checksums.
//!
//! * Record header: the original length equals the captured length (unless the capture was cut short).
//! * IPv4: total length = frame length minus the Ethernet header; header checksum = one's-complement sum of the
//!   header.
//! * UDP: length = IP payload length. TCP / UDP checksum over the pseudo-header and the segment, when the whole
//!   packet was captured and it is not a fragment. (Packets sent by the capturing machine often carry a wrong
//!   checksum - the network card fills it in later; those are kept as they are.)

use super::Fields;

fn sum16(d: &[u8], mut acc: u32) -> u32 {
    let mut c = d.chunks_exact(2);
    for w in &mut c {
        acc += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    if let [b] = c.remainder() {
        acc += (*b as u32) << 8;
    }
    acc
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    !(s as u16)
}

pub fn run(f: &mut Fields) -> Option<()> {
    let n = f.len();
    {
        let d = f.data();
        let magic = u32::from_le_bytes(d.get(..4)?.try_into().ok()?);
        if (magic != 0xA1B2_C3D4 && magic != 0xA1B2_3C4D) || u32::from_le_bytes(d.get(20..24)?.try_into().ok()?) != 1 {
            return None;
        }
    }
    let mut p = 24;
    while p + 16 <= n {
        let incl = u32::from_le_bytes(f.data()[p + 8..p + 12].try_into().ok()?) as usize;
        if incl > 1 << 18 || p + 16 + incl > n {
            break;
        }
        let orig = f.le(p + 12, 4, incl as u64) as usize;
        let q = p + 16;
        p = q + incl;
        // Ethernet II + IPv4
        let ihl = {
            let d = f.data();
            if incl < 34 || d[q + 12] != 8 || d[q + 13] != 0 || d[q + 14] >> 4 != 4 {
                continue;
            }
            (d[q + 14] & 15) as usize * 4
        };
        let ip = q + 14;
        if ihl < 20 || 14 + ihl > incl {
            continue;
        }
        let total = if orig >= 14 && orig - 14 < 65536 { f.be(ip + 2, 2, (orig - 14) as u64) as usize } else { u16::from_be_bytes([f.data()[ip + 2], f.data()[ip + 3]]) as usize };
        let c = {
            let d = f.data();
            fold(sum16(&d[ip..ip + 10], 0) + sum16(&d[ip + 12..ip + ihl], 0))
        };
        f.be(ip + 10, 2, c as u64);
        let (proto, frag) = {
            let d = f.data();
            (d[ip + 9], u16::from_be_bytes([d[ip + 6], d[ip + 7]]) & 0x3FFF)
        };
        if total < ihl || 14 + total > incl || frag != 0 {
            continue;
        }
        let (l4, len) = (ip + ihl, total - ihl);
        // pseudo-header: addresses, protocol, segment length
        let pseudo = |d: &[u8]| sum16(&d[ip + 12..ip + 20], proto as u32 + len as u32);
        match proto {
            6 if len >= 20 => {
                let c = {
                    let d = f.data();
                    fold(sum16(&d[l4..l4 + 16], pseudo(d)) + sum16(&d[l4 + 18..l4 + len], 0))
                };
                f.be(l4 + 16, 2, c as u64);
            }
            17 if len >= 8 => {
                f.be(l4 + 4, 2, len as u64);
                let c = {
                    let d = f.data();
                    fold(sum16(&d[l4..l4 + 6], pseudo(d)) + sum16(&d[l4 + 8..l4 + len], 0))
                };
                f.be(l4 + 6, 2, if c == 0 { 0xFFFF } else { c } as u64);
            }
            _ => {}
        }
    }
    Some(())
}
