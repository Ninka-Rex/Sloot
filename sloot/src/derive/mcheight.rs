//! Minecraft chunks before 1.2 (`.mcr` worlds, after the unwrapper inflated them): the height map.
//!
//! A chunk stores its 16 x 16 x 128 blocks (`Blocks`, index `(x * 16 + z) * 128 + y`) and a `HeightMap` of 256
//! bytes (index `z * 16 + x`): for every column, the height above the highest block that stops light. That is a
//! function of the blocks. Which block ids let light through was read off real worlds (no id was seen on both
//! sides); an id missing from the list only costs the columns it tops.
//!
//! Chunks are looked for anywhere in the data: after unwrapping, the chunks of a region file sit one after another.

use super::Fields;

/// Block ids that do not stop light (air, saplings, glass, rails, plants, torches, fire, redstone parts, signs,
/// doors, ladders, levers, plates, buttons, snow cover, cactus, reeds, fences, portal, cake, repeaters, trapdoor).
const CLEAR: [u8; 39] = [0, 6, 20, 27, 28, 30, 31, 32, 37, 38, 39, 40, 50, 51, 52, 55, 59, 63, 64, 65, 66, 68, 69, 70, 71, 72, 75, 76, 77, 78, 81, 83, 85, 90, 92, 93, 94, 96, 101];

pub fn run(f: &mut Fields) -> Option<()> {
    const BLOCKS: &[u8] = b"\x07\x00\x06Blocks\x00\x00\x80\x00";
    const HEIGHT: &[u8] = b"\x07\x00\x09HeightMap\x00\x00\x01\x00";
    let n = f.len();
    let mut clear = [false; 256];
    for id in CLEAR {
        clear[id as usize] = true;
    }
    let mut found = false;
    let mut p = 0;
    while p + BLOCKS.len() + 32768 <= n {
        let (b, h) = {
            let d = f.data();
            let Some(k) = memchr::memmem::find(&d[p..], BLOCKS) else { break };
            let b = p + k + BLOCKS.len();
            if b + 32768 > n {
                break;
            }
            // the height map of the same chunk: within the chunk's other arrays
            let lim = (b + 32768 + 70_000).min(n);
            match memchr::memmem::find(&d[b + 32768..lim], HEIGHT) {
                Some(j) if b + 32768 + j + HEIGHT.len() + 256 <= n => (b, b + 32768 + j + HEIGHT.len()),
                _ => {
                    p = b;
                    continue;
                }
            }
        };
        let mut pred = [0u8; 256];
        {
            let d = f.data();
            for x in 0..16 {
                for z in 0..16 {
                    let col = &d[b + (x * 16 + z) * 128..b + (x * 16 + z) * 128 + 128];
                    pred[z * 16 + x] = col.iter().rposition(|&id| !clear[id as usize]).map(|y| y + 1).unwrap_or(0) as u8;
                }
            }
        }
        // per row of 16: a chunk whose top is all ordinary blocks costs 16 flags in one run
        for (r, row) in pred.chunks_exact(16).enumerate() {
            f.same(h + 16 * r, row);
        }
        found = true;
        p = h + 256;
    }
    found.then_some(())
}
