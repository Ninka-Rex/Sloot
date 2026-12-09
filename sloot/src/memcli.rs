//! `sloot mem`: the memory estimate shown in the New archive window.

use crate::{archive, fast, knobs};

/// `sloot mem <profile>`: the most memory a run takes with this profile and the knobs of SLOOT_KNOBS (table size,
/// block size, threads, memory limit) on the cores it may use (SLOOT_CORES), from those alone: no file is looked at.
/// - This run: one coder per core sloot codes on at once, each with its model at full size and the block it holds,
///   within the memory sloot allows itself (`memory_limit`, and its share of this machine).
/// - Least: one coder on one thread, what unpacking needs on any machine.
///
/// Prints a line for people and one for programs: `mem run <bytes> runun <bytes> pack <bytes> unpack <bytes>
/// cores <n>` (run / runun: this run packing / unpacking; pack / unpack: one thread).
pub fn run(profile: &str) -> Result<(), String> {
    knobs::set_named(profile, &knobs::env())?;
    let s = knobs::cfg();
    let cores = if s.light_coders() { archive::light_jobs() } else { knobs::threads().max(1) } as u64;
    // (the fast engine's coders keep to their own budget; LZ blocks and the main model's to the memory pool's)
    let budget = if s.fast > 0 { archive::light_budget() } else { archive::mem_budget() };
    // big text under high: a staggered fork, several copies of one model at once (`fast::stag_mem`, sized for this
    // machine); the most it takes over the lengths it codes (from 24 MB, below the BWT's)
    let mut fork = 0;
    if s.fast == 2 {
        let top = if s.bwt_from_kb > 0 { (s.bwt_from_kb << 10) - 1 } else { 1 << 30 };
        let mut len = 32usize << 20;
        while len <= top.min(s.block_mb.max(1) << 20) {
            let n = fast::stag_members(len);
            if n >= 2 {
                fork = fork.max(fast::stag_mem(len, n) + len as u64);
            }
            len *= 2;
        }
    }
    let e = Estimate::of(s, cores, budget, fork);
    let gb = |b: u64| b as f64 / (1u64 << 30) as f64;
    println!(
        "{profile}: up to {:.1} GB to pack and {:.1} GB to unpack on {cores} {}, at least {:.1} GB on one thread",
        gb(e.run),
        gb(e.run_unpack),
        if cores == 1 { "thread" } else { "threads" },
        gb(e.pack.max(e.unpack)),
    );
    println!("mem run {} runun {} pack {} unpack {} cores {cores}", e.run, e.run_unpack, e.pack, e.unpack);
    Ok(())
}

/// The most memory of a run with settings `s` (profile, table size, block size) on `cores` coders at once, within
/// `budget` (what sloot lets its coders fill side by side; one coder always runs), with `fork` the most a coder that
/// runs beside them once at a time may take (the big-text fork).
#[derive(Debug)]
struct Estimate {
    /// one coder on one thread
    pack: u64,
    unpack: u64,
    /// this run
    run: u64,
    run_unpack: u64,
}

/// What the archive holds besides the coders: its index, chunk table and buffers.
const BASE: u64 = archive::BASE_MEM;

impl Estimate {
    fn of(s: &knobs::Settings, cores: u64, budget: u64, fork: u64) -> Estimate {
        // (one coder: its model and the block it holds; a coder that runs once at a time beside them, the BWT)
        let (coder, once) = if let Some(l) = s.lz {
            // LZ profiles: a block of `block_mb` held, and what it takes to code it (`archive::lz_block_mem`: its
            // output, the far-match table with `long_range`, its pieces' coders)
            let block = (s.block_mb as u64) << 20;
            let far = if l.long_range { crate::lz::far_mem(block as usize) } else { 0 };
            // (as `archive::lz_block_mem`, for these settings)
            (block + 2 * block + far + (256 << 20), 0)
        } else if s.fast > 0 {
            // the fast engine: a block's stream is cut into a piece per core (at least 16 MB; 24 MB and less stays
            // whole, `container::encode_stream_h`), tables at their largest (`fast::tbits_stream`, with the helper
            // under high); text from `bwt_from_kb` up may go to the BWT: 6 bytes a byte of its block, and the block
            let block = (s.block_mb as u64) << 20;
            let stream = block.div_ceil(cores).max(24 << 20).min(block.max(24 << 20)) as usize;
            // (the table as a stream that fills it gets it: a big file's pieces do)
            let model = fast::model_mem_for(s, s.fast, fast::tbits_stream_for(s, s.fast, 1 << 30, None), stream);
            let blk = (crate::bwt::block_mb_of(s) as u64) << 20;
            (model + stream as u64, if s.bwt_from_kb > 0 { 7 * blk + (1 << 20) } else { 0 })
        } else {
            // the main model: tables at their largest (`tables`), for the block that fills them
            // (`archive::block_mem`: 2^(bits - 1) bytes; a longer block adds ~8 bytes a byte)
            let block = (1u64 << (s.model_table_bits() - 1)).max((s.block_mb as u64) << 20);
            (archive::block_mem_for(s, block) + block, 0)
        };
        let once = once.max(fork);
        let one = coder.max(once);
        // every core: a coder on each, one of them the BWT when it is bigger; no more than the budget holds
        let all = (coder * cores + once.saturating_sub(coder)).min(budget.max(one));
        let pack = one + BASE;
        let run = all + BASE;
        Estimate { pack, unpack: pack, run, run_unpack: run }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_coder_per_core_within_the_budget() {
        for p in ["fastest", "fast", "normal", "medium", "high", "ultra"] {
            let s = knobs::Settings::profile(knobs::index(p).unwrap());
            let one = Estimate::of(&s, 1, u64::MAX, 0);
            let eight = Estimate::of(&s, 8, u64::MAX, 0);
            assert_eq!(one.run, one.pack, "{p}");
            assert!(eight.run > one.run, "{p}");
            // a budget below one coder still lets that one run
            assert_eq!(Estimate::of(&s, 8, 1, 0).run, one.pack, "{p}");
        }
        // bigger tables, more memory
        let mut u = knobs::Settings::profile(knobs::index("ultra").unwrap());
        u.tables_mb = 512;
        let small = Estimate::of(&u, 1, u64::MAX, 0).pack;
        u.tables_mb = 4096;
        assert!(Estimate::of(&u, 1, u64::MAX, 0).pack > small);
    }

    #[test]
    fn memory_limit_auto_fits_all_profiles_even_with_huge_solid() {
        for p in ["fastest", "fast", "normal", "medium", "high", "ultra"] {
            for limit_mb in [1024usize, 2048, 4096] {
                let c = knobs::config(knobs::index(p).unwrap(), &format!("memory_limit={limit_mb},solid=16384")).unwrap();
                let cap = archive::mem_cap_for(limit_mb);
                let e = Estimate::of(&c.s, 20, cap, 0);
                let limit_bytes = (limit_mb as u64) << 20;
                assert!(e.pack <= limit_bytes, "{p} limit={limit_mb}MB pack={} > {limit_bytes}", e.pack);
                assert!(e.run <= limit_bytes, "{p} limit={limit_mb}MB run={} > {limit_bytes}", e.run);
            }
        }
    }
}
