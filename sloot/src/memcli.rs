//! `sloot mem`: the memory estimate shown in the New archive window.

use crate::{archive, cpu, fast, knobs};

/// `sloot mem <profile> <file or folder>...`: roughly how much memory packing / unpacking these takes with
/// this profile (and the knobs of SLOOT_KNOBS, as with `a`). The biggest block (a big file, or small
/// files packed together) decides: one stream's model plus its gang members / staggered copies / ensemble helper.
/// Prints a line for people and one for programs:
/// `mem pack <bytes> unpack <bytes> biggest <bytes>`.
pub fn run(profile: &str, paths: &[String]) -> Result<(), String> {
knobs::set_named(profile, &knobs::env())?;
    let s = knobs::cfg();
    let lz = s.lz.is_some();
    // (`--exclude=<path>` among the paths: left out, as with `a`)
    let skip: std::collections::HashSet<std::path::PathBuf> =
        paths.iter().filter_map(|p| p.strip_prefix("--exclude=")).filter_map(|p| std::fs::canonicalize(p).ok()).collect();
    fn walk(p: &std::path::Path, skip: &std::collections::HashSet<std::path::PathBuf>, sizes: &mut Vec<u64>) {
        if skip.contains(p) {
            return;
        }
        if let Ok(m) = std::fs::metadata(p) {
            if m.is_file() {
                sizes.push(m.len());
            } else if m.is_dir() {
                if let Ok(rd) = std::fs::read_dir(p) {
                    for e in rd.flatten() {
                        walk(&e.path(), skip, sizes);
                    }
                }
            }
        }
    }
    let mut sizes = Vec::new();
    for p in paths.iter().filter(|p| !p.starts_with("--exclude=")) {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
        walk(&p, &skip, &mut sizes);
    }
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    let big = sizes.first().copied().unwrap_or(0);
    let tot: u64 = sizes.iter().sum();
    let threads = knobs::threads().max(1) as u64;
    let gb = |b: u64| b as f64 / (1u64 << 30) as f64;
    // one stream's model: (pack, unpack)
    let est = |len: usize| -> (u64, u64) {
        let len = len.max(1);
        if lz {
            // measured on 312 MB (working set and commit): the block, its output and, with PPMd / BWT coding the text
            // (`ppm`), their models and sort arrays
            let per = if s.lz.is_some_and(|l| l.ppm) { 5 } else { 2 };
            let m = per * len as u64 + (256 << 20);
            (m, m)
        } else if s.fast > 0 {
            let lvl = s.fast;
            // (text tables may be bigger, exp 185: the estimate takes the text rule)
            let one = |l: usize| -> u64 { fast::model_mem(lvl, fast::tbits_stream(lvl, l, Some((0, 0x57))), l) };
            let piece = 16usize << 20;
            let m = if lvl == 2 && len > piece + piece / 2 && fast::stag_members(len) >= 2 {
                fast::stag_mem(len, fast::stag_members(len))
            } else if len > piece + piece / 2 {
                let w = cpu::physical().unwrap_or(4).min(len.div_ceil(piece)) as u64;
                w * one(piece)
            } else {
                one(len)
            };
            (m + 2 * len as u64, m + len as u64)
        } else {
            let b = archive::block_mem(len as u64);
            let gang = s.split && threads > 1 && len as u64 > 12 << 20;
            let n = if gang { (s.pieces as u64).min(len as u64 / (256 << 10)).max(1) } else { 1 };
            // a gang: its shared table and members, as many as the encoder fits (exp 184), and the whole file's
            // transform copies (enwik9 under ultra: 8 GB table + 5 x 2.85 GB members, peak 26.6 GB: ~4.4 bytes of
            // buffers per input byte; 6 here)
            let m = if n > 1 {
                let n = archive::gang_members(len as u64, n as usize) as u64;
                (archive::gang_stream_mem(len as u64) - 3 * len as u64) + n * archive::member_mem(len as u64 / n) + 6 * len as u64
            } else {
                b
            };
            (m, m)
        }
    };
    let blocks = block_sizes(&sizes, tot);
    // at least: the biggest block alone (what any machine needs); up to: the biggest blocks coded side by side (one
    // per worker; the main model's are held within sloot's memory budget). Besides the models, the engines other than
    // LZ (whose figure has it) hold the input when packing and a round of decoded data when unpacking.
    let (input, round) = if lz { (0, 0) } else { (tot.min(1536 << 20), tot.min(1 << 30)) };
    let (one_pack, one_unpack) = est(blocks.first().copied().unwrap_or(0) as usize);
    let (min_pack, min_unpack) = (one_pack + input, one_unpack + round);
    let workers = if s.light_coders() { cpu::physical().unwrap_or(4) as usize } else { threads as usize };
    let (mut sp, mut su) = (0u64, 0u64);
    for &l in blocks.iter().take(workers) {
        let (a, b) = est(l as usize);
        sp += a;
        su += b;
    }
    // (sloot holds models back that do not fit its budget: `par_blocks` and the fast engine's coder slots)
    let cap = match (lz, s.fast > 0) {
        (true, _) => u64::MAX,
        (_, true) => archive::light_budget(),
        _ => archive::mem_budget(),
    };
    let (pack, unpack) = ((sp.min(cap.max(one_pack)) + input).max(min_pack), (su.min(cap.max(one_unpack)) + round).max(min_unpack));
    println!("{profile}: at least {:.1} GB to pack and {:.1} GB to unpack (biggest file {:.0} MB), up to about {:.1} / {:.1} GB with {} files of {:.0} MB in all", gb(min_pack), gb(min_unpack), big as f64 / 1e6, gb(pack), gb(unpack), sizes.len(), tot as f64 / 1e6);
    println!("mem pack {min_pack} unpack {min_unpack} biggest {big} peak {pack} peakun {unpack}");
    Ok(())
}

/// About the sizes of the blocks the files end up in, biggest first (the grouping rule of `unwrap.rs`, without the
/// split by kind): files under the threshold share blocks of `block_mb` MB, the others stand alone. `sizes`: biggest first.
fn block_sizes(sizes: &[u64], total: u64) -> Vec<u64> {
let s = knobs::cfg();
    let ablk = (s.block_mb as u64) << 20;
    let by_name = s.lz.is_some_and(|l| l.solid_by_name);
    let small = if !s.solid { 0 } else if by_name { ablk } else { (s.alone_kb as u64) << 10 };
    let mut blocks: Vec<u64> = sizes.iter().copied().filter(|&l| l >= small).collect();
    let mut shared = total - blocks.iter().sum::<u64>();
    // (the main model also keeps shared blocks short enough to leave one for every thread)
    let mut cap = ablk;
    if !s.light_coders() && s.group_by_kind {
        cap = cap.min((shared / knobs::threads().max(1) as u64).max(1 << 20));
    }
    let cap = cap.max(1 << 20);
    while shared > 0 {
        blocks.push(shared.min(cap));
        shared -= shared.min(cap);
    }
    blocks.sort_unstable_by(|a, b| b.cmp(a));
    blocks
}
