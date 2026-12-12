# Working on sloot

**sloot** is a lossless compressor that aims for the smallest archive (Rust, CPU only, Windows and Linux).
**sloot-gui** is its desktop app (egui). Ratio comes first; speed still matters and is measured.

The code is experimental: a change may break old archives when it needs to (see [Archive format](#archive-format)).

## Where things are

The public repository has the two crates, `docs/` and the end-to-end tests. The rest of this table
(`bench/`, the other tools, test data) is in the development repository only.

| Path | What it holds |
|---|---|
| `sloot/` | the compressor. Source map in [`sloot/README.md`](sloot/README.md) |
| `sloot-gui/` | the desktop app. It runs the `sloot` program to do the work |
| `docs/` | project page (`index.html`) and design notes (`ARCHITECTURE.md`) |
| `tools/` | corpus builders, tests and reports. List in [`tools/README.md`](tools/README.md) |
| `bench/` | benchmark harness |
| `corpus/`, `experiments/`, `results/` | test data, notes and measurements. Local only, not in git |

## Build and test

```sh
# compressor
cd sloot
cargo build --release                              # target/release: the build the app uses
CARGO_TARGET_DIR=target-np cargo build --release   # working builds go here
cargo test --release

# app (on Windows it needs the MSVC toolchain)
cd sloot-gui
cargo +1.99.1-x86_64-pc-windows-msvc build --release
cargo +1.99.1-x86_64-pc-windows-msvc test --release

# compile check for Linux, from either folder
cargo +1.99.1-x86_64-pc-windows-msvc check --release --tests --target x86_64-unknown-linux-gnu
```

- `cargo test` does not rebuild the program: build before running it by hand.
- Use only these build folders: `sloot/target`, `sloot/target-np`, `sloot-gui/target`.
- The Linux check compiles only. It does not show that something works on Linux.
- Program size: the published Windows programs are MSVC builds. A local `cargo build` uses the default toolchain
  (stable-gnu here), which makes sloot.exe 0.4 MB larger. Measure size with the MSVC toolchain (exp 248).

End-to-end tests of archives (both must end with `ALL OK`):

```sh
bash tools/archive_e2e.sh <sloot program> <input folder> <second folder> <work folder>
bash tools/archive_recrypt_e2e.sh <sloot program> <work folder>
```

The first input folder needs a `tiny.txt` at its top and at least 1 MB of data.

## Rules

**Results**
- Every result must unpack bit for bit. If a round trip fails, run it once more to rule out a one-off.
  Never report a ratio from a failed run.
- Tune on the `tiny` and `dev` sets only. `corpus/heldout` is for final checks (`--final`), never for tuning.
- No benchmark tricks: no rules written for one test file (enwik8, enwik9), and no English Wikipedia as
  training data. Prefer methods that help files in general.

**Long jobs**
- Ask before a `dev` or `heldout` run, or any other long CPU job.
- One timed benchmark at a time, with `--jobs` 4 or less. Do not restart a stopped job without asking.

**Privacy**
- Do not copy files from personal folders into the corpus, and do not search the disk. Use only the paths given.
- Never send project or personal details to outside services.
- Keep personal details (names, machines, addresses) out of tracked files.

**Git and writing**
- Commit in logical units. Never push.
- Text people see (app, command line) is plain English, with no em dashes and no middle dots.
- `results/report.html` is generated: change it only by running `python tools/report.py`.

## Archive format

- Every archive starts with `SLR` and the format number, `BUILD_REV` in `sloot/src/header.rs` (now 97), the profile
  number and the knobs it was made with. The decoder uses those.
- Bump `BUILD_REV` whenever decoding changes, and say so. `OLDEST_REV` is the oldest format still read.
- Also bump the engine's own number when its predictions change: `MODEL_REV` (`model/mod.rs`), `FAST_REV`
  (`fast/mod.rs`), `LZ_REV` (`lz.rs`), `PPM_REV` (`ppm.rs`).
- Results must be identical on every x86-64 CPU and with any number of helper threads: use integer or fixed-order
  arithmetic, and test each SIMD path against the plain one.
- `header.rs` is shared with the app. Changing what a profile does to decoding, or the order of `PROFILES`, needs
  `BUILD_REV` and `OLDEST_REV` bumps.
- A command that fails must leave the archive as it was.

## Settings and profiles

Profiles: `fastest`, `fast`, `normal`, `medium`, `high` (default), `ultra`. What each one does is written out in
`Settings::profile` (`sloot/src/knobs.rs`).

- A few choices are knobs a user may set: `SLOOT_KNOBS="name=value,..."`. Their names are in `header.rs`
  (`STORED`: kept in the archive; `RUNTIME`: this run only). Unknown names are an error.
- Add a knob only for something that changes the result in a way a user would choose. Anything else is a constant
  next to the code it belongs to, or a field of `Settings`.
- The app shows the knobs in `sloot-gui/src/knob_help.rs`, with each profile's defaults. Keep them in step.
- Adding to an existing archive uses the profile and knobs it was made with.

## Files that cannot be read

`sloot a --unreadable=ask|retry|skip|fail` (`archive/unreadable.rs`): a file locked by another program, without
permission or gone since the listing. `ask` (default) asks at a terminal, or the app through `SLOOT_ASK`, with retry,
skip, retry all, skip all and cancel; with nobody to ask it stops and writes nothing, as it always did. `retry` tries
each file 5 times, 2 s apart, then asks. `skip` leaves files out and lists them (`sloot: left out <file>: <why>`; the
app reads those lines). A skipped file is never deleted by `--move`. The command still exits 0 after skips.

## Names of the context mixers

`sloot info` and the Method column say `cm-light` (fast engine level 1: medium), `cm-medium` (fast engine level 2:
high) or `cm-full` (main model: ultra), then what the stream holds, for example `cm-medium-text`. The names are built in
`container/decode.rs` (`fast_name`, `leaves`) and stored as plain labels in the index; nothing reads them back. Archives made before the rename hold
`cm-fast-1` and the like: `current_name` (same file) shows those in today's names when listing.

## Command line

Archives: `a x l t rm compact comment repair rr encrypt decrypt` (`sloot help archive`).
Single files and information: `c d info mem cpus cryptbench`.

Useful environment variables:

| Variable | Effect |
|---|---|
| `SLOOT_PASSWORD` | the password (the app passes it this way, never as an argument) |
| `SLOOT_CORES=all\|p\|e\|lpe` | which cores to use on hybrid CPUs. Use `p` for timing |
| `SLOOT_PRIORITY=normal\|low\|idle` | process priority |
| `SLOOT_NOAVX2=1` | use the plain code paths |
| `SLOOT_NOLARGE=1`, `SLOOT_LPSTAT=1` | turn large memory pages off, or report on them |
| `SLOOT_STATUS=<file>`, `SLOOT_PROGRESS` | write live progress |
| `SLOOT_CONTROL=<file>` | change priority and cores while it runs (`priority=low`, `cores=p:4`; see `cpu.rs`) |
| `SLOOT_ASK=<file>` | where `a` puts its question about a file it cannot read (the app answers in `<file>.answer`; see `archive/unreadable.rs`) |

## Measuring

```sh
python bench/bench.py run -c sloot -t tiny
python tools/cpumon.py -- <command>      # CPU and memory while it runs
python experiments/247-unwrap-tail/phases.py <sloot> <out.sloot> <log> -- <folder>   # time of each stage before coding
```

Put each experiment in `experiments/NNN-name/` with a `NOTES.md` (idea, change, result, verdict) and one line in
`experiments/LOG.md`.

## Releases

The version is in both `Cargo.toml` files; keep them equal. To release, raise it, push, and run the Release workflow
from the Actions tab: it builds, tags `vX.Y.Z` and publishes (a version with `-beta.N` as a pre-release).
`.\tools\public\export.ps1 <folder>` (PowerShell) copies the committed files that ship into a separate public
repository.
