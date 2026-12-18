# sloot: source map

A file goes through three stages:

1. **`precomp/`** finds embedded formats and replaces them with a form that compresses better, plus what is needed
   to rebuild the original. Deflate streams are inflated, JPEG and MP3 are Huffman-decoded, x86 addresses are made
   absolute, and so on. Each piece is rebuilt and compared before it is used.
2. **`container/`** groups the results into streams and picks a method for each.
3. An engine codes each stream: `lz.rs`, `ppm.rs`, `bwt.rs`, `fast/` or `model/`, depending on the profile.

More on the design: [../docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

## Using it

```
sloot a [-p profile] [options] <archive.sloot> <files and folders>...   create, or add to, an archive
sloot x | l | t <archive.sloot>                                         unpack, list, test
sloot c [-p profile] <file> <out.sloot>                                 one file, one stream
```

`sloot` alone shows the profiles; `sloot help archive` lists every command and option.

## Files

```
src/
├── main.rs            command line
├── onefile.rs         one-file archives (c, d, info)
├── memcli.rs          the memory estimate (mem)
├── archive/           folder archives
│   ├── mod.rs         the format, index, deduplication across files, blocks, add / remove / compact
│   ├── unwrap.rs      a file to units (format scan) and back (recipes), files derived from other files
│   ├── read.rs        records, footer, index (plain or sealed), unpack and test, safe names on disk
│   ├── cli.rs         the archive commands and their options
│   ├── pool.rs        thread counts, memory budgets, block scheduling
│   ├── crypt.rs       Argon2id and the ciphers, readable or hidden names, speed test
│   ├── fastblock.rs   fast Twofish and Serpent
│   ├── recovery.rs    Reed-Solomon recovery record
│   ├── sysmeta.rs     attributes, NTFS permissions, password prompt
│   ├── fsx.rs         links, hard links, NTFS file streams, exact times
│   ├── select.rs      name masks, dates, the paths x picks
│   ├── unreadable.rs  a file that cannot be read: ask (terminal or app), retry, skip, fail
│   └── volume.rs      split archives (name.partN.sloot)
├── container/         mod.rs picks methods and checks them; decode.rs reverses them
├── lz.rs ppm.rs bwt.rs   engines of the lighter profiles
├── pix.rs             sample coder: pixels and audio under fastest
├── bilevel.rs         black-and-white pages: the JBIG2 regions of scanned PDFs (precomp/jbig2.rs)
├── fast/              the light and medium context mixers (medium, high)
│   ├── mod.rs         stream format and entry points
│   ├── model.rs contexts.rs predict.rs mixer.rs   the model
│   ├── word.rs helper.rs   second text model and the thread it runs on
│   └── fork.rs        one large stream on several cores
├── model/             the full context mixer (ultra): one file per kind of data
├── cm/                parts shared by context mixing: coder, states, mixers, maps, gang coding
├── ppmi.rs            extra inputs from a PPM model (ultra)
├── precomp/           format transforms; mod.rs scans and rebuilds, one file per format
├── derive/            fields that can be recomputed; one file per format, listed in mod.rs
├── knobs.rs           what each profile does, and the knobs that change it
├── header.rs          format number and archive header (shared with the app)
├── localtime.rs       local time: {date} in archive names, dates typed (shared with the app)
├── wild.rs            wildcard matching (shared with the app)
├── isa.rs cpu.rs      choice of SIMD code, core selection and priority
├── alloc.rs bigpage.rs   memory allocation and large pages
└── progress.rs        the live status line
```

## Rules of the code

- **Bit-exact and repeatable.** Models use integer or fixed-order arithmetic, so every x86-64 CPU and any number of
  helper threads give identical archives (`tools/crossbuild.py` checks the builds).
- **Every transform is checked when compressing.** A piece that does not rebuild exactly is left as it was.
- **Format numbers** are bumped when decoding changes: see [../CLAUDE.md](../CLAUDE.md#archive-format).
- **Knobs.** `knob("name", default)` reads a setting; the defaults are the shipped behaviour.

## Building

```
cargo build --release      # target/release
cargo test --release
```

## License

Mozilla Public License 2.0 (`LICENSE` at the repository root).
