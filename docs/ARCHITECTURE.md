# sloot: how it works

The design of the compressor. Change it in the same commit as a design change. Where each part lives is in
[`sloot/README.md`](../sloot/README.md).

Format numbers: archive `BUILD_REV` 107 · CM model `MODEL_REV` 34 · deflate layer 3 · fast engine 15 · LZ 2 ·
PPMd 2 · BWT 1 · sample coder 2 · bilevel coder 4.

## 1. Pipeline

sloot first drops what it can recreate, then undoes the packing other programs did, and finally predicts every
remaining bit as well as it can. The better the prediction, the fewer bits need writing.

```mermaid
flowchart TB
    IN(["your files and folders"]) --> S1["<b>1. Keep repeats once</b><br/>same file, same picture in two documents,<br/>git index rebuilt from its pack"]
    S1 --> S2["<b>2. Blank what can be recalculated</b><br/>checksums, sizes, offsets<br/>(programs, PDF, fonts, disc images ...)"]
    S2 --> D{"<b>3. Packed<br/>inside?</b>"}
    D --> U1["<b>zip, Office, PNG, PDF,<br/>gzip, bzip2, LZ4 ...</b><br/>unpack + a recipe that<br/>repacks it bit for bit"]
    D --> U2["<b>JPEG, MP3</b><br/>undo the last coding step"]
    D --> U3["<b>programs, audio,<br/>databases, text</b><br/>rearrange so that<br/>patterns line up"]
    U1 -. "look inside again" .-> D
    U1 & U2 & U3 --> S3["<b>4. Streams by kind</b><br/>every transform is undone and compared:<br/>not identical = not used"]
    S3 --> P{"<b>5. Profile</b>"}
    P --> E1["<b>fastest</b><br/>PPMd, brotli, LZMA2, samples"]
    P --> E2["<b>fast, normal</b><br/>LZ, PPMd or BWT"]
    P --> E3["<b>medium, high</b><br/>light context mixing"]
    P --> E4["<b>ultra</b><br/>full context mixing"]
    E1 & E2 & E3 & E4 --> OUT([".sloot archive<br/>+ optional password, repair data"])
```

**Example.** A `.docx` report is really a zip file. sloot unzips it and keeps a short recipe of how the zip packer
made its choices. Inside are XML text and PNG pictures; each PNG is zlib-packed pixels, so those are unpacked too.
Text and pixels each get a model that knows that kind of data. Unpacking runs backwards: decode, repack the PNGs,
rezip, and the file is identical to the byte.

### Profiles and engines

| Profile | What codes the data |
|---|---|
| fastest | PPMd for text, brotli for the rest of what is not binary, LZMA2 for binary data, the sample coder for pixels and audio, in pieces on every core. Containers are unpacked, except LZMA, bzip2 and FLAC (slow to rebuild for little gain), and JPEG / MP3 stay as they are |
| fast | LZ, PPMd or BWT, chosen per stream from samples. No JPEG or MP3 recompression |
| normal | the same, with JPEG and MP3 recompression |
| medium | `cm-light` (`fast/`, level 1); BWT for big text |
| high (default) | `cm-medium` (`fast/`, level 2: all contexts, a second word model, big text on several cores) |
| ultra | `cm-full` (`model/`, `cm/`) |

What each profile does is written out in `Settings::profile` (`knobs.rs`). A user can change a few things with knobs
(`SLOOT_KNOBS`): `tables` (largest model table, MB), `split`, `pieces`, `mixer_layer`, `ppm_mixer`, `jpeg`, `mp3`,
`dictionary`, `unpack`, `memory_limit`, which are kept in the archive; and `solid`, `threads`, `memory`, which only
affect the run.

## 2. Streams (`sloot/src/container/`)

Data to be compressed becomes a *stream*: a method number, a parameter blob, the raw length, a CRC-32 and the
payload. Methods nest, and a decoder refuses numbers and revisions it does not know.

| Method | Meaning |
|---|---|
| 0 | stored |
| 1 | main context-mixing model |
| 2 | transform layer: the parts found inside, each its own stream, plus rebuild information |
| 3 | fast engine |
| 4 | split into pieces |
| 5, 6 | LZ; LZ pieces sharing a long-range index |
| 7 | PPMd |
| 8 | derived fields blanked |
| 9 | repeated image rows removed |
| 10 | BWT |
| 11 | main model, gang |
| 12, 13 | brotli, LZMA2 |
| 16 | fast engine, forked over several cores |
| 17 | sample coder (pixels and audio, `fastest`) |

Hostile input: an archive or a file to pack may be made to blow up. Packing leaves a stream packed when it would
expand more than 256 times (`deflate::MAX_RATIO`, also bzip2 and LZMA), and the format scan stops opening streams once
what it holds passes 16 times the input (`precomp::scan_cap`). Unpacking limits nesting (32), checks sizes against the
data they claim to come from, reserves memory without aborting, and stops a range decoder that reads more than 16
bytes past its data (`Decoder::overrun`); the stream checksum refuses what is left.

Before coding a stream, in this order: derived fields are blanked; repeated image rows are dropped; the format
scan runs (nesting at most 3 deep); long runs that look random are stored or coded lightly. One-file archives
(`sloot c`) hold one such stream set.

## Folder archives (`sloot/src/archive/`)

`sloot a / x / l / t / rm / compact / comment / repair / rr / encrypt / decrypt` (`sloot help archive`). One-file
archives (`c` / `d`) are separate. The byte layout is described at the top of `archive/mod.rs`; code: `mod.rs`
(layout, deduplication, blocks), `unwrap.rs`, `read.rs`, `cli.rs`, `crypt.rs`, `recovery.rs`, `sysmeta.rs`, `fsx.rs`
(links, streams, times), `select.rs` (masks and dates), `volume.rs` (split archives).

```
file   = header (SLR, format number, profile, knobs)  archive  [recovery record]
archive= "SLT" 2 | block records | index | index_pos:u64 index_len:u64 crc32:u32 "SLTE"|"SLTK"
```

- **Paths.** Relative, `/`-separated; folders are entries too, so empty folders come back. Unpacking refuses
  absolute paths, empty parts, `.`, `..` and NUL. On Windows, names it cannot hold are rewritten and clashing ones
  numbered. A name that is not valid text is stored with the bad parts replaced, with a warning.
- **Unwrap, then deduplicate, then compress.** Non-text files go through the format scanner; a file becomes units
  and a recipe, checked by rebuilding it. Streams already rebuilt while they were found are compared by hash
  instead of being deflated again, also in files with derived fields (PNG, PDF, PE), and so are JPEG and MP3 streams
  (rebuilt and compared while they are found). The costliest files are unwrapped first. The zlib parse of a large
  deflate stream (2 M tokens and up) is emulated in pieces on several threads, joined so that the result equals
  the one-thread one (`redeflate::diffs_par`), and a large JPEG's scans are encoded at the same time when it is
  rebuilt (`jpeg::encode_scans`). For a file with derived fields the check keeps only those fields
  (`unwrap::Blank`), not a copy of the file, and reads the file with them laid over it. Units are cut into
  content-defined chunks (8 KB and up) and a repeated chunk becomes a reference. A `.sloot` archive found among
  the files is left as it is, not unpacked again.
- **Progress.** One bar for the whole job: reading, unwrapping and finding duplicates move it first, by their time
  against the time coding is assumed to take (`progress.rs`, `Overall`); coding fills the rest. It never goes back.
  File sizes for batches and progress come from the folder listing (no file is opened for them).
- **Blocks.** Small units share solid blocks (by extension, or by kind of content with `group_by_kind`); larger ones stand
  alone. LZ profiles put whole files together in large blocks. Blocks are independent. Near copies of a text (a
  book as .mobi and as .epub) are found by sketches of their 8-word phrases and share a block, side by side, up to
  64 MB (`near_copies`). Under the main model a group of one kind is otherwise capped so every thread gets a block,
  except a group that repeats itself or is text: it stays whole, up to 64 MB, and the gang codes it on all cores
  (`cross_repeats`; a folder of .NFO files 36 % smaller). Blocks are started by their expected coding time, not their size (scanned pages are slow
  for their size). The layout is read from the index, so it can change without a format change.
- **One index.** Always packed with Brotli, whatever the profile, so listing is quick. A file holds exactly one
  index. Every change writes a complete new file beside the old one and renames it into place, so an interrupted
  change leaves the old archive, and there is no earlier state inside a file. The cost: a change needs free space
  for a copy of the archive.
- **One change at a time.** A command that changes an archive holds a lock (a file under the temporary folder, one
  per archive path; readers are not held up); a second one waits. Before the rename, the archive must still be the
  one that was read, so a change from elsewhere (another user, another machine) is refused instead of lost.
- **Delete.** `rm` takes files out of the index; their data stays until `compact`. `rm --purge` removes it at once.
  `compact` and `rm --purge` recompress blocks that are only partly in use, and check them by decoding.
- **Unpack and test** work in rounds sized by memory: decode the blocks the next files need, write those files,
  drop blocks nothing else uses. Blocks joined by a file that spans them form a group; the slowest groups come
  first (main-model blocks decode up to 100 times slower per byte than LZ), so no slow block straggles at the end,
  and the files of a group stay together, so no block is held long for one late file. A damaged block costs only the files in it: the rest are written, the damaged
  ones are named and nothing is written under their names. A file is written whole or not at all.
- **Metadata.** Times to the nanosecond the system keeps (NTFS: 100 ns; milliseconds before format 94), last access
  times with `--atime`, attributes or mode bits (restored on the same kind of system; never set-user-id or
  set-group-id), a CRC-32 per file, a comment, when the archive was made and last changed. `--acl` stores and
  restores NTFS permissions.
- **Links and streams (format 94).** Symbolic links and junctions are stored as their targets (`--links=follow`
  archives what they lead to); a target below the folders archived is stored as an archive path, so the unpacked
  link leads to the unpacked copy. Unpacking makes links last (no file is written through one) and by default only
  those that lead inside the output folder. A second name of a hard link is a link to the first, with the data as
  well (deduplication makes it free), linked again on unpacking. NTFS file streams (`--streams`) are entries with
  their file's path and the stream's name, written after every file. The archive's own "downloaded" mark is put on
  what is unpacked from it (`--no-mark` leaves it off).
- **Earlier versions** (`a --versions[=N]`): a replaced file that changed stays as `name;N` (1 the oldest), at most
  N of each. `x` writes them only with `--versions` or when one is asked for by name. Readers before format 94 would
  take links, streams and versions for plain files, so they go only into archives made by format 94 or later.
- **Choosing files.** `--exclude` (a path, or a name mask such as `*.tmp`), `--exclude-name` (always a name, with
  or without wildcards: `Thumbs.db`), `--include`, `--newer` / `--older`
  (a date or an age), `--update=newer|fresh|sync` (compared by modification time). Folders with nothing taken in
  them are left out. `x --only` takes masks too. `--move` deletes what was archived once the archive tests whole,
  and only files that are unchanged on disk (size and checksum).
- **Overwriting.** `x` never writes over a file without being told: it asks once (overwrite, skip, if newer, keep
  both), and without a terminal it stops unless `--overwrite` is given.
- **Names and parts.** `{date}`, `{time}`, `{datetime}` in an archive name; `--each` makes one archive per input
  (`report.pdf.sloot`). `l -v` marks each line D (folder), F (file), S (file stream) or V (earlier version), so a
  front end does not guess from the name (on Linux `a:b` and `a;1` are ordinary names). `--volume=<size>` cuts a new archive into `name.partN.sloot` files, each with a 16-byte
  trailer (set id, number, count); reading joins them and checks the set, and a split archive is not changed.
- **Encryption** (`-e`: aes256, chacha, twofish, serpent, camellia, threefish, cascade). Argon2id turns the
  password into keys. Every record is sealed with an authenticated cipher. Each block has a random id inside the
  seal, so blocks cannot change places. With `--show-names`, names, sizes, times, methods and the comment are
  readable without the password; checksums, chunk hashes, permissions and recipes are not. The settings header is
  repeated inside the index and compared. Passwords and keys are wiped from memory after use; copies the system
  keeps of a command line or environment variable are out of reach. 256-bit keys.
- **Recovery record** (`--rr=<percent>`). Reed-Solomon over shards of the file, with a CRC per shard to find damage.
  `sloot repair` fixes the file and keeps the old one. Bytes inserted or missing before the record (up to 1 MB in
  all) are handled when the record still ends the file: each shard is found again by its CRC near its place, and
  only the shards the change falls into are rebuilt. Damage to the record's own header copies is found and rewritten.
- **Batches.** Large inputs are read and compressed in batches, so memory follows the batch size. The next batch is
  read and unwrapped while the ones before it are coded, as far ahead as memory allows (at least two, at most 16
  held), and starts coding as soon as it is ready. A free core goes to the longest waiting block of any batch.
  Unwrapping never waits for the coders' worker slots (`archive::unslotted`), and a coded batch lets go of its
  unwrapped data while it waits to be written in order (exp 331: a Unity project in 256 MB batches went from
  ~1,400 s with stops at 0 B/s to 1,290 s with every core busy).
- **Self-extracting** (`a --sfx`): the program with the archive appended. It cannot be changed afterwards.
- **Limits.** Changing an archive and building a recovery record read the whole archive into memory (a split one is
  joined in memory too). Streams of folders are not stored, nor the streams of an earlier version. Hard links are
  found within one batch.
- **Tests.** `tools/archive_e2e.sh` and `tools/archive_recrypt_e2e.sh`.

## 3. Transforms (`sloot/src/precomp/`)

The scan looks for formats inside any stream. Each hit becomes plain data plus a reconstruction record that starts
with a *kind* number (see each file's header). **Every segment is rebuilt and compared before it is used**, so a
parser mistake costs compression, not data.

| Area | Files |
|---|---|
| Deflate and images | `deflate`, `redeflate`, `png`, `gif`, `psd`, `raster`, `planes`, `jbig2` |
| Sound, video, photos | `jpeg`, `mp3`, `wav`, `flac`, `lms`, `mp4` |
| Other packers and containers | `bz2`, `lz4`, `qtlz4`, `relzma`, `xzenc`, `sevenz`, `zstd`, `tar` |
| Programs and system files | `exe`, `net`, `nls`, `pym`, `bitcode`, `mcbits` |
| Text | `wiki`, `wdict`, `eol`, `utf16`, `b64`, `csvcol`, `pdfpath`, `palmdoc` |
| Databases, model files, fonts | `sqlite`, `hdf5`, `gguf`, `type1` |
| Version control | `gitdelta` |

Whole-file transforms (MediaWiki dump, tar, the word dictionary, .NET tables) run first; the scan of their result
does the rest. `fastest` skips the formats that are slow to rebuild (LZMA, bzip2, FLAC). A `.sloot` file is never opened up.
In a buffer with many `.xz` streams (a squashfs filesystem) the small ones are not judged one at a time (they would
nearly all be refused, after a long trial): `high` takes them all, `medium` those liblzma made (below), `fast` and
`normal` leave them packed, `ultra` still judges them.

`xzenc` is liblzma's LZMA2 encoder (normal mode, presets 4 to 9, with or without the extreme flag) in Rust, byte for
byte: a stream made by it (xz, squashfs) is kept as its plain data and a 4 to 9 byte recipe (`recon` kind 40, version
2: the preset code and the dictionary size). `relzma` tries it first, comparing chunk by chunk, so a stream made by
another encoder is found out within its first chunk; those go on to the token path as before. Tested against the C
library on 1,445 mixed cases and 1,623 real squashfs blocks.

`sevenenc` does the same for 7-Zip's encoders (LZMA and LZMA2, `LzmaEnc.c`, `LzFind.c`, `Lzma2Enc.c`), run on one
thread: the bytes of a `.7z` stream follow from its plain data and a recipe of about ten bytes (`recon` kind 40,
version 3: LZMA or LZMA2, lc/lp/pb, fast or normal mode, tree or hash chain, hash bytes, fast bytes, match cut value,
dictionary, block size, and a flag for the threaded finder). The settings are not in the stream, so `find_recipe` tries the ones people use (7-Zip's levels
and `-mfb`, `-mf`), the likeliest first: the first half of the output for the first 32 KB, then the whole stream. 7-Zip's
own threads give the same bytes, except once the match cut value runs out in the tree: its threaded finder (4 and 5
byte trees) then lists other matches, which the flag models. Not matched: a 3 byte tree with threads and a small cut
value (the stream is then left as it is). Tested against 7-Zip's C code (`tools/sevenenc`) on thousands of mixed cases, and on real archives.

`zstd` is a pure-Rust RFC 8878 Zstandard decoder and bit-exact re-encoder (`recon` kind 43). It unwraps standard
Zstandard frames (and contiguous multi-frame seekable Zstandard files such as Blender `.blend` saves) into their
uncompressed data plus a compact columnar recipe driven by a deterministic `doubleFast` sequence predictor.

`jbig2` decodes the generic regions of JBIG2 pages (scanned books in PDFs: the MQ coder, templates 0 to 3, typical
prediction) to their pixels and re-encodes them, keeping a short tail of the original code when the encoder that made
it ended differently; the pixels go to the bilevel coder. `palmdoc` unpacks the PalmDOC text records of Mobipocket
books and packs them again exactly (the packer Calibre uses).

`gitdelta` splits the deltas of a git pack (an inflated zlib stream that parses exactly as one: two sizes, then copy
and insert instructions that end at its end and add up to the result) into the inserted bytes, which become the
segment's plain data, and the instructions, which go into its recipe (`recon` kind 45, wrapping the zlib one). The
inserted bytes are new code or text; the instructions are numbers, and those of a file's deltas share a stream. A pack
of 29 program builds and their source on high: -6.4 % (exp 332).

Typed parts carry a hint so the right model is picked: image rows, x86 or ARM64 code, JPEG coefficients, MP3
values, audio residuals, scanned pages.

### Derived fields (`sloot/src/derive/`)

Many formats repeat themselves: a checksum of the contents, a table of offsets that follows from where things are.
A *deriver* walks one format and predicts such fields. A field holding exactly the predicted value is zeroed and
comes back on decoding, where the same walk makes the same prediction. The stream keeps its length, so later
stages see the same layout. There is one file per format (PE, ELF, PDF, ZIP/EPUB/DOCX/XLSX, fonts, Ogg containers, packet captures, disc images, FBX,
Minecraft, git and others).

## 4. Engines

### LZ, PPMd, BWT (`lz.rs`, `ppm.rs`, `bwt.rs`)

- **LZ** replaces repeats with "copy from back there". Matches and literals are coded with adaptive binary models
  and a range coder. Pieces of a long stream share a long-range index and decode side by side.
- **PPMd** predicts the next byte from the last few. Used for text where it beats LZ on samples.
- **BWT** sorts text so that bytes with the same surroundings sit together, then codes the result with a small
  context-mixing coder. Used for large text.

### Sample coder (`pix.rs`)

`fastest`, and audio in `fast` (its fast engine has no audio contexts; the sample coder is as small there and
several times quicker, exp 227). Pixels are predicted from their neighbours (the median edge detector of LOCO-I, per channel) and
audio comes as the residuals of the LMS predictor; the errors are coded bit by bit with small adaptive contexts
(local gradient, the errors next to it). In colour images the second channel's prediction is corrected by the
first channel's error, and the third's by the mean of the first two's. Images also have a match model: the last place the previous three pixels
were seen predicts the next pixel, and where that differs from the neighbour prediction one adaptive bit says
whether it is right (text and icons in screenshots repeat). Streams are cut into bands of whole rows or samples,
coded on every core: tens of MB/s a core, against a few for the fast engine, for about the same size on audio and
some 20 % more on flat images. The unwrapping estimate uses the coder without its match model (exp 225: with it,
the estimate unwrapped more for almost nothing, at 2 s of 9 on dev).

### Bilevel coder (`bilevel.rs`)

Black and white pages (from `jbig2`), method `M_BILEVEL`. A pixel is predicted from its neighbourhood: direct tables
for small contexts, checked hash tables (cache lines of 16 entries, fetched two pixels ahead) for contexts of up to
80 pixels, three mixers and two adjustment stages. White runs are coded 32 pixels to a decision. Pages of one file
share a model, in groups of 64.

### Names of the context mixers

`sloot info` and the Method column show the engine as `cm-<weight>-<what it holds>`. There are three weights:

| Name | Engine | Used by |
|---|---|---|
| `cm-light` | fast engine, level 1: orders 2, 3, 4, 6 and a word context | medium; typed data (images, x86, fonts) under the LZ profiles |
| `cm-medium` | fast engine, level 2: adds orders 5 and 8, sparse, word bigram, column and record contexts | high |
| `cm-full` | the main model (`model/`, `cm/`) with its mixer network and secondary estimation | ultra |

What it holds follows the weight: `-text` (also source code), `-image`, `-audio`, `-jpeg`, `-mp3`, `-x86`, `-arm64`,
`-font`, `-numbers`, `-worddict`, `-pdftext`; the full model also has `-code`, `-dotnet` and `-pyc`. No suffix means generic data.
Before 0.1.5 these were `cm-fast-1`, `cm-fast-2` and plain `cm`, and archives made earlier keep the old names in
their index (they are labels only; nothing reads them).

### Fast engine (`sloot/src/fast/`)

A small context-mixing coder: hashed contexts in 16-byte buckets (one bucket serves 4 bits), direct order-1 and
order-2 tables, a match model, one to three mixers and two or three probability adjustment stages blended in the
logistic domain. Levels add contexts. It has special contexts for images, JPEG, MP3 and machine code. In `high`:

- a second, word-centred model runs one bit ahead on its own thread and feeds the final mixer;
- big text is forked: one model codes the start, copies of it carry on with further pieces. The pieces are cut by
  an estimate of their coding time (repeated text is quicker), so they finish together. For very large text the
  copies share a frozen table and write changes to their own overlays, merged in fixed rounds.
- PDF page text has a kind of its own (`-pdftext`): contexts follow the letters inside the strings of `TJ` and `Tj`,
  skipping the spacing numbers, and hex strings are read as glyph numbers (one or two bytes a glyph).

Output is identical for any number of helper threads.

### Main model (`sloot/src/model/`, `sloot/src/cm/`)

Every bit gets its own probability; the loop runs 8 times per byte. A *context* is a key built from what came
before. Looking it up gives a prediction learned from what followed that context earlier, and a *mixer* (a small
neural network) combines all predictions.

```mermaid
flowchart TB
    H["<b>History</b><br/>everything coded so far"] --> C["<b>Contexts</b><br/>keys built from the history"]
    C --> T[("<b>Hash table</b><br/>per context: what followed it before")]
    T --> M["<b>Mixer</b><br/>weighted sum of all predictions,<br/>weights picked by context"]
    O["<b>Other models</b><br/>long matches, word and<br/>kind-specific models"] --> M
    M --> A["<b>SSE</b><br/>calibration tables"]
    A --> AC["<b>Arithmetic coder</b><br/>a sure and correct guess costs<br/>a hundredth of a bit"]
    AC -- "everything learns" --> T
```

The decoder runs the very same loop, which is why every model must be exactly repeatable, and why unpacking takes
about as long as packing here. Separate models handle images, JPEG, MP3, audio, x86 code, .NET and Python
bytecode, numbers, fonts, source code and text.

### The gang: all cores on one stream

Cutting a stream into independent pieces is fast but every piece starts knowing nothing. The gang instead codes
the pieces in lock step on **one shared table**:

```mermaid
flowchart TB
    F["one long stream"] --> H["<b>Head</b>, coded by one core"]
    H --> CL["its trained state is copied to every member"]
    CL --> R["<b>A round</b>: each member codes a little of its piece,<br/>reading the shared table and noting its changes"]
    R --> MG["<b>Merge</b>: the changes go into the table in a fixed order"]
    MG --> R
    MG --> O["one coder output per member"]
```

The merge order never depends on which core finished first, so decoding on any number of cores rebuilds the same
table. Members also search each other's text for matches. Ultra gangs long text and, since 0.1.7, long untyped
binary streams as well (merged in chunks of 1,024 bytes).

## 5. Determinism, threads and memory

- Models use integer or fixed-order floating-point arithmetic. Every SIMD kernel has a plain version with the same
  results (`isa.rs`), so the choice of kernel never changes an archive, and neither do helper threads.
- The number of cores can: LZ profiles cut one piece per thread, and large streams are cut or forked into as many
  parts as the threads need, no shorter than a thread's share of the files being coded at that time (at most 16 MB
  of that share counts, and a main-model piece is at most 32 MB, so a big block is not left on one core; a gang has
  no more members than threads). Archives of the same files may differ a little between machines; any machine can
  unpack them, because the layout is stored.
- `threads=N` keeps the process to N processors (one per physical core first, performance cores first), so work
  started inside other work cannot keep more cores busy than that. Without `threads`, the context-mixing profiles
  run at most one coder per physical core (their models are limited by memory speed, not by the core). High's word helper then gets a thread of its own
  only where the coders leave a processor free; otherwise it runs in line with its coder (same output): a helper
  and a coder spinning on one processor wait for each other.
- Solid blocks are coded side by side, longest first (across the batches being coded too), as far as a memory
  budget allows (about half the machine for the main model, two thirds for the light engines, and never more than
  `memory_limit`). The budgets follow the memory free during the run: what other programs free is used, and what
  they take is given up as work ends.
  Choices inside a block, such as the number of gang members, depend only on a fixed per-machine bound. The files
  are read in batches of at least 256 MB, sized by the memory free, and each batch is cut into blocks (and its long
  streams into pieces) on its own: with more files than one batch, two runs on one machine can lay the archive out
  differently. Both unpack to the same files.
- Large tables use large memory pages where the system allows it (`bigpage.rs`). This changes speed only.
- `sloot mem <profile>` gives the most memory a run with that profile and its knobs takes on the threads it may use,
  and what one thread needs (unpacking on any machine). It looks at no file.

## 6. Changing the format

Archives store the profile and knobs they were made with, and the decoder uses them. Any change to how data is decoded needs
a `BUILD_REV` bump, plus the engine's own revision when its predictions change. This is experimental software: old
formats are dropped, not carried along (`OLDEST_REV`, now 89). One gap inside that range: ultra archives of 0.1.5 and
0.1.6 made with `ppm_mixer=1` used a floating-point PPM input that rev 34 replaced; their text streams are refused
with a message naming 0.1.6 rather than unpacked wrong.
