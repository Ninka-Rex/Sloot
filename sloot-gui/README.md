# sloot-gui

A small desktop front end (Windows and Linux) for testing the `sloot` compressor. It is a separate crate: it does
not link the compressor, it runs the `sloot` command-line program for every action, in a background process with a
progress bar and a Cancel button.

## Build and run

```
cd sloot-gui
cargo build --release
target/release/sloot-gui [archive.sloot]
```

Needs Rust 1.95 or newer (egui 0.37); build with the MSVC toolchain on Windows (`cargo +<msvc-toolchain> build --release`). On Linux the usual eframe system libraries (X11 or
Wayland, OpenGL) are required. The UI uses egui / eframe 0.37 and rfd.

## What it expects

* **The `sloot` program**, found in this order: next to `sloot-gui` (`sloot[.exe]`, else the highest
  `sloot-rev<N>[.exe]`), the path set under Tools > Settings, then `PATH`. A clear message is shown if it is missing.
  An archive made by build N is read with `sloot-rev<N>[.exe]` next to the GUI when that file exists; the build number is read from the archive's first bytes.
* **Archives** end in `.sloot` (the only extension the project uses). Drag and drop one onto the window to open it,
  several to extract each into a folder of its own name; drop other files or folders to start a new archive with
  them.

## What it does

* **File > New archive...** in four tabs. **General**: files and folders (a list on the left), output path, profile (fastest, fast,
  normal, medium, high, ultra), solid block size, optional password and cipher, recovery record, comment, CPU use,
  cores, memory (with an estimate of what packing and unpacking need).
  **Files**: name masks to take or leave out, files changed since a time, links, file streams and access times.
  **Archive**: what to do with an archive that is there (replace, add, update, freshen, sync; keep earlier
  versions), one archive per input, the date in the name, split into parts, the archive file's time, deleting the
  files once archived (after a question, and only when the archive tests OK), and what the computer does when every
  job is done (sleep, hibernate, shut down, after a minute that can be cancelled; also in Tools > Jobs).
  **Advanced**: the knobs. A tab's title counts what was changed on it. Runs `sloot a`; a new archive is written as
  `<name>.sloot.part` and renamed when it succeeds (cancel deletes it; a job that deletes its files keeps an archive
  it wrote). Adding to an archive and split archives are written in place.
* **File > Open...** / drag and drop: lists the archive (`sloot l -v`) one folder at a time; double click a folder
  to open it, `..` (or Backspace) to go up. Columns: name, size, packed, ratio, method, CRC, modified, type; right
  click the header to show or hide them (remembered). Typing in the search box searches the whole archive; with a
  wildcard it is a mask (`*.pdf`, `docs/*.txt`). Earlier versions show as `name;N`; file streams go with their file
  and are only counted (Properties).
* **Archive menu**: Extract all (`sloot x`), Test (`sloot t`), Repair, add files or folders, delete (permanently or not), recovery
  record, encrypt, decrypt, Properties (sizes, ratio, build, stored knobs, encryption, comment). Right click a file
  or folder to extract just that (`--only`), or drag it out of the window into a file manager. Before extracting, the
  app looks for what is already in the folder; when something is, it asks: replace, keep, replace older, or keep both
  (`--overwrite`). A split archive opens at any of its parts.
* **Tools > Benchmark**: a Compression tab (speed and ratio of every profile on generated data) and an Encryption
  tab (speed of every cipher on one core, `sloot cryptbench`).
* **Jobs**: every create, extract, test or change is a job in one queue. Tools > Jobs... lists them, sets how many
  run side by side (default 1; each already uses every core) and starts, pauses, shows or cancels each. While a job
  runs, the arrow by its window's Background button sets its priority (normal, low, idle) and the cores it uses
  (all, half, one; P, E or low-power E cores on hybrid CPUs); sloot applies the change within a second
  (`SLOOT_CONTROL`).
* **Hide to tray** (File menu, the progress window, and the quit question): Windows notification area; on Linux a
  StatusNotifierItem (KDE, and desktops with an AppIndicator extension; needs X11 or XWayland). Hovering over the
  icon shows each running job's progress and time left. The option to send the minimize button there is Windows
  only.
* **Tools > Settings**: sloot path, job priority, theme, large pages. Settings live in
  `%APPDATA%\sloot-gui\settings.json` or `~/.config/sloot-gui/settings.json`. No password is ever stored.

The password goes to sloot in the `SLOOT_PASSWORD` environment variable, never on the command line. Knobs go in
`SLOOT_KNOBS`. `SLOOT_PROGRESS=1` makes sloot print the status line the progress
bar reads.

## Limits (what the sloot CLI does not expose)

* Packed size per file is an estimate for files in a shared (solid) block: the file's share of the block by raw
  bytes.
* One-file archives (`sloot c`) are shown through `sloot info` (streams and methods); they cannot be tested here.
* The knob defaults shown in `src/knob_help.rs` are copies of `Settings::profile` in `knobs.rs` and must be kept in step.

## Icons

File and folder icons come from the system (Windows: the shell's icons; Linux: the user's icon theme). The program
icon is `sloot/assets/sloot.ico`, made from the
project page's `docs/favicon.png`.
