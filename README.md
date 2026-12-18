<h1 align="center">.sloot 🐍</h1>

<p align="center">
  A free lossless compressor and archiver for Windows and Linux, with a focus on ratio and speed.
</p>

<p align="center">
  <a href="https://github.com/Ninka-Rex/Sloot/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/Ninka-Rex/Sloot?include_prereleases&label=release&style=flat&labelColor=1b2e26&color=2bb673"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/releases"><img alt="Release date" src="https://img.shields.io/github/release-date/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=38c98a"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/releases"><img alt="Total downloads" src="https://img.shields.io/github/downloads/Ninka-Rex/Sloot/total?style=flat&labelColor=1b2e26&color=43c4a0"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/actions/workflows/build.yml"><img alt="Build status (main)" src="https://img.shields.io/github/actions/workflow/status/Ninka-Rex/Sloot/.github/workflows/ci.yml?branch=main&label=CI&style=flat&labelColor=1b2e26"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=7ed957"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/watchers"><img alt="Watchers" src="https://img.shields.io/github/watchers/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=5ec962"></a>
  <a href="https://github.com/Ninka-Rex/Sloot/issues"><img alt="Open issues" src="https://img.shields.io/github/issues/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=a3e048"></a>
  <br>
  <a href="https://github.com/Ninka-Rex/Sloot"><img alt="Repo size" src="https://img.shields.io/github/repo-size/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=26a69a"></a>
  <a href="https://github.com/Ninka-Rex/Sloot"><img alt="File count" src="https://img.shields.io/github/directory-file-count/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=34b89a"></a>
  <a href="https://github.com/Ninka-Rex/Sloot"><img alt="GitHub license" src="https://img.shields.io/github/license/Ninka-Rex/Sloot?style=flat&labelColor=1b2e26&color=4ecdc4"></a>
  <a href="https://sloot.stellar.moe"><img alt="Website" src="https://img.shields.io/badge/website-sloot.stellar.moe-43c4a0?style=flat&labelColor=1b2e26"></a>
</p>

<p align="center">
  <a href="https://github.com/Ninka-Rex/Sloot/releases/latest">Download</a> |
  <a href="https://sloot.stellar.moe">Website</a>
</p>

![Archive size against time to pack 311 MB of mixed files: each sloot profile, 7-Zip, xz, zpaq and WinRAR](docs/benchmark.png)

<p align="center"><sub>Archive size against time to pack 311 MB of mixed files (378 files), on an Intel i7-12700KF.</sub></p>

## About

**Sloot** is an experimental open source archiver written in Rust. Its goal is the best compression ratio you can get at a speed that is still usable. Compressors like paq8 and cmix use context mixing and neural networks to achieve incredible compression ratios, but they run at a few KB per second on one core, so a folder that 7-Zip packs in a minute would take them days. By compressing smarter, not harder, **Sloot** achieves similar compression ratios at a useable speed, with a real incremental archive format built around it, plus quality of life features like encryption and recovery records.

## Features

- **Six profiles**, from `fastest` (seconds) to `ultra` (the smallest archives).
- **Real archive format**: folders, adding and removing files, duplicate files stored once.
- **Encryption** with AES-256, XChaCha20, Twofish, Serpent, Camellia, Threefish or a cascade.
- **Recovery records** that repair damaged archives.
- **Multithreading** on every profile.
- **sloot-gui**, a desktop app that works like a simple file manager: browse, add, extract, drag and drop, and queue jobs

## Download

Get the latest release from the [Releases page](https://github.com/Ninka-Rex/Sloot/releases/latest).

| Download | Contents |
|---|---|
| [sloot for Windows](https://github.com/Ninka-Rex/Sloot/releases/latest/download/sloot-windows-x64.zip) | `sloot` and `sloot-gui`, 64-bit |
| [sloot for Linux](https://github.com/Ninka-Rex/Sloot/releases/latest/download/sloot-linux-x64.zip) | `sloot` and `sloot-gui`, 64-bit |

<img src="docs/sloot-gui.png" alt="sloot-gui showing an open archive's folders and files, with size, packed size, ratio, method, CRC, and live progress" width="560">

## Usage

```sh
sloot a backup.sloot Documents Photos            # create an archive (or add to an existing one)
sloot a -p ultra -e --rr=3 safe.sloot Projects   # smallest, encrypted, with a 3 % recovery record
sloot l backup.sloot                             # list
sloot t backup.sloot                             # test every file
sloot x backup.sloot restored                    # extract into a folder
```

| Profile | Use it for |
|---|---|
| `fastest` | when time matters most |
| `fast` | quick packing with text, images and code modelled |
| `normal` | the same, with JPEG and MP3 recompression |
| `medium` | light context mixing (`cm-light`) |
| `high` | medium context mixing, `cm-medium` (the default) |
| `ultra` | full context mixing, `cm-full`: the smallest archives, slowest |

`sloot help` lists the main commands, and `sloot help archive` lists every command and option.

## Building from source

Needs Rust 1.95 or newer.

```sh
cd sloot     && cargo build --release
cd sloot-gui && cargo build --release
```

On Linux the app also needs the X11, Wayland and OpenGL development packages (see `.github/workflows/build.yml`).

## License

sloot is licensed under the [Mozilla Public License 2.0](LICENSE).

## Credits

The snake emoji (the program, archive and tray icons, and the project page) is from
[Fluent Emoji](https://github.com/microsoft/fluentui-emoji) by Microsoft, used under the MIT License.
