# sloot

**sloot** is a free lossless compressor and archiver for Windows and Linux with a focus on ratio and speed.

![Archive size against time to pack 311 MB of mixed files: each sloot profile, 7-Zip, xz, zpaq and WinRAR](docs/benchmark.png)

Archive size against time to pack 311 MB of mixed files (378 files), on an Intel i7-12700KF.

## Build

Needs Rust 1.95 or newer.

```
cd sloot     && cargo build --release
cd sloot-gui && cargo build --release
```

On Linux the GUI also needs the X11 / Wayland / OpenGL development packages (see `.github/workflows/ci.yml`).

## License

sloot: Mozilla Public License 2.0. sloot-gui: MIT (`sloot-gui/LICENSE`).