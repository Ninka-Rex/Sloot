//! Windows: link the program icon (assets/sloot.ico) into sloot.exe.
//!
//! The resource is prebuilt so no resource compiler is needed at build time:
//! `assets/sloot.res` (rc.exe output) for the MSVC linker, `assets/sloot-res.o` (the same resource as a COFF object,
//! cvtres.exe output) for the GNU linker. The icons are made by tools/make_icons.py. Rebuild both after changing them:
//!   rc /fo sloot.res sloot.rc
//!   cvtres /MACHINE:X64 /OUT:sloot-res.o sloot.res
//! sloot-gui's build.rs links the same files.
fn main() {
    println!("cargo:rerun-if-changed=assets/sloot.res");
    println!("cargo:rerun-if-changed=assets/sloot-res.o");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64")
    {
        return;
    }
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("assets");
    let file = if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") { "sloot.res" } else { "sloot-res.o" };
    println!("cargo:rustc-link-arg-bins={}", dir.join(file).display());
}
