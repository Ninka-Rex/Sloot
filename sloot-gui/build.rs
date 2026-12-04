//! Windows: link the program icon into sloot-gui.exe (the same prebuilt resource as sloot.exe, see
//! ../sloot/build.rs: `sloot.res` for the MSVC linker, `sloot-res.o` for the GNU linker).
fn main() {
    println!("cargo:rerun-if-changed=../sloot/assets/sloot.res");
    println!("cargo:rerun-if-changed=../sloot/assets/sloot-res.o");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64")
    {
        return;
    }
    let dir = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("../sloot/assets");
    let file = if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") { "sloot.res" } else { "sloot-res.o" };
    println!("cargo:rustc-link-arg-bins={}", dir.join(file).display());
}
