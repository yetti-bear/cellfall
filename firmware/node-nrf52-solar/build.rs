use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let memory_x = manifest_dir.join("memory.x");
    println!("cargo:rerun-if-changed={}", memory_x.display());
    println!("cargo:rerun-if-changed=build.rs");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    // C-7 / M-17: Emit `-T<manifest_dir>/memory.x` and `--nmagic` automatically for bare-metal ARM
    // so a plain documented `cargo build --release --target thumbv7em-none-eabihf` produces a real
    // bootable Cortex-M4F ELF at `0x00026000` without external `RUSTFLAGS`!
    if target_arch == "arm" && target_os == "none" {
        println!("cargo:rustc-link-arg-bins=-T{}", memory_x.display());
        println!("cargo:rustc-link-arg-bins=--nmagic");
    }
}
