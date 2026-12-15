fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("xtensa") {
        println!("cargo:rustc-link-arg-bins=-Tlinkall.x");
        println!("cargo:rustc-link-arg-bins=-nostartfiles");
    }
    if std::env::var_os("CARGO_FEATURE_EMBED_PORTAL_DIST").is_some() {
        emit_portal_dist_dir();
    }
}

/// Gzipped captive-portal assets embedded by `board_heltec_v3::EMBEDDED_PORTAL_DIST`.
const PORTAL_DIST_FILES: [&str; 4] = [
    "index.html.gz",
    "styles.css.gz",
    "app.js.gz",
    "mesh_wasm.wasm.gz",
];

/// `Lx-5`: the portal bundle lives outside the source tree. Resolves the same directory that
/// `web-portal/build_portal.sh` writes: `PORTAL_DIST_DIR`, else `$CARGO_TARGET_DIR/portal-dist`, else
/// `<repo>/target/portal-dist`; then exports it as `CELLFALL_PORTAL_DIST_DIR` for `include_bytes!`.
fn emit_portal_dist_dir() {
    use std::path::PathBuf;

    println!("cargo:rerun-if-env-changed=PORTAL_DIST_DIR");
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_DIR");

    let non_empty = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    let dist_dir = if let Some(dir) = non_empty("PORTAL_DIST_DIR") {
        PathBuf::from(dir)
    } else if let Some(dir) = non_empty("CARGO_TARGET_DIR") {
        PathBuf::from(dir).join("portal-dist")
    } else {
        let manifest_dir =
            PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        manifest_dir
            .join("..")
            .join("..")
            .join("target")
            .join("portal-dist")
    };

    // Build scripts run in the package directory, so a relative path would silently point somewhere else.
    assert!(
        dist_dir.is_absolute(),
        "embed-portal-dist: portal bundle dir {} is relative; set PORTAL_DIST_DIR (or CARGO_TARGET_DIR) to an absolute path",
        dist_dir.display()
    );
    for file in PORTAL_DIST_FILES {
        let path = dist_dir.join(file);
        assert!(
            path.is_file(),
            "embed-portal-dist: {} is missing; run web-portal/build_portal.sh with the same PORTAL_DIST_DIR / CARGO_TARGET_DIR first",
            path.display()
        );
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!(
        "cargo:rustc-env=CELLFALL_PORTAL_DIST_DIR={}",
        dist_dir.display()
    );
}
