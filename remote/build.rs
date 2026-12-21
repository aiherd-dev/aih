#[path = "src/wire.rs"]
mod wire;

fn main() {
    assert_eq!(
        std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("linux"),
        "This Rust-only CLI snapshot targets Linux"
    );
    println!("cargo:rerun-if-changed=src/wire.rs");
    let wire = wire::WIRE_CONTRACT;
    let version = format!("v{}-snapshot+{wire}", env!("CARGO_PKG_VERSION"));
    println!("cargo:rustc-env=GIT_VERSION={version}");
}
