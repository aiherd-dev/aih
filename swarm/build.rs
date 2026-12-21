fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rustc-env=AIH_BUILD_TARGET={}",
        std::env::var("TARGET").unwrap()
    );
}
