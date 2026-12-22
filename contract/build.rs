fn main() {
    if std::env::var("TARGET").unwrap() == "wasm32-unknown-unknown" {
        println!("cargo:rerun-if-changed=../contract/imports.txt");
        println!(
            "cargo:rustc-link-arg-cdylib=--allow-undefined-file={}/../contract/imports.txt",
            env!("CARGO_MANIFEST_DIR")
        );
    }
}
