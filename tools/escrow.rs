use std::{fs, io, process::Command};
fn run(command: &mut Command) -> io::Result<()> {
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("{command:?} failed: {status}")));
    }
    Ok(())
}
fn main() -> io::Result<()> {
    fs::create_dir_all("target/wasm-tools")?;
    for file in ["package.json", "package-lock.json"] {
        fs::copy(
            format!("contract/build/{file}"),
            format!("target/wasm-tools/{file}"),
        )?;
    }
    run(Command::new("npm").args([
        "ci",
        "--prefix",
        "target/wasm-tools",
        "--prefer-offline",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    ]))?;
    run(Command::new(env!("CARGO"))
        .args([
            "build",
            "--locked",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "access-escrow",
        ])
        .env("CARGO_TARGET_DIR", "target"))?;
    let tmp = format!("target/access-{}.wasm", std::process::id());
    let result = run(
        Command::new("target/wasm-tools/node_modules/.bin/wasm-opt").args([
            "target/wasm32-unknown-unknown/release/access_escrow.wasm",
            "--enable-bulk-memory",
            "--enable-sign-ext",
            "--enable-nontrapping-float-to-int",
            "--enable-reference-types",
            "--enable-multivalue",
            "-Oz",
            "--llvm-memory-copy-fill-lowering",
            "--llvm-nontrapping-fptoint-lowering",
            "--strip-producers",
            "--strip-target-features",
            "-o",
            &tmp,
        ]),
    )
    .and_then(|_| run(Command::new("cosmwasm-check").arg(&tmp)))
    .and_then(|_| fs::rename(&tmp, "target/access_escrow.wasm"));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result?;
    println!(r#"{{"artifact":"target/access_escrow.wasm","validated":true,"deployed":false}}"#);
    Ok(())
}
