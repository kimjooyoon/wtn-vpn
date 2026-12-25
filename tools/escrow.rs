use std::{fs, io, process::Command};
fn run(command: &mut Command) -> io::Result<()> {
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other(format!("{command:?} failed: {status}")));
    }
    Ok(())
}
fn main() -> std::process::ExitCode {
    let Err(error) = package() else {
        return std::process::ExitCode::SUCCESS;
    };
    eprintln!(
        r#"{{"error":"not_packaged","said":{:?}}}"#,
        error.to_string()
    );
    std::process::ExitCode::FAILURE
}
fn package() -> io::Result<()> {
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
    for name in ["access_escrow", "wtn_issuer"] {
        run(Command::new(env!("CARGO"))
            .args([
                "build",
                "--locked",
                "--release",
                "--target",
                "wasm32-unknown-unknown",
                "-p",
                &name.replace('_', "-"),
            ])
            .env("CARGO_TARGET_DIR", "target"))?;
        let tmp = format!("target/{name}-{}.wasm", std::process::id());
        let result = run(
            Command::new("target/wasm-tools/node_modules/.bin/wasm-opt").args([
                &format!("target/wasm32-unknown-unknown/release/{name}.wasm"),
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
        .and_then(|_| fs::rename(&tmp, format!("target/{name}.wasm")));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result?;
        println!(r#"{{"artifact":"target/{name}.wasm","validated":true,"deployed":false}}"#);
    }
    Ok(())
}
