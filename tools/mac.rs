use std::{fs, path::Path, process::Command};
fn run(program: &str, args: &[&str]) {
    assert!(
        Command::new(program)
            .args(args)
            .status()
            .expect(program)
            .success(),
        "{program} failed"
    );
}
fn main() {
    assert_eq!(std::env::consts::OS, "macos", "requires macOS");
    run(
        "cargo",
        &[
            "build",
            "--locked",
            "--release",
            "--features",
            "managed",
            "-p",
            "wtn-vpn",
        ],
    );
    let stage = Path::new("target").join(format!("mac-{}", std::process::id()));
    fs::create_dir(&stage).unwrap();
    let lib = stage.join("Library");
    let bin = lib.join("WTNVPN/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::copy("target/release/wtn-vpn", bin.join("wtn-vpn")).unwrap();
    let tray = bin.join("WTNTray");
    let tray = tray.to_str().unwrap();
    run(
        "swiftc",
        &[
            "-target",
            if cfg!(target_arch = "aarch64") {
                "arm64-apple-macosx13.0"
            } else {
                "x86_64-apple-macosx13.0"
            },
            "-swift-version",
            "6",
            "-O",
            "macos/Tray.swift",
            "-o",
            tray,
        ],
    );
    run(tray, &["--self-test"]);
    for exe in ["WTNTray", "wtn-vpn"] {
        let exe = bin.join(exe);
        let path = exe.to_str().unwrap();
        run(
            "codesign",
            &["--force", "--sign", "-", "--options", "runtime", path],
        );
        run("codesign", &["--verify", "--strict", path]);
    }
    for (kind, label) in [
        ("LaunchAgents", "io.github.kimjooyoon.wtn-tray"),
        ("LaunchDaemons", "io.github.kimjooyoon.wtn-vpn"),
    ] {
        let source = format!("macos/{label}.plist");
        run("plutil", &["-lint", &source]);
        fs::create_dir(lib.join(kind)).unwrap();
        fs::copy(&source, lib.join(kind).join(format!("{label}.plist"))).unwrap();
    }
    let output = "target/WTNVPN.pkg";
    run(
        "pkgbuild",
        &[
            "--root",
            stage.to_str().unwrap(),
            "--ownership",
            "recommended",
            "--install-location",
            "/",
            "--identifier",
            "io.github.kimjooyoon.wtn-vpn",
            "--version",
            env!("CARGO_PKG_VERSION"),
            output,
        ],
    );
    run("pkgutil", &["--payload-files", output]);
    fs::remove_dir_all(stage).unwrap();
    println!(
        r#"{{"package":"target/WTNVPN.pkg","signing":"ad-hoc binaries","notarized":false,"installed":false}}"#
    );
}
