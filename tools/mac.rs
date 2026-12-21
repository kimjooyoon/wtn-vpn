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
    let distribution = match std::env::args().nth(1).as_deref() {
        None => None,
        Some("distribution") => {
            let app = std::env::var("WTN_APP_IDENTITY").expect("Developer ID Application identity");
            let installer =
                std::env::var("WTN_INSTALLER_IDENTITY").expect("Developer ID Installer identity");
            let profile = std::env::var("WTN_NOTARY_PROFILE").expect("notarytool keychain profile");
            assert!(
                app.starts_with("Developer ID Application: ")
                    && installer.starts_with("Developer ID Installer: ")
                    && !profile.is_empty()
            );
            assert_eq!(
                app.strip_prefix("Developer ID Application: "),
                installer.strip_prefix("Developer ID Installer: ")
            );
            Some((app, installer, profile))
        }
        _ => panic!("expected distribution"),
    };
    run(
        "cargo",
        &[
            "build",
            "--locked",
            "--profile",
            "managed",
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
    let daemon = bin.join("wtn-vpn");
    fs::copy("target/managed/wtn-vpn", &daemon).unwrap();
    let probe = Command::new(&daemon).arg("control").output().unwrap();
    assert!(
        !probe.status.success()
            && String::from_utf8_lossy(&probe.stderr).contains("managed endpoint: policy required"),
        "package requires a managed daemon"
    );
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
        if let Some((app, _, _)) = &distribution {
            run(
                "codesign",
                &[
                    "--force",
                    "--sign",
                    app,
                    "--timestamp",
                    "--options",
                    "runtime",
                    path,
                ],
            );
        } else {
            run(
                "codesign",
                &["--force", "--sign", "-", "--options", "runtime", path],
            );
        }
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
    let temp = format!("target/WTNVPN-{}.pkg", std::process::id());
    let mut args = vec![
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
    ];
    if let Some((_, installer, _)) = &distribution {
        args.extend(["--sign", installer.as_str(), "--timestamp"]);
    }
    args.push(&temp);
    run("pkgbuild", &args);
    run("pkgutil", &["--payload-files", &temp]);
    fs::remove_dir_all(stage).unwrap();
    if let Some((_, _, profile)) = distribution {
        run("pkgutil", &["--check-signature", &temp]);
        run(
            "xcrun",
            &[
                "notarytool",
                "submit",
                &temp,
                "--keychain-profile",
                &profile,
                "--wait",
                "--timeout",
                "30m",
            ],
        );
        run("xcrun", &["stapler", "staple", &temp]);
        run("xcrun", &["stapler", "validate", &temp]);
        run(
            "spctl",
            &["--assess", "--type", "install", "--verbose", &temp],
        );
        fs::rename(temp, "target/WTNVPN-distribution.pkg").unwrap();
        println!(
            r#"{{"package":"target/WTNVPN-distribution.pkg","notarized":true,"installed":false}}"#
        );
    } else {
        fs::rename(temp, "target/WTNVPN.pkg").unwrap();
        println!(
            r#"{{"package":"target/WTNVPN.pkg","signing":"ad-hoc binaries","notarized":false,"installed":false}}"#
        );
    }
}
