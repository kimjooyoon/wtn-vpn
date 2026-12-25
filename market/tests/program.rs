use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn each_error_is_one_value() {
    for (words, input, code) in [
        (&["route", "x"][..], "", "no_call"),
        (&["route"], "", "missing_policy"),
        (&["route"], "{", "failed"),
        (&["query"], "{}", "missing_query"),
    ] {
        let mut run = Command::new(env!("CARGO_BIN_EXE_access-market"))
            .args(words)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may have refused already.
        _ = run.stdin.take().unwrap().write_all(input.as_bytes());
        let done = run.wait_with_output().unwrap();
        let said: Value = serde_json::from_slice(&done.stderr).unwrap();
        assert!(
            !done.status.success() && said["error"] == code,
            "{words:?}: {said}"
        );
    }
}

#[test]
fn no_error_is_prose() {
    for text in [
        include_str!("../src/main.rs"),
        include_str!("../src/points.rs"),
    ] {
        for start in ["Err(\"", "ok_or(\"", "ok_or_else(|| \""] {
            for code in text.split(start).skip(1) {
                let code = code.split('"').next().unwrap();
                assert!(!code.contains([' ', '-']), "{code}");
            }
        }
    }
}
