use std::{fs, path::Path};

#[cfg(not(feature = "managed"))]
#[test]
fn each_answer_and_each_error_is_one_value() {
    use serde_json::{Value, json};
    use std::process::Command;
    let dir = tempfile::tempdir().unwrap();
    let run = |words: &[&str]| -> (bool, Value) {
        let mut call = Command::new(env!("CARGO_BIN_EXE_wtn-vpn"));
        call.current_dir(&dir).stdin(std::process::Stdio::null());
        let done = call.args(words).output().unwrap();
        let said = String::from_utf8([done.stdout, done.stderr].concat()).unwrap();
        let value = said.parse().unwrap_or_else(|_| panic!("{words:?}: {said}"));
        (done.status.success(), value)
    };
    let (done, home) = run(&[]);
    assert!(done && home["_links"]["tasks"].is_array(), "{home}");
    assert_eq!(home["authentication"], "ML-DSA-87");
    let (done, policy) = run(&["control"]);
    assert!(done);
    assert_eq!(policy["version"], "wtn-vpn/v3");
    assert_eq!(policy["signed"]["algorithm"], "ML-DSA-87");
    assert_eq!(policy["enroll"]["migrate"], false);
    let (done, made) = run(&["identity", "a"]);
    assert!(
        done && made["peer"].as_str().is_some_and(|peer| peer.len() == 64),
        "{made}"
    );
    let links = json!({"home":{"argv":["wtn-vpn"]}});
    for (words, code) in [
        (&["nothing"][..], "no_call"),
        (&["graph", "none"], "unknown_node"),
        (&["control", "none"], "json"),
        (&["identity", "none/a"], "io"),
    ] {
        let (done, said) = run(words);
        assert!(
            !done && said["error"] == code && said["_links"] == links,
            "{words:?}: {said}"
        );
    }
}

#[test]
fn nothing_here_is_prose() {
    let mut printed = 0;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in fs::read_dir(root.join("src")).unwrap() {
        let text = fs::read_to_string(file.unwrap().path()).unwrap();
        let used = text.split("#[test]").next().unwrap();
        let used = used.split("#[cfg(test)]\nmod").next().unwrap();
        printed += used.matches("println!(").count();
        let texts = |start| {
            used.split(start)
                .skip(1)
                .map(|rest: &str| rest.split('"').next())
        };
        let short = ["bail!(\"", ".context(\"", "ok_or(\""]
            .into_iter()
            .flat_map(texts);
        let long = used.split("ensure!(").skip(1);
        let long = long.map(|rest| rest.split(");").next().unwrap().rsplit('"').nth(1));
        for code in short.chain(long).flatten() {
            assert!(!code.contains([' ', '-']), "{code}");
        }
    }
    // The state while it runs, the answer and the error.
    assert_eq!(printed, 3);
}
