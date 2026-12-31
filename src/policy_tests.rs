use super::*;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};

fn pair(seed: u8) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[seed; 32]).unwrap()
}

fn initial() -> Value {
    json!({"organization":"org","revision":1,"issued_at":10,"expires_at":50,"attempt_limit":1,"reason":"pause","grants":[]})
}

#[test]
fn enrollment_and_signed_intent_are_independent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let run = |r: &Value| execute(dir.path(), r.to_string().as_bytes(), 11);
    let input = json!({"op":"plan","desired":initial()});
    let path = dir.path().join("policy.lines");
    assert!(run(&input).is_err());
    assert!(!dir.path().join("keys").exists());
    enroll(dir.path())?;
    let plan = run(&input)?;
    let valid = sign(&plan, 4)?;
    let mut wrong = valid.clone();
    wrong["op"] = json!("apply");
    let mut legacy = valid.clone();
    legacy["signature"] = json!("a".repeat(128));
    let mut swapped = plan.clone();
    swapped["message"] = json!(
        plan["message"]
            .as_str()
            .unwrap()
            .replace("wtn-vpn/v2", "wtn-vpn/v1")
    );
    swapped["plan"] = json!(hash(swapped["message"].as_str().unwrap().as_bytes()));
    for bad in [
        wrong,
        legacy,
        sign(&plan, 5)?,
        sign(&swapped, 4)?,
        plan["_links"]["next"].clone(),
    ] {
        assert!(run(&bad).is_err());
        assert!(!path.exists());
    }
    let applied = run(&valid)?;
    let log = fs::read(&path)?;
    assert_eq!(hash(&log), applied["anchor"]["digest"]);
    assert!(!dir.path().join("keys").exists());
    assert!(run(&sign(&plan, 5)?).is_err());
    assert_eq!(run(&valid)?["changed"], false);
    let header = log.iter().position(|b| *b == b'\n').unwrap() + 1;
    assert!(verified(&log, header, &hash(&log[..header])).is_err());
    let mut bad = log.clone();
    let i = bad.len() - 4;
    bad[i] = if bad[i] == b'0' { b'1' } else { b'0' };
    assert!(verified(&bad, bad.len(), &hash(&bad)).is_err());
    fs::write(dir.path().join(PUBLIC), pair(6).public_key().as_ref())?;
    assert!(run(&valid).is_err());
    assert_eq!(fs::read(&path)?, log);
    Ok(())
}

#[test]
fn legacy_policy_replay_cannot_grant() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("policy.lines");
    let mut fixture =
        Store::<History>::with_fixture_keys(path.to_str().unwrap(), dir.path().join("fixture"));
    fixture.key("controller").map_err(anyhow::Error::msg)?;
    fixture
        .add(&format!("wtn-vpn/v1 {}", initial()))
        .map_err(anyhow::Error::msg)?;
    let bytes = fs::read(&path)?;
    let run = |op| execute(dir.path(), json!({"op":op}).to_string().as_bytes(), 11);
    let observed = run("observe")?;
    assert_eq!(observed["historical"], true);
    assert_eq!(observed["desired"], initial());
    assert_eq!(observed["live"], false);
    assert!(verified(&bytes, bytes.len(), &hash(&bytes)).is_err());
    enroll(dir.path())?;
    for op in ["plan", "apply", "recover"] {
        assert_eq!(run(op).unwrap_err().to_string(), "pqc_enrollment_required");
    }
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}

pub(crate) fn enroll(dir: &Path) -> Result<()> {
    fs::write(dir.join(PUBLIC), pair(4).public_key().as_ref())?;
    Ok(())
}

pub(crate) fn sign(plan: &Value, seed: u8) -> Result<Value> {
    let mut next = plan["_links"]["next"].clone();
    let mut signature = vec![0; SIG];
    let message = plan["message"].as_str().context("no_plan")?.as_bytes();
    assert_eq!(hash(message), plan["plan"]);
    assert_eq!(pair(seed).sign(message, &mut signature).unwrap(), SIG);
    next["signature"] = json!(lines::to_hex(&signature));
    Ok(next)
}

#[test]
fn signed_transitions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    enroll(dir.path())?;
    let run = |r: &Value, now| execute(dir.path(), r.to_string().as_bytes(), now);
    let mut desired = json!({"organization":"org","revision":1,"issued_at":10,"expires_at":50,"attempt_limit":4,"reason":"hire","grants":[{"department":"dev","device":"a".repeat(64),"peer_sha256":"b".repeat(64),"local":"10.0.0.2","remote":"10.0.0.1","endpoint":"192.0.2.1:443","tcp":[443],"udp":[]}]});
    let plan = |p: &Value| run(&json!({"op":"plan","desired":p}), 11).and_then(|v| sign(&v, 4));
    for (field, bad) in [
        ("device", json!("x")),
        ("tcp", json!([80, 80])),
        ("udp", json!([0])),
        ("endpoint", json!("10.0.0.1:77")),
        ("fail_closed", json!(false)),
    ] {
        let mut p = desired.clone();
        p["grants"][0][field] = bad;
        assert!(plan(&p).is_err());
    }
    let apply = plan(&desired)?;
    let mut bad = apply.clone();
    bad["desired"]["reason"] = json!("tamper");
    assert!(run(&bad, 11).is_err());
    assert!(run(&apply, 50).is_err());
    let out = run(&apply, 11)?;
    let path = dir.path().join("policy.lines");
    let original = fs::read(&path)?;
    assert_eq!(run(&apply, 12)?["changed"], false);
    assert_eq!(fs::read(&path)?, original);
    let watch = &out["_links"]["watch"];
    assert_eq!(run(watch, 15)?["changed"], false);
    assert_eq!(run(watch, 50)?["live"], false);
    desired["revision"] = json!(2);
    desired["organization"] = json!("alien");
    assert!(plan(&desired).is_err());
    desired["organization"] = json!("org");
    let stale = plan(&desired)?;
    desired["grants"] = json!([]);
    let recover = plan(&desired)?;
    assert_eq!(recover["op"], "recover");
    run(&recover, 12)?;
    assert!(run(&stale, 12).is_err());
    let digest = hash(&original);
    let mut log = fs::read(path)?;
    let latest = verified(&log, original.len(), &digest)?;
    assert!(latest.grants.is_empty());
    assert_eq!(latest.revision, 2);
    let revoked = hash(&log);
    assert!(verified(&original, log.len(), &revoked).is_err());
    for end in original.len() + 1..log.len() {
        assert!(
            verified(&log[..end], original.len(), &digest).is_err(),
            "{end}"
        );
    }
    assert!(verified(&log, log.len(), &revoked)?.grants.is_empty());
    let observed = run(watch, 12)?;
    assert_eq!(observed["changed"], true);
    assert_eq!(observed["live"], false);
    assert_eq!(observed["desired"]["revision"], 2);
    assert_eq!(run(&observed["_links"]["watch"], 12)?["changed"], false);
    let pos = log.windows(4).rposition(|v| v == b"hire").unwrap();
    log[pos] = b'f';
    assert!(verified(&log, original.len(), &digest).is_err());
    Ok(())
}
