use super::*;
use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};

fn pair(seed: u8) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[seed; 32]).unwrap()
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
            .replace("wtn-vpn/v3", "wtn-vpn/v1")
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
    fs::write(
        dir.path().join(V3.controller),
        pair(6).public_key().as_ref(),
    )?;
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
    fs::write(dir.join(V3.controller), pair(4).public_key().as_ref())?;
    Ok(())
}

pub(crate) fn sign(plan: &Value, seed: u8) -> Result<Value> {
    let mut next = plan["_links"]["next"].clone();
    let mut signature = vec![0; V3.signature];
    let message = plan["message"].as_str().context("no_plan")?.as_bytes();
    assert_eq!(hash(message), plan["plan"]);
    assert_eq!(
        pair(seed).sign(message, &mut signature).unwrap(),
        V3.signature
    );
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
    let (_, latest) = verified(&log, original.len(), &digest)?;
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
    assert!(verified(&log, log.len(), &revoked)?.1.grants.is_empty());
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

#[test]
fn signed_rotation_keeps_root_and_retires_authority() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    enroll(dir.path())?;
    let file = dir.path().join("policy.lines");
    let root = dir.path().join(V3.controller);
    let run = |v: &Value| execute(dir.path(), v.to_string().as_bytes(), 11);
    let grant = json!({"department":"dev","device":"a".repeat(64),"peer_sha256":"b".repeat(64),
        "local":"10.0.0.2","remote":"10.0.0.1","endpoint":"192.0.2.1:443","tcp":[443],"udp":[]});
    let key = |seed| hex::encode(pair(seed).public_key().as_ref());
    let mut desired = initial();
    let rotation = |policy: &Value, next: &str| {
        run(&json!({
            "op":"plan","desired":policy,"next_public_key":next
        }))
    };
    assert!(rotation(&desired, &key(5)).is_err());
    desired["grants"] = json!([grant]);
    let plan = run(&json!({"op":"plan","desired":desired}))?;
    run(&sign(&plan, 4)?)?;
    let original = fs::read(&file)?;
    desired["revision"] = json!(2);
    assert!(rotation(&desired, &key(5)).is_err());
    desired["grants"] = json!([]);
    for bad in [
        key(4),
        key(5).to_ascii_uppercase(),
        "00".repeat(V3.key),
        key(5)[..32].into(),
    ] {
        assert!(rotation(&desired, &bad).is_err());
    }
    let plan = rotation(&desired, &key(5))?;
    assert_eq!(plan["required"], json!(["signature", "next_signature"]));
    let mut apply = sign(&plan, 4)?;
    assert_eq!(apply["op"], "rotate");
    assert!(run(&apply).is_err());
    apply["next_signature"] = sign(&plan, 5)?["signature"].clone();
    for (name, value) in [
        ("next_signature", apply["signature"].clone()),
        ("signature", apply["next_signature"].clone()),
        ("next_public_key", json!(key(6))),
        ("op", json!("recover")),
    ] {
        let mut bad = apply.clone();
        bad[name] = value;
        assert!(run(&bad).is_err());
        assert_eq!(fs::read(&file)?, original);
    }
    let out = run(&apply)?;
    assert_eq!(run(&apply)?["changed"], false);
    assert_eq!(fs::read(&root)?, pair(4).public_key().as_ref());
    assert_eq!(out["authority_sha256"], hash(pair(5).public_key().as_ref()));
    let observe = json!({"op":"observe"});
    assert_eq!(run(&observe)?["live"], false);
    let rotated = fs::read(&file)?;
    let read = |log: &[u8]| verified(log, original.len(), &hash(&original));
    assert!(read(&rotated)?.1.grants.is_empty());
    let mut tampered = rotated.clone();
    let at = tampered.len() - 6;
    tampered[at] = if tampered[at] == b'1' { b'2' } else { b'1' };
    assert!(read(&tampered).is_err());
    desired["revision"] = json!(3);
    assert!(rotation(&desired, &key(4)).is_err());
    desired["grants"] = json!([grant]);
    let plan = run(&json!({"op":"plan","desired":desired}))?;
    assert_eq!(plan["authority_sha256"], out["authority_sha256"]);
    assert!(run(&sign(&plan, 4)?).is_err());
    run(&sign(&plan, 5)?)?;
    assert_eq!(run(&observe)?["live"], true);
    let log = fs::read(&file)?;
    assert_eq!(read(&log)?.1.revision, 3);
    assert!(verified(&original, rotated.len(), &hash(&rotated)).is_err());
    fs::write(&root, pair(5).public_key().as_ref())?;
    assert_eq!(run(&observe).unwrap_err().to_string(), "controller_changed");
    Ok(())
}

#[test]
fn v2_checkpoint_replays_but_never_selects_a_different_root() -> Result<()> {
    use aws_lc_rs::signature::ML_DSA_65_SIGNING;
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let old = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let key = old.public_key().as_ref();
    fs::write(dir.path().join(V2.controller), key)?;
    let header = format!("wtn-vpn/v2 ML-DSA-65 {}\n", hex::encode(key));
    let policy: Policy = serde_json::from_value(initial())?;
    let message =
        serde_json::to_vec(&("wtn-vpn/v2", "ML-DSA-65", hash(header.as_bytes()), &policy))?;
    let mut sig = vec![0; 3309];
    assert_eq!(old.sign(&message, &mut sig).unwrap(), 3309);
    let log = format!(
        "{header}{}\n",
        serde_json::to_string(&(&policy, hex::encode(sig)))?
    );
    let file = dir.path().join("policy.lines");
    fs::write(&file, &log)?;
    let bytes = log.as_bytes();
    let mut history = signed::replay(bytes)?;
    assert_eq!(
        history.message(&policy, None).unwrap_err().to_string(),
        "historical_only"
    );
    assert_eq!(
        history
            .admit(policy.clone(), Approval::Policy(String::new()))
            .unwrap_err()
            .to_string(),
        "historical_only"
    );
    assert_eq!(history.digest(), hash(bytes));
    assert_eq!(
        verified(bytes, bytes.len(), &hash(bytes))
            .unwrap_err()
            .to_string(),
        "historical_only"
    );
    let observe = || execute(dir.path(), br#"{"op":"observe"}"#.as_slice(), 11);
    let observed = observe()?;
    assert_eq!(observed["algorithm"], V2.algorithm);
    assert_eq!(observed["desired"], json!(policy));
    assert_eq!(observed["historical"], true);
    assert_eq!(observed["live"], false);
    assert!(observed["_links"].get("plan").is_none());
    let discovery = execute(dir.path(), br#"{"op":"discover"}"#.as_slice(), 11)?;
    assert_eq!(discovery["version"], V2.domain);
    assert_eq!(discovery["historical"], true);
    assert!(discovery.get("signed").is_none());
    for op in ["rotate", "plan", "apply", "recover"] {
        assert!(discovery["_links"].get(op).is_none());
        let input = json!({"op":op,"desired":initial(),"next_public_key":hex::encode(key)});
        assert_eq!(
            execute(dir.path(), input.to_string().as_bytes(), 11)
                .unwrap_err()
                .to_string(),
            "historical_only"
        );
        assert_eq!(
            execute(
                dir.path(),
                json!({"op":op,"desired":initial()}).to_string().as_bytes(),
                11
            )
            .unwrap_err()
            .to_string(),
            "historical_only"
        );
    }
    assert_eq!(fs::read(&file)?, bytes);
    enroll(dir.path())?;
    assert_eq!(
        observe().unwrap_err().to_string(),
        "ambiguous_pqc_enrollment"
    );
    fs::remove_file(dir.path().join(V2.controller))?;
    assert_eq!(observe().unwrap_err().to_string(), "controller_changed");
    assert_eq!(fs::read(file)?, bytes);
    Ok(())
}

#[test]
fn native_policy_cannot_return_to_a_v2_controller() -> Result<()> {
    use aws_lc_rs::signature::ML_DSA_65_SIGNING;
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    enroll(dir.path())?;
    let run = |r: &Value| execute(dir.path(), r.to_string().as_bytes(), 11);
    let plan = run(&json!({"op":"plan","desired":initial()}))?;
    run(&sign(&plan, 4)?)?;
    let file = dir.path().join("policy.lines");
    let record = fs::read(&file)?;
    let old = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    fs::remove_file(dir.path().join(V3.controller))?;
    fs::write(dir.path().join(V2.controller), old.public_key().as_ref())?;
    for op in ["discover", "observe", "plan", "apply", "recover"] {
        assert_eq!(
            run(&json!({"op":op})).unwrap_err().to_string(),
            "controller_changed"
        );
    }
    assert_eq!(fs::read(file)?, record);
    Ok(())
}

#[test]
fn v3_policy_binds_transport_and_version() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    enroll(dir.path())?;
    let run = |r: &Value| execute(dir.path(), r.to_string().as_bytes(), 11);
    let plan = run(&json!({"op":"plan","desired":initial()}))?;
    let message = plan["message"].as_str().unwrap();
    for (identifier, wrong) in [
        (V3.domain, V2.domain),
        (V3.algorithm, V2.algorithm),
        (V3.protocol, V2.protocol),
        (V3.kx, V2.kx),
    ] {
        assert!(message.contains(identifier));
        let mut changed = plan.clone();
        changed["message"] = json!(message.replace(identifier, wrong));
        changed["plan"] = json!(hash(changed["message"].as_str().unwrap().as_bytes()));
        let mut req = sign(&changed, 4)?;
        req["plan"] = plan["plan"].clone();
        assert_eq!(
            run(&req).unwrap_err().to_string(),
            "invalid_policy_signature"
        );
    }
    assert!(!dir.path().join("policy.lines").exists());
    Ok(())
}
