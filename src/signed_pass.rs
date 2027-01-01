use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    domain: String,
    algorithm: String,
    protocol: String,
    kx: String,
    listener: String,
    access: Access,
}

#[derive(Deserialize)]
struct Access {
    state: String,
    as_of: u64,
    pass: Pass,
}

#[derive(Deserialize)]
struct Pass {
    peer: String,
    held_until: u64,
    active_until: u64,
}

const ROOT: &str = "pass.ml87.pub";

pub fn pass_pinned(dir: &Path) -> Result<bool> {
    match fs::symlink_metadata(dir.join(ROOT)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn signed_access(dir: &Path, bytes: &[u8], keys: &Credentials) -> Result<Access> {
    let envelope: Envelope = serde_json::from_slice(bytes)?;
    let authority = signed::public_key(V3, &dir.join(ROOT))?;
    signed::verify(V3, &authority, &envelope.payload, &envelope.signature)?;
    let statement: Statement = serde_json::from_str(&envelope.payload)?;
    ensure!(
        statement.domain == "wtn-vpn/pass/v1"
            && statement.algorithm == V3.algorithm
            && statement.protocol == keys.suite().protocol
            && statement.kx == keys.suite().kx
            && statement.listener == keys.local_id(),
        "pass_scope_mismatch"
    );
    Ok(statement.access)
}

pub fn lease(dir: &Path, bytes: &[u8], keys: &Credentials, now: u64) -> Result<Duration> {
    // Only the preexisting paired protocol uses an operator-authenticated snapshot.
    // Installing a pass key makes the signed envelope mandatory even for that pair.
    let grant = if keys.suite() == V2 && !pass_pinned(dir)? {
        serde_json::from_slice::<Access>(bytes)?
    } else {
        signed_access(dir, bytes, keys)?
    };
    let issued = grant.as_of;
    let expires = grant.pass.active_until;
    ensure!(
        issued <= now && now - issued <= 60 && expires > now && expires - now <= 31536000,
        "stale_or_expired_access"
    );
    ensure!(
        grant.state == "active" && grant.pass.held_until == 0 && grant.pass.peer == keys.peer_id(),
        "access_rejected"
    );
    Ok(Duration::from_secs(expires - now))
}

#[test]
fn pass_requires_fresh_matching_peer() -> Result<()> {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair};
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("listener");
    let peer = tmp.path().join("peer");
    identity(&dir)?;
    identity(&peer)?;
    let keys = Credentials::read(&dir, &peer.join("public.der"))?;
    let signer = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).unwrap();
    let sign = |value: &Value| {
        let payload = value.to_string();
        let mut sig = vec![0; V3.signature];
        assert_eq!(
            signer.sign(payload.as_bytes(), &mut sig).unwrap(),
            sig.len()
        );
        json!({"payload":payload,"signature":hex::encode(sig)})
    };
    let check = |v: &Value, t| lease(&dir, v.to_string().as_bytes(), &keys, t);
    let grant = json!({"domain":"wtn-vpn/pass/v1","algorithm":"ML-DSA-87",
        "protocol":V3.protocol,"kx":V3.kx,"listener":keys.local_id(),
        "access":{"state":"active","as_of":100,"pass":{"held_until":0,"active_until":200,"peer":keys.peer_id()}}});
    let valid = sign(&grant);
    assert!(check(&grant["access"], 101).is_err());
    assert!(check(&valid, 101).is_err());
    fs::write(dir.join("pass.ml87.pub"), signer.public_key().as_ref())?;
    assert_eq!(check(&valid, 101)?.as_secs(), 99);
    for t in [99, 161, 200] {
        assert!(check(&valid, t).is_err());
    }
    for name in ["domain", "algorithm", "listener", "kx", "protocol"] {
        let mut bad = grant.clone();
        bad[name] = json!("other");
        assert!(check(&sign(&bad), 101).is_err());
    }
    assert!(check(&grant["access"], 101).is_err());
    let mut bad = grant;
    bad["access"]["pass"]["peer"] = json!(keys.local_id());
    assert!(check(&sign(&bad), 101).is_err());
    let mut modified = valid;
    modified["payload"] = json!(bad.to_string());
    assert!(check(&modified, 101).is_err());
    Ok(())
}

#[test]
fn existing_pass_cannot_override_a_pinned_signer() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("a");
    let peer = tmp.path().join("b");
    for home in [&dir, &peer] {
        identity(home)?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let cert =
            rcgen::CertificateParams::new(vec!["peer.wtn.invalid".into()])?.self_signed(&key)?;
        fs::write(home.join("private.key"), key.serialize_der())?;
        fs::write(home.join("public.der"), cert.der())?;
    }
    let keys = Credentials::read(&dir, &peer.join("public.der"))?;
    assert_eq!(keys.suite(), V2);
    let snapshot = json!({"state":"active","as_of":100,"pass":{"held_until":0,"active_until":200,"peer":keys.peer_id()}});
    let read = |data: &Value, now| lease(&dir, data.to_string().as_bytes(), &keys, now);
    assert_eq!(read(&snapshot, 101)?.as_secs(), 99);
    assert!(read(&snapshot, 161).is_err());
    let mut wrong = snapshot.clone();
    wrong["pass"]["peer"] = json!(keys.local_id());
    assert!(read(&wrong, 101).is_err());
    fs::write(dir.join(ROOT), b"invalid")?;
    assert!(pass_pinned(&dir)?);
    assert!(read(&snapshot, 101).is_err());
    Ok(())
}
