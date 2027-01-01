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

pub fn lease(dir: &Path, bytes: &[u8], keys: &Credentials, now: u64) -> Result<Duration> {
    let envelope: Envelope = serde_json::from_slice(bytes)?;
    let authority = signed::public_key(V3, &dir.join("pass.ml87.pub"))?;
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
    let grant = statement.access;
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
