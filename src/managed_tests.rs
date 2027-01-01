use super::*;

#[test]
fn stale_status() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("state");
    publish(&path, "up").unwrap();
    let clock = now().unwrap();
    assert_eq!(status(&path, clock)["state"], "up");
    assert_eq!(status(&path, clock + 16)["state"], "unknown");
    assert_eq!(status(&path, 0)["state"], "unknown");
    fs::write(&path, b"{").unwrap();
    assert_eq!(status(&path, clock)["state"], "unknown");
}

#[test]
fn managed_profile() -> Result<()> {
    let d = tempfile::tempdir()?;
    let home = d.path().join("client");
    let peer = d.path().join("server");
    let dir = tempfile::tempdir()?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    identity(&home)?;
    identity(&peer)?;
    fs::copy(peer.join("public.der"), home.join("peer.der"))?;
    let uid = fs::metadata(&home)?.uid();
    let addr = "192.0.2.1:443".parse()?;
    provision(&home, dir.path(), addr, 1, true)?;
    let read = || load(&home, uid, now().unwrap(), true);
    let grant = read()?;
    let t = home.join("trust.json");
    let anchor = fs::read(&t)?;
    for (k, v) in [("department", "other"), ("organization", "other")] {
        let mut input: Value = serde_json::from_slice(&anchor)?;
        input[k] = json!(v);
        fs::write(&t, input.to_string())?;
        assert!(load(&home, uid, now()?, false).is_err());
    }
    fs::write(&t, anchor)?;

    assert!(load(&home, uid, grant.expires, false).is_err());
    assert!(load(&home, uid.wrapping_add(1), now()?, false).is_err());
    read()?;
    read()?;
    assert!(read().is_err());
    let file = home.join("policy.lines");
    let prior = fs::read(&file)?;
    provision(&home, dir.path(), addr, 2, false)?;
    assert!(read().is_err());
    let revoked = fs::read(&file)?;
    fs::write(&file, prior)?;
    assert!(read().is_err());
    fs::write(&file, revoked)?;
    provision(&home, dir.path(), addr, 3, true)?;
    read()?;
    fs::remove_file(home.join("peer.der"))?;
    std::os::unix::fs::symlink(peer.join("public.der"), home.join("peer.der"))?;
    assert!(read().is_err());
    Ok(())
}

#[tokio::test]
async fn managed_ready_pair_and_recovery_without_utun() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("client");
    let peer = temp.path().join("gateway");
    let controller = tempfile::tempdir()?;
    fs::set_permissions(controller.path(), fs::Permissions::from_mode(0o700))?;
    identity(&home)?;
    identity(&peer)?;
    let uid = fs::metadata(&home)?.uid();
    let peer_file = home.join("peer.der");
    fs::copy(peer.join("public.der"), &peer_file)?;
    let keys = Credentials::read(&peer, &home.join("public.der"))?;
    let server = keys.listen("127.0.0.1:0".parse()?)?;
    let addr = server.local_addr()?;
    let push = |revision, enabled| provision(&home, controller.path(), addr, revision, enabled);
    let read = |reserve| load(&home, uid, now().unwrap(), reserve);
    push(1, true)?;
    let old = fs::read(home.join("policy.lines"))?;
    fs::write(&peer_file, b"waiting_for_peer")?;
    for _ in 0..4 {
        assert!(read(true).is_err());
    }
    fs::copy(peer.join("public.der"), &peer_file)?;
    read(false)?;
    let access = read(true)?;
    let client = access.keys.dial("127.0.0.1:0".parse()?)?;
    let session = async {
        tokio::try_join!(
            keys.accept(&server),
            access.keys.connect(&client, access.grant.endpoint)
        )
    };
    let pair = timeout(Duration::from_secs(5), session).await??;
    drop(pair);
    push(2, false)?;
    assert!(read(true).is_err());
    fs::write(home.join("policy.lines"), old)?;
    assert!(read(false).is_err());
    push(3, true)?;
    read(true)?;
    Ok(())
}
