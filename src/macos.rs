use super::*;
use std::{io::Write, os::unix::fs::MetadataExt};
use tempfile::NamedTempFile;
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{sleep, timeout},
};

const HOME: &str = "/Library/WTNVPN/config";
const STATUS: &str = "/private/var/run/io.github.kimjooyoon.wtn-vpn.json";

use policy::{Grant, hash};
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    organization: String,
    department: String,
    length: usize,
    digest: String,
    #[serde(default)]
    attempts: u16,
}

type Stamp = Vec<(u64, i64, i64, u64)>;

fn stamp(home: &Path, uid: u32) -> Result<Stamp> {
    [
        "",
        "trust.json",
        "policy.lines",
        "private.key",
        "public.der",
        "peer.der",
    ]
    .iter()
    .map(|name| {
        let path = if name.is_empty() {
            home.to_owned()
        } else {
            home.join(name)
        };
        let m = fs::symlink_metadata(path)?;
        let limit = if *name == "policy.lines" {
            policy::MAX as u64
        } else {
            16384
        };
        ensure!(
            m.uid() == uid
                && m.mode() & 0o077 == 0
                && if name.is_empty() {
                    m.is_dir()
                } else {
                    m.is_file() && m.len() <= limit
                },
            "unsafe managed file"
        );
        Ok((m.ino(), m.ctime(), m.ctime_nsec(), m.len()))
    })
    .collect()
}

struct Access {
    grant: Grant,
    keys: Credentials,
    issued: u64,
    expires: u64,
    stamp: Stamp,
    digest: String,
}

fn load(home: &Path, uid: u32, clock: u64, reserve: bool) -> Result<Access> {
    let lock = fs::File::open(home)?;
    lock.lock()?;
    let before = stamp(home, uid)?;
    let file = home.join("trust.json");
    let mut trust: Trust = serde_json::from_slice(&fs::read(&file)?)?;
    let bytes = fs::read(home.join("policy.lines"))?;
    let p = policy::verified(&bytes, trust.length, &trust.digest)?;
    ensure!(p.organization == trust.organization, "wrong organization");
    let mut changed = bytes.len() != trust.length;
    if changed {
        trust.length = bytes.len();
        trust.digest = hash(&bytes);
        trust.attempts = 0;
    }
    let device = hash(&fs::read(home.join("public.der"))?);
    let grant = p
        .grants
        .iter()
        .find(|g| g.device == device && g.department == trust.department);
    let eligible = p.live(clock) && grant.is_some() && trust.attempts < p.attempt_limit;
    if reserve && eligible {
        trust.attempts += 1;
        changed = true;
    }
    ensure!(
        stamp(home, uid)? == before,
        "policy changed during validation"
    );
    if reserve && changed {
        let mut update = NamedTempFile::new_in(home)?;
        serde_json::to_writer(&mut update, &trust)?;
        update.as_file().sync_all()?;
        update.persist(&file)?;
        lock.sync_all()?;
    }
    ensure!(eligible, "denied, expired or budget exhausted");
    let grant = grant.unwrap().clone();
    let keys = Credentials::read(home, &home.join("peer.der"))?;
    ensure!(keys.peer_id() == grant.peer_sha256, "wrong peer pin");
    let after = stamp(home, uid)?;
    ensure!(before[2..] == after[2..], "managed input changed");
    Ok(Access {
        grant,
        keys,
        issued: p.issued_at,
        expires: p.expires_at,
        stamp: after,
        digest: trust.digest,
    })
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn publish(path: &Path, state: &str) -> Result<()> {
    let mut f = NamedTempFile::new_in(path.parent().unwrap())?;
    writeln!(f, "{}", json!({"state":state,"at":now()?}))?;
    f.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    f.persist(path)?;
    Ok(())
}

fn status(path: &Path, clock: u64) -> Value {
    let fresh = fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(|v| {
            v["at"]
                .as_u64()
                .and_then(|at| clock.checked_sub(at))
                .is_some_and(|age| age <= 15)
        });
    json!({"state":fresh.as_ref().and_then(|v|v["state"].as_str()).unwrap_or("unknown"),
        "_links":{"self":{"argv":["wtn-vpn","mac","status"]}}})
}

async fn connect(access: &Access, path: &Path, delay: &mut u64) -> Result<()> {
    let g = &access.grant;
    let route = Route::new(g.local, g.remote)?;
    let bind = if g.endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let ep = access.keys.dial(bind.parse()?)?;
    publish(path, "connecting")?;
    let tunnel = timeout(
        Duration::from_secs(10),
        access.keys.connect(&ep, g.endpoint),
    )
    .await??;
    let dev = route.device()?;
    let mut flows = flows::Flows::default();
    *delay = 1;
    let pump = tunnel.forward_if(route, &dev, |p, out| {
        flows.allow(g, p, out, std::time::Instant::now())
    });
    tokio::pin!(pump);
    loop {
        publish(path, "up")?;
        tokio::select! {r=&mut pump=>return r,_=sleep(Duration::from_secs(5))=>{}}
    }
}

async fn changed(home: &Path, original: Option<&Stamp>) {
    loop {
        sleep(Duration::from_secs(1)).await;
        if stamp(home, 0).ok().as_ref() != original {
            return;
        }
    }
}

async fn modified(home: &Path, access: &Access) {
    let mut seen = access.stamp.clone();
    loop {
        changed(home, Some(&seen)).await;
        let Ok(next) = stamp(home, 0) else { return };
        if next[1] != seen[1] || next[3..] != seen[3..] {
            return;
        }
        if next[2] != seen[2]
            && !fs::read(home.join("policy.lines")).is_ok_and(|b| hash(&b) == access.digest)
        {
            return;
        }
        seen = next;
    }
}

async fn supervise(home: &Path, path: &Path) -> Result<()> {
    let mut delay = 1;
    loop {
        let state = match load(home, 0, now()?, true) {
            Ok(access) => {
                let until = access.expires.saturating_sub(now()?);
                let invalid = async {
                    loop {
                        if now().map_or(true, |n| n < access.issued || n >= access.expires) {
                            return;
                        }
                        sleep(Duration::from_secs(1)).await;
                    }
                };
                tokio::select! {
                    biased;
                    _=modified(home,&access)=>"reloading",
                    _=invalid=>"denied",
                    _=sleep(Duration::from_secs(until))=>"denied",
                    _=connect(&access,path,&mut delay)=>"retrying"
                }
            }
            Err(_) => "denied",
        };
        publish(path, state)?;
        if state == "reloading" {
            delay = 1;
            continue;
        }
        let current = stamp(home, 0).ok();
        let pause = async {
            loop {
                sleep(Duration::from_secs(5)).await;
                if let Err(error) = publish(path, state) {
                    return error;
                }
            }
        };
        tokio::select! {
            _=changed(home,current.as_ref())=>delay=1,
            _=sleep(Duration::from_secs(delay))=>delay=(delay*2).min(60),
            e=pause=>return Err(e),
        }
    }
}

pub async fn command(action: &str) -> Result<Value> {
    let path = Path::new(STATUS);
    match action {
        "status" => Ok(status(path, now()?)),
        "check" => {
            let Access { keys, .. } = load(Path::new(HOME), 0, now()?, false)?;
            keys.dial("127.0.0.1:0".parse()?)?;
            Ok(json!({"configured":true}))
        }
        "daemon" => {
            let home = Path::new(HOME);
            if !home.try_exists()? {
                identity(home)?;
            }
            let mut stop = signal(SignalKind::terminate())?;
            let mut reload = signal(SignalKind::hangup())?;
            loop {
                tokio::select! {
                    r=supervise(Path::new(HOME),path)=>return r.map(|_|Value::Null),
                    _=stop.recv()=>break,
                    _=tokio::signal::ctrl_c()=>break,
                    _=reload.recv()=>publish(path,"reloading")?,
                }
            }
            publish(path, "down")?;
            Ok(json!({"state":"down"}))
        }
        _ => anyhow::bail!("use wtn-vpn graph mac_profile"),
    }
}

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

#[tokio::test]
#[ignore = "ephemeral macOS runner with utun privileges"]
async fn managed_utun() -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let d = tempfile::tempdir()?;
    let home = d.path().join("client");
    let server = d.path().join("server");
    let path = d.path().join("status");
    identity(&home)?;
    identity(&server)?;
    let keys = Credentials::read(&server, &home.join("public.der"))?;
    let ep = keys.listen("127.0.0.1:0".parse()?)?;
    fs::copy(server.join("public.der"), home.join("peer.der"))?;
    let controller = d.path().join("controller");
    fs::DirBuilder::new().mode(0o700).create(&controller)?;
    provision(&home, &controller, ep.local_addr()?, 1, true)?;
    let route = Route::new("10.243.179.1".parse()?, "10.243.179.2".parse()?)?;
    let waiting = std::cell::Cell::new("accept");
    let exercise = async {
        for i in 0..2 {
            waiting.set("accept");
            let tunnel = keys.accept(&ep).await?;
            waiting.set("status up");
            while status(&path, now()?)["state"] != "up" {
                sleep(Duration::from_millis(50)).await;
            }
            let socket = std::net::UdpSocket::bind("10.243.179.2:0")?;
            let payload = format!("managed-utun-{i}");
            socket.send_to(b"denied", "10.243.179.1:4045")?;
            socket.send_to(payload.as_bytes(), "10.243.179.1:4044")?;
            let mut buf = [0u8; 1500];
            waiting.set("datagram");
            loop {
                let len = tunnel.recv(route, &mut buf).await?;
                ensure!(!buf[..len].ends_with(b"denied"), "blocked port forwarded");
                if buf[..len].ends_with(payload.as_bytes()) {
                    break;
                }
            }
            if i == 1 {
                provision(&home, &controller, ep.local_addr()?, 2, false)?;
                waiting.set("status denied");
                timeout(Duration::from_secs(5), async {
                    while status(&path, now().unwrap())["state"] != "denied" {
                        sleep(Duration::from_millis(30)).await;
                    }
                })
                .await?;
                waiting.set("session end");
                ensure!(
                    timeout(Duration::from_secs(5), tunnel.recv(route, &mut buf))
                        .await?
                        .is_err(),
                    "session survived revocation"
                );
                ensure!(
                    timeout(Duration::from_secs(2), ep.accept()).await.is_err(),
                    "revoked device reconnected"
                );
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        r=supervise(&home,&path)=>r,
        result=timeout(Duration::from_secs(45),exercise)=>result.map_err(anyhow::Error::from).and_then(|r|r).with_context(||format!("waiting for {}",waiting.get())),
    }
}

#[cfg(test)]
fn provision(
    home: &Path,
    controller: &Path,
    addr: SocketAddr,
    revision: u64,
    enabled: bool,
) -> Result<()> {
    let clock = now()?;
    let grant = json!({"device":hash(&fs::read(home.join("public.der"))?),"department":"dev","local":"10.243.179.2","remote":"10.243.179.1","endpoint":addr,"peer_sha256":hash(&fs::read(home.join("peer.der"))?),"tcp":[443],"udp":[4044]});
    let desired = json!({"revision":revision,"issued_at":clock,"expires_at":clock+300,"organization":"org","attempt_limit":3,"reason":"test","grants":if enabled{vec![grant]}else{vec![]}});
    let plan = policy::execute(
        controller,
        json!({"op":"plan","desired":desired})
            .to_string()
            .as_bytes(),
        clock,
    )?;
    let mut applied = policy::execute(
        controller,
        plan["_links"]["next"].to_string().as_bytes(),
        clock,
    )?;
    let write = |name: &str, b: &[u8]| -> Result<()> {
        let mut f = NamedTempFile::new_in(home)?;
        f.write_all(b)?;
        f.persist(home.join(name))?;
        Ok(())
    };
    if revision == 1 {
        applied["anchor"]["department"] = json!("dev");
        write("trust.json", applied["anchor"].to_string().as_bytes())?;
    }
    write("policy.lines", &fs::read(controller.join("policy.lines"))?)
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
