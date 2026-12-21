use super::*;
use std::{
    io::{Read, Write},
    net::Ipv4Addr,
    os::unix::fs::MetadataExt,
};
use tempfile::NamedTempFile;
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{Instant, sleep, timeout},
};

const HOME: &str = "/Library/WTNVPN/config";
const STATUS: &str = "/private/var/run/io.github.kimjooyoon.wtn-vpn.json";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    local: Ipv4Addr,
    remote: Ipv4Addr,
    endpoint: SocketAddr,
    peer_sha256: String,
}

impl Profile {
    fn parse(input: impl Read) -> Result<Self> {
        let mut bytes = Vec::new();
        input.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4096, "profile exceeds 4096 bytes");
        let p: Self = serde_json::from_slice(&bytes)?;
        p.route()?;
        ensure!(
            p.peer_sha256.len() == 64
                && p.peer_sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "expected lowercase SHA256"
        );
        let ip = p.endpoint.ip();
        ensure!(
            p.endpoint.port() != 0 && !ip.is_unspecified() && !ip.is_multicast(),
            "invalid endpoint"
        );
        if let std::net::IpAddr::V4(addr) = ip.to_canonical() {
            ensure!(
                u32::from(addr) >> 2 != u32::from(p.local) >> 2 && !addr.is_broadcast(),
                "endpoint overlaps tunnel or broadcast"
            );
        }
        Ok(p)
    }
    fn route(&self) -> Result<Route> {
        Route::new(self.local, self.remote)
    }
}

fn load(home: &Path, uid: u32) -> Result<(Profile, Credentials)> {
    for name in ["", "profile.json", "private.key", "public.der", "peer.der"] {
        let path = if name.is_empty() {
            home.to_owned()
        } else {
            home.join(name)
        };
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.uid() == uid
                && m.mode() & 0o077 == 0
                && if name.is_empty() {
                    m.is_dir()
                } else {
                    m.is_file() && m.len() <= 16384
                },
            "unsafe managed file"
        );
    }
    let p = Profile::parse(fs::File::open(home.join("profile.json"))?)?;
    let keys = Credentials::read(home, &home.join("peer.der"))?;
    ensure!(keys.peer_id() == p.peer_sha256, "wrong peer pin");
    Ok((p, keys))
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
        "_links":{"profile":{"argv":["wtn-vpn","graph","mac_profile"]}}})
}

async fn connect(p: Profile, keys: Credentials, path: &Path, delay: &mut u64) -> Result<()> {
    let route = p.route()?;
    let bind = if p.endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let ep = keys.dial(bind.parse()?)?;
    publish(path, "connecting")?;
    let tunnel = timeout(Duration::from_secs(10), keys.connect(&ep, p.endpoint)).await??;
    let dev = route.device()?;
    *delay = 1;
    let pump = tunnel.forward(route, &dev);
    tokio::pin!(pump);
    loop {
        publish(path, "up")?;
        tokio::select! {
            r=&mut pump=>return r,
            _=sleep(Duration::from_secs(5))=>{}
        }
    }
}

async fn supervise(home: &Path, path: &Path) -> Result<()> {
    let mut delay = 1;
    loop {
        let state = match load(home, 0) {
            Ok((p, keys)) => {
                let result = connect(p, keys, path, &mut delay).await;
                if result.is_err() { "retrying" } else { "down" }
            }
            Err(_) => "unconfigured",
        };
        let until = Instant::now() + Duration::from_secs(delay);
        while Instant::now() < until {
            publish(path, state)?;
            sleep((until - Instant::now()).min(Duration::from_secs(5))).await;
        }
        delay = (delay * 2).min(60);
    }
}

pub async fn command(action: &str) -> Result<Value> {
    let path = Path::new(STATUS);
    match action {
        "validate" => {
            let p = Profile::parse(std::io::stdin().lock())?;
            Ok(json!({"valid":true,"peer_sha256":p.peer_sha256}))
        }
        "status" => Ok(status(path, now()?)),
        "check" => {
            let (_, keys) = load(Path::new(HOME), 0)?;
            keys.dial("127.0.0.1:0".parse()?)?;
            Ok(json!({"configured":true}))
        }
        "daemon" => {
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
fn managed_profile() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("config");
    identity(&home).unwrap();
    let uid = fs::metadata(&home).unwrap().uid();
    let peer = home.join("peer.der");
    let server = dir.path().join("server");
    identity(&server).unwrap();
    fs::copy(server.join("public.der"), &peer).unwrap();
    let pin = format!("{:x}", Sha256::digest(fs::read(&peer).unwrap()));
    let mut p = json!({"local":"10.44.0.2","remote":"10.44.0.1","endpoint":"192.0.2.1:4044","peer_sha256":pin});
    let config = home.join("profile.json");
    fs::write(&config, p.to_string()).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    load(&home, uid).unwrap();
    assert!(load(&home, uid.wrapping_add(1)).is_err());
    for (k, v) in [
        ("local", "10.44.0.1"),
        ("endpoint", "10.44.0.3:10"),
        ("endpoint", "[::]:0"),
        ("peer_sha256", "bad"),
        ("command", "run"),
    ] {
        let mut invalid = p.clone();
        invalid[k] = json!(v);
        assert!(Profile::parse(invalid.to_string().as_bytes()).is_err());
    }
    p["peer_sha256"] = json!("0".repeat(64));
    fs::write(&config, p.to_string()).unwrap();
    assert!(load(&home, uid).is_err());
    fs::remove_file(&peer).unwrap();
    std::os::unix::fs::symlink(server.join("public.der"), &peer).unwrap();
    p["peer_sha256"] = json!(pin);
    fs::write(config, p.to_string()).unwrap();
    assert!(load(&home, uid).is_err());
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
    let d = tempfile::tempdir()?;
    let home = d.path().join("client");
    let server = d.path().join("server");
    let path = d.path().join("status");
    identity(&home)?;
    identity(&server)?;
    let keys = Credentials::read(&server, &home.join("public.der"))?;
    let ep = keys.listen("127.0.0.1:0".parse()?)?;
    fs::copy(server.join("public.der"), home.join("peer.der"))?;
    let pin = format!("{:x}", Sha256::digest(fs::read(home.join("peer.der"))?));
    let profile = json!({"local":"10.243.179.2","remote":"10.243.179.1","endpoint":ep.local_addr()?,"peer_sha256":pin});
    let config = home.join("profile.json");
    fs::write(&config, profile.to_string())?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let route = Route::new("10.243.179.1".parse()?, "10.243.179.2".parse()?)?;
    let exercise = async {
        for i in 0..2 {
            let tunnel = keys.accept(&ep).await?;
            while status(&path, now()?)["state"] != "up" {
                sleep(Duration::from_millis(50)).await;
            }
            let socket = std::net::UdpSocket::bind("10.243.179.2:0")?;
            let payload = format!("managed-utun-{i}");
            socket.send_to(payload.as_bytes(), "10.243.179.1:4044")?;
            let mut buf = [0u8; 1500];
            loop {
                let len = tunnel.recv(route, &mut buf).await?;
                if buf[..len].ends_with(payload.as_bytes()) {
                    break;
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        r=supervise(&home,&path)=>r,
        result=timeout(Duration::from_secs(45),exercise)=>result?,
    }
}
