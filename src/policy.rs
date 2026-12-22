use super::*;
use lines::{Document, Signer, Store, Text};
use serde::{Deserialize, Serialize};
#[cfg(any(test, target_os = "macos"))]
use std::io::Write;
use std::{collections::BTreeSet, io::Read, net::Ipv4Addr};
pub const MAX: usize = 16 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub device: String,
    pub department: String,
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub endpoint: SocketAddr,
    pub peer_sha256: String,
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub organization: String,
    pub revision: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub reason: String,
    pub attempt_limit: u16,
    pub grants: Vec<Grant>,
}

fn label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
fn pin(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Policy {
    fn check(&self, previous: Option<&Self>) -> Result<()> {
        ensure!(
            label(&self.organization) && label(&self.reason),
            "invalid scope or reason"
        );
        ensure!(
            self.revision == previous.map_or(1, |p| p.revision.saturating_add(1))
                && previous.is_none_or(
                    |p| p.organization == self.organization && p.issued_at <= self.issued_at
                ),
            "revision or organization mismatch"
        );
        ensure!(
            self.expires_at > self.issued_at && self.expires_at - self.issued_at <= 86400,
            "lease outside 24h"
        );
        ensure!(
            (1..=512).contains(&self.attempt_limit) && self.grants.len() <= 256,
            "operating budget exceeded"
        );
        let mut devices = BTreeSet::new();
        let mut networks = BTreeSet::new();
        let mut peers = BTreeSet::new();
        for g in &self.grants {
            ensure!(
                label(&g.department)
                    && pin(&g.device)
                    && pin(&g.peer_sha256)
                    && g.device != g.peer_sha256,
                "invalid identity"
            );
            ensure!(
                devices.insert(&g.device)
                    && networks.insert(u32::from(g.local) >> 2)
                    && peers.insert(&g.peer_sha256),
                "duplicate identity, peer or subnet"
            );
            Route::new(g.local, g.remote)?;
            let ip = g.endpoint.ip().to_canonical();
            ensure!(
                g.endpoint.port() != 0 && !ip.is_unspecified() && !ip.is_multicast(),
                "invalid endpoint"
            );
            if let std::net::IpAddr::V4(addr) = ip {
                ensure!(
                    u32::from(addr) >> 2 != u32::from(g.local) >> 2 && !addr.is_broadcast(),
                    "endpoint overlaps tunnel"
                );
            }
            ensure!(
                (1..=64).contains(&(g.tcp.len() + g.udp.len()))
                    && [&g.tcp, &g.udp]
                        .iter()
                        .all(|v| !v.contains(&0) && v.windows(2).all(|w| w[0] < w[1])),
                "expected sorted unique service ports"
            );
        }
        ensure!(devices.is_disjoint(&peers), "conflicting roles");
        Ok(())
    }
    pub fn live(&self, now: u64) -> bool {
        self.issued_at <= now && now < self.expires_at
    }
}

struct History {
    text: Text,
    head: Option<Policy>,
}
impl History {
    fn next(&self, line: &str) -> Result<Policy> {
        let p: Policy = serde_json::from_str(
            line.strip_prefix("wtn-vpn/v1 ")
                .context("unexpected record")?,
        )?;
        p.check(self.head.as_ref())?;
        Ok(p)
    }
}
impl Document for History {
    fn new(text: Text) -> Self {
        Self { text, head: None }
    }
    fn text(&mut self) -> &mut Text {
        &mut self.text
    }
    fn signer<'a>(&self, _: &'a str) -> Signer<'a> {
        Signer::Admin
    }
    fn check(&self, line: &str) -> Result<(), String> {
        self.next(line).map(|_| ()).map_err(|e| e.to_string())
    }
    fn add(&mut self, _: u64, line: &str) -> Result<(), String> {
        self.head = Some(self.next(line).map_err(|e| e.to_string())?);
        Ok(())
    }
}
fn store(file: &Path, keys: &Path) -> Result<Store<History>> {
    Ok(Store::with_keys(file.to_str().context("non UTF8 path")?, keys.to_owned()).with_sync())
}
pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn records(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= MAX && bytes.ends_with(b"\n"),
        "incomplete or oversized policy log"
    );
    let mut lines = std::str::from_utf8(bytes)?.lines();
    ensure!(
        lines
            .next()
            .is_some_and(|l| l.starts_with("key controller "))
            && lines.all(|l| l.starts_with("wtn-vpn/v1 ")),
        "unexpected authority or record"
    );
    Ok(())
}
#[cfg(any(test, target_os = "macos"))]
pub fn verified(bytes: &[u8], length: usize, digest: &str) -> Result<Policy> {
    ensure!(
        length > 0
            && bytes
                .get(..length)
                .is_some_and(|b| b.ends_with(b"\n") && hash(b) == digest),
        "policy rollback or wrong authority"
    );
    records(bytes)?;
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(bytes)?;
    let mut log = store(snapshot.path(), snapshot.path())?;
    log.read()
        .map_err(anyhow::Error::msg)?
        .head
        .clone()
        .context("no active revision")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    desired: Option<Policy>,
    plan: Option<String>,
    since: Option<String>,
}

pub fn discover() -> Value {
    json!({"schema":schemars::schema_for!(Policy),"version":"wtn-vpn/v1","authority":"lines/controller","encryption":"X25519MLKEM768","max_lease_seconds":86400,
    "limits":{"devices":256,"ports":64,"ledger_bytes":MAX},"_links":{"discover":{"op":"discover"},"observe":{"op":"observe"},"plan":{"op":"plan","required":["desired"]},"apply":{"op":"apply","required":["desired","plan"]},"watch":{"op":"watch","required":["since"]},"recover":{"op":"recover","required":["desired","plan"],"grants":[]}}})
}

pub fn execute(dir: &Path, input: impl Read, now: u64) -> Result<Value> {
    let mut data = Vec::new();
    input.take(262145).read_to_end(&mut data)?;
    ensure!(data.len() <= 262144, "oversized input");
    let req: Request = serde_json::from_slice(&data)?;
    if req.op == "discover" {
        return Ok(discover());
    }
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir() && m.permissions().mode() & 0o077 == 0,
        "private controller directory required"
    );
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let path = dir.join("policy.lines");
    let mut log = store(&path, &dir.join("keys"))?;
    let (current, base) = if path.try_exists()? {
        ensure!(fs::metadata(&path)?.len() <= MAX as u64, "log limit");
        records(&fs::read(&path)?)?;
        let (doc, base) = log.read_versioned().map_err(anyhow::Error::msg)?;
        (doc.head.clone(), base)
    } else {
        (None, String::new())
    };
    let live = current
        .as_ref()
        .is_some_and(|p| p.live(now) && !p.grants.is_empty());
    let token = format!("{base}/{live}");
    let watch = json!({"op":"watch","since":token});
    if req.op == "watch" && req.since.as_deref() == Some(&token) {
        return Ok(json!({"changed":false,"_links":{"watch":watch}}));
    }
    if req.op == "observe" || req.op == "watch" {
        return Ok(
            json!({"changed":true,"desired":current,"live":live,"_links":{"watch":watch,"plan":{"op":"plan"}}}),
        );
    }
    ensure!(
        matches!(req.op.as_str(), "apply" | "recover" | "plan"),
        "unknown operation"
    );
    let desired = req.desired.context("missing desired")?;
    ensure!(desired.live(now), "expired or future policy");
    let unchanged = current.as_ref() == Some(&desired);
    if !unchanged {
        desired.check(current.as_ref())?;
        directory::check(dir, &desired)?;
    }
    let line = format!("wtn-vpn/v1 {}", serde_json::to_string(&desired)?);
    let plan = hash(&serde_json::to_vec(&(&base, &line))?);
    let op = if desired.grants.is_empty() {
        "recover"
    } else {
        "apply"
    };
    if req.op == "plan" {
        return Ok(
            json!({"changed":!unchanged,"plan":plan,"_links":{"next":{"op":op,"plan":plan,"desired":desired},"watch":watch}}),
        );
    }
    ensure!(req.op == op, "wrong operation");
    if !unchanged {
        ensure!(req.plan.as_deref() == Some(&plan), "plan changed");
        let size = if path.try_exists()? {
            fs::metadata(&path)?.len()
        } else {
            0
        };
        ensure!(size + line.len() as u64 + 512 <= MAX as u64, "log limit");
        let rev = if base.is_empty() {
            ensure!(
                log.key("controller").map_err(anyhow::Error::msg)?.1,
                "controller missing"
            );
            log.read_versioned().map_err(anyhow::Error::msg)?.1
        } else {
            base.clone()
        };
        log.add_at(&line, &rev).map_err(anyhow::Error::msg)?;
    }
    let bytes = fs::read(&path)?;
    let revision = log.read_versioned().map_err(anyhow::Error::msg)?.1;
    Ok(
        json!({"changed":!unchanged,"revision":desired.revision,"anchor":{"organization":desired.organization,"length":bytes.len(),"digest":hash(&bytes)},"_links":{"watch":{"op":"watch","since":format!("{revision}/{}",!desired.grants.is_empty())}}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_transitions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let run = |r: &Value, now| execute(dir.path(), r.to_string().as_bytes(), now);
        let mut desired = json!({"organization":"org","revision":1,"issued_at":10,"expires_at":50,"attempt_limit":4,"reason":"hire","grants":[{"department":"dev","device":"a".repeat(64),"peer_sha256":"b".repeat(64),"local":"10.0.0.2","remote":"10.0.0.1","endpoint":"192.0.2.1:443","tcp":[443],"udp":[]}]});
        let plan = |p: &Value| {
            run(&json!({"op":"plan","desired":p}), 11).map(|v| v["_links"]["next"].clone())
        };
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
}
