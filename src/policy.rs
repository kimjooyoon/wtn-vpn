use super::*;
use lines::{Document, Signer, Store, Text};
use serde::{Deserialize, Serialize};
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
            "invalid_scope_or_reason"
        );
        ensure!(
            Some(self.revision) == previous.map_or(Some(1), |p| p.revision.checked_add(1))
                && previous.is_none_or(
                    |p| p.organization == self.organization && p.issued_at <= self.issued_at
                ),
            "revision_or_organization_mismatch"
        );
        ensure!(
            self.expires_at > self.issued_at && self.expires_at - self.issued_at <= 86400,
            "lease_outside_24h"
        );
        ensure!(
            (1..=512).contains(&self.attempt_limit) && self.grants.len() <= 256,
            "operating_budget_exceeded"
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
                "invalid_identity"
            );
            ensure!(
                devices.insert(&g.device)
                    && networks.insert(u32::from(g.local) >> 2)
                    && peers.insert(&g.peer_sha256),
                "duplicate_identity_peer_or_subnet"
            );
            Route::new(g.local, g.remote)?;
            let ip = g.endpoint.ip().to_canonical();
            ensure!(
                g.endpoint.port() != 0 && !ip.is_unspecified() && !ip.is_multicast(),
                "invalid_endpoint"
            );
            if let std::net::IpAddr::V4(addr) = ip {
                ensure!(
                    u32::from(addr) >> 2 != u32::from(g.local) >> 2 && !addr.is_broadcast(),
                    "endpoint_overlaps_tunnel"
                );
            }
            ensure!(
                (1..=64).contains(&(g.tcp.len() + g.udp.len()))
                    && [&g.tcp, &g.udp]
                        .iter()
                        .all(|v| !v.contains(&0) && v.windows(2).all(|w| w[0] < w[1])),
                "expected_sorted_unique_service_ports"
            );
        }
        ensure!(devices.is_disjoint(&peers), "conflicting_roles");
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
                .context("unexpected_record")?,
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
#[path = "policy_log.rs"]
mod signed;
use signed::{ALG, DOMAIN, KEY, PUBLIC, SIG};

pub fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn archive(bytes: &[u8]) -> Result<Policy> {
    ensure!(
        bytes.len() <= MAX && bytes.ends_with(b"\n"),
        "incomplete_or_oversized_policy_log"
    );
    let mut rows = std::str::from_utf8(bytes)?.lines();
    ensure!(
        rows.next()
            .is_some_and(|l| l.starts_with("key controller "))
            && rows.all(|l| l.starts_with("wtn-vpn/v1 ")),
        "unexpected_authority_or_record"
    );
    let mut snapshot = tempfile::NamedTempFile::new()?;
    snapshot.write_all(bytes)?;
    let mut log =
        Store::<History>::new(snapshot.path().to_str().context("non_utf8_path")?).without_signing();
    log.read()
        .map_err(anyhow::Error::msg)?
        .head
        .clone()
        .context("no_active_revision")
}

#[cfg(any(test, target_os = "macos"))]
pub fn verified(bytes: &[u8], length: usize, digest: &str) -> Result<Policy> {
    ensure!(
        bytes.len() <= MAX
            && bytes.ends_with(b"\n")
            && length > 0
            && bytes.get(..length).is_some_and(|b| b.ends_with(b"\n")
                && b.iter().filter(|x| **x == b'\n').take(2).count() == 2
                && hash(b) == digest),
        "policy_rollback_or_wrong_authority"
    );
    signed::replay(bytes)?.head.context("no_active_revision")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    op: String,
    desired: Option<Policy>,
    plan: Option<String>,
    signature: Option<String>,
    since: Option<String>,
}

pub fn discover() -> Value {
    json!({"schema":schemars::schema_for!(Policy),"version":DOMAIN,"authority":ALG,
        "enroll":{"file":PUBLIC,"raw_public_key_bytes":KEY,"historical":"wtn-vpn/v1","migrate":false},
        "signed":{"input":"utf8(message)","algorithm":ALG,"signature":"lower_hex","bytes":SIG,"key":"external"},
        "encryption":"X25519MLKEM768","max_lease_seconds":86400,
        "limits":{"devices":256,"ports":64,"ledger_bytes":MAX},
        "_links":{"discover":{"op":"discover"},"observe":{"op":"observe"},"watch":{"op":"watch","required":["since"]},
        "plan":{"op":"plan","required":["desired"]},"apply":{"op":"apply","required":["desired","plan","signature"]},
        "recover":{"op":"recover","required":["desired","plan","signature"],"grants":[]}}})
}

pub fn execute(dir: &Path, input: impl Read, now: u64) -> Result<Value> {
    let mut data = Vec::new();
    input.take(262145).read_to_end(&mut data)?;
    ensure!(data.len() <= 262144, "oversized_input");
    let req: Request = serde_json::from_slice(&data)?;
    if req.op == "discover" {
        return Ok(discover());
    }
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir() && m.permissions().mode() & 0o077 == 0,
        "private_controller_directory_required"
    );
    let lock = fs::File::open(dir)?;
    lock.lock()?;
    let path = dir.join("policy.lines");
    let mut bytes = Vec::new();
    if path.try_exists()? {
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            m.is_file() && m.len() > 0 && m.len() <= MAX as u64,
            "log_limit"
        );
        fs::File::open(&path)?
            .take(MAX as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(m.len() == bytes.len() as u64, "log_changed");
    }
    let observe = matches!(req.op.as_str(), "observe" | "watch");
    if bytes.starts_with(b"key ") {
        ensure!(observe, "pqc_enrollment_required");
        let current = archive(&bytes)?;
        let since = hash(&bytes);
        return Ok(
            json!({"version":"wtn-vpn/v1","historical":true,"live":false,"desired":current,
            "changed":req.op != "watch" || req.since.as_ref()!=Some(&since),
            "_links":{"watch":{"op":"watch","since":since}}}),
        );
    }
    let mut log = signed::controller(dir, &mut bytes)?;
    let live = log
        .head
        .as_ref()
        .is_some_and(|p| p.live(now) && !p.grants.is_empty());
    let token = format!("{}/{live}", log.digest());
    let watch = json!({"op":"watch","since":token});
    if req.op == "watch" && req.since.as_deref() == Some(&token) {
        return Ok(json!({"changed":false,"_links":{"watch":watch}}));
    }
    if observe {
        return Ok(
            json!({"version":DOMAIN,"changed":true,"desired":log.head,"live":live,"_links":{"watch":watch,"plan":{"op":"plan"}}}),
        );
    }
    ensure!(
        matches!(req.op.as_str(), "apply" | "recover" | "plan"),
        "unknown_operation"
    );
    let desired = req.desired.context("missing_desired")?;
    ensure!(desired.live(now), "expired_or_future_policy");
    let unchanged = log.head.as_ref() == Some(&desired);
    let op = if desired.grants.is_empty() {
        "recover"
    } else {
        "apply"
    };
    if req.op == "plan" {
        if unchanged {
            return Ok(json!({"changed":false,"_links":{"watch":watch}}));
        }
        let message = log.message(&desired)?;
        ensure!(
            bytes.len() + serde_json::to_vec(&desired)?.len() + 2 * SIG + 6 <= MAX,
            "log_limit"
        );
        directory::check(dir, &desired)?;
        let plan = hash(message.as_bytes());
        return Ok(
            json!({"changed":true,"plan":plan,"message":message,"authority_sha256":hash(&log.key),
            "algorithm":ALG,"required":["signature"],
            "_links":{"next":{"op":op,"plan":plan,"desired":desired},"watch":watch}}),
        );
    }
    ensure!(req.op == op, "wrong_operation");
    let signature = req.signature.context("missing_policy_signature")?;
    let plan = req.plan.context("missing_plan")?;
    if unchanged {
        ensure!(log.last == Some((plan, signature)), "plan_changed");
    } else {
        ensure!(
            hash(log.message(&desired)?.as_bytes()) == plan,
            "plan_changed"
        );
        let row = log.admit(desired.clone(), &signature)?;
        directory::check(dir, &desired)?;
        bytes.extend_from_slice(&row);
        signed::persist(dir, &path, &bytes)?;
    }
    let revision = log.digest();
    Ok(json!({"changed":!unchanged,"revision":desired.revision,
        "anchor":{"organization":desired.organization,"length":bytes.len(),"digest":revision},
        "_links":{"watch":{"op":"watch","since":format!("{revision}/{}",!desired.grants.is_empty())}}}))
}

#[cfg(test)]
#[path = "policy_tests.rs"]
pub(crate) mod tests;
