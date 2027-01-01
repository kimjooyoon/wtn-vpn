use super::*;
use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87, ParsedPublicKey};

pub(super) struct Log {
    pub key: Vec<u8>,
    pub suite: Suite,
    pub head: Option<Policy>,
    pub last: Option<(String, Approval)>,
    authorities: BTreeSet<String>,
    state: Sha256,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Approval {
    Policy(String),
    Rotation {
        signature: String,
        next_public_key: String,
        next_signature: String,
    },
}

impl Approval {
    pub fn new(signature: String, next: Option<String>, proof: Option<String>) -> Result<Self> {
        match (next, proof) {
            (None, None) => Ok(Self::Policy(signature)),
            (Some(next_public_key), Some(next_signature)) => Ok(Self::Rotation {
                signature,
                next_public_key,
                next_signature,
            }),
            _ => anyhow::bail!("rotation_requires_both_signatures"),
        }
    }

    pub fn row_size(suite: Suite, desired: &Policy, next: Option<&str>) -> Result<usize> {
        let placeholder = || "0".repeat(2 * suite.signature);
        let approval = Self::new(
            placeholder(),
            next.map(str::to_owned),
            next.map(|_| placeholder()),
        )?;
        Ok(serde_json::to_vec(&(desired, approval))?.len() + 1)
    }
}

fn hex(value: &str, length: usize) -> Result<Vec<u8>> {
    ensure!(
        !value.bytes().any(|b| b.is_ascii_uppercase()),
        "noncanonical_hex"
    );
    let mut bytes = vec![0; length];
    hex::decode_to_slice(value, &mut bytes).context("invalid_ml_dsa_encoding")?;
    Ok(bytes)
}

fn header(suite: Suite, key: &[u8]) -> String {
    format!(
        "{} {} {}\n",
        suite.domain,
        suite.algorithm,
        lines::to_hex(key)
    )
}

pub(super) fn public_key(suite: Suite, path: &Path) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).context("pqc_enrollment_required")?;
    ensure!(
        meta.is_file() && meta.len() == suite.key as u64 && meta.permissions().mode() & 0o022 == 0,
        "controller_public_key_required"
    );
    let key = fs::read(path)?;
    parse_key(suite, &key)?;
    Ok(key)
}

pub(super) fn controller(dir: &Path, bytes: &mut Vec<u8>) -> Result<Log> {
    let present = |suite: Suite| match fs::symlink_metadata(dir.join(suite.controller)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    };
    let suite = match (present(V3)?, present(V2)?) {
        (true, false) => V3,
        (false, true) => V2,
        (true, true) => anyhow::bail!("ambiguous_pqc_enrollment"),
        _ => anyhow::bail!("pqc_enrollment_required"),
    };
    let root = header(suite, &public_key(suite, &dir.join(suite.controller))?);
    let initial = bytes.is_empty();
    if initial {
        bytes.extend_from_slice(root.as_bytes());
    }
    ensure!(bytes.starts_with(root.as_bytes()), "controller_changed");
    let log = replay(bytes)?;
    ensure!(initial || log.head.is_some(), "no_active_revision");
    Ok(log)
}

pub(super) fn replay(bytes: &[u8]) -> Result<Log> {
    ensure!(
        bytes.len() <= MAX && bytes.ends_with(b"\n"),
        "incomplete_or_oversized_policy_log"
    );
    let mut rows = bytes.split_inclusive(|b| *b == b'\n');
    let first = rows.next().context("missing_controller")?;
    let line = std::str::from_utf8(first)?
        .strip_suffix('\n')
        .context("missing_controller")?;
    let (suite, raw) = [V3, V2]
        .into_iter()
        .find_map(|suite| {
            line.strip_prefix(&format!("{} {} ", suite.domain, suite.algorithm))
                .map(|k| (suite, k))
        })
        .context("pqc_enrollment_required")?;
    let key = hex(raw, suite.key)?;
    parse_key(suite, &key)?;
    let mut log = Log {
        suite,
        authorities: BTreeSet::from([hash(&key)]),
        key,
        head: None,
        last: None,
        state: Sha256::new(),
    };
    log.state.update(first);
    for row in rows {
        let (policy, approval): (Policy, Approval) = serde_json::from_slice(row)?;
        ensure!(
            row == log.apply_record(policy, approval)?,
            "noncanonical_policy_record"
        );
    }
    Ok(log)
}

fn parse_key(suite: Suite, key: &[u8]) -> Result<ParsedPublicKey> {
    ensure!(
        key.len() == suite.key && key.iter().any(|b| *b != 0),
        "invalid_controller"
    );
    let algorithm = match suite {
        V3 => &ML_DSA_87,
        V2 => &ML_DSA_65,
        _ => anyhow::bail!("unknown_suite"),
    };
    ParsedPublicKey::new(algorithm, key).map_err(|_| anyhow::anyhow!("invalid_controller"))
}

pub(super) fn verify(suite: Suite, key: &[u8], message: &str, signature: &str) -> Result<()> {
    let sig = hex(signature, suite.signature)?;
    parse_key(suite, key)?
        .verify_sig(message.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("invalid_policy_signature"))
}

impl Log {
    pub fn digest(&self) -> String {
        lines::to_hex(&self.state.clone().finalize())
    }

    pub fn message(&self, policy: &Policy, next: Option<&str>) -> Result<String> {
        ensure!(self.suite == V3, "historical_only");
        self.record_message(policy, next)
    }

    fn record_message(&self, policy: &Policy, next: Option<&str>) -> Result<String> {
        policy.check(self.head.as_ref())?;
        if let Some(next) = next {
            ensure!(self.suite == V3, "v3_rotation_required");
            let key = hex(next, self.suite.key)?;
            parse_key(self.suite, &key)?;
            ensure!(
                self.head.is_some() && policy.grants.is_empty(),
                "rotation_requires_established_scope_and_empty_grants"
            );
            ensure!(
                !self.authorities.contains(&hash(&key)),
                "fresh_controller_required"
            );
        }
        if self.suite == V3 {
            return Ok(serde_json::to_string(&(
                V3.domain,
                V3.algorithm,
                V3.protocol,
                V3.kx,
                if next.is_some() { "rotate" } else { "policy" },
                self.digest(),
                next,
                policy,
            ))?);
        }
        Ok(serde_json::to_string(&(
            V2.domain,
            V2.algorithm,
            self.digest(),
            policy,
        ))?)
    }

    pub fn admit(&mut self, policy: Policy, approval: Approval) -> Result<Vec<u8>> {
        ensure!(self.suite == V3, "historical_only");
        self.apply_record(policy, approval)
    }

    fn apply_record(&mut self, policy: Policy, approval: Approval) -> Result<Vec<u8>> {
        let (signature, next) = match &approval {
            Approval::Policy(signature) => (signature, None),
            Approval::Rotation {
                signature,
                next_public_key,
                ..
            } => (signature, Some(next_public_key.as_str())),
        };
        let message = self.record_message(&policy, next)?;
        verify(self.suite, &self.key, &message, signature)?;
        let mut row = serde_json::to_vec(&(&policy, &approval))?;
        row.push(b'\n');
        if let Approval::Rotation {
            next_public_key,
            next_signature,
            ..
        } = &approval
        {
            let key = hex(next_public_key, self.suite.key)?;
            verify(self.suite, &key, &message, next_signature)?;
            self.authorities.insert(hash(&key));
            self.key = key;
        }
        self.state.update(&row);
        self.last = Some((hash(message.as_bytes()), approval));
        self.head = Some(policy);
        Ok(row)
    }
}

pub(super) fn persist(dir: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    ensure!(bytes.len() <= MAX, "log_limit");
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}
