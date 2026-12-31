use super::*;
use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};

pub(super) const DOMAIN: &str = "wtn-vpn/v2";
pub(super) const ALG: &str = "ML-DSA-65";
pub(super) const PUBLIC: &str = "controller.ml65.pub";
pub(super) const KEY: usize = 1952;
pub(super) const SIG: usize = 3309;

pub(super) struct Log {
    pub key: [u8; KEY],
    pub head: Option<Policy>,
    pub last: Option<(String, String)>,
    state: Sha256,
}

fn hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    ensure!(
        !value.bytes().any(|b| b.is_ascii_uppercase()),
        "noncanonical_hex"
    );
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).context("invalid_ml_dsa_65_encoding")?;
    Ok(bytes)
}

fn header(key: &[u8]) -> String {
    format!("{DOMAIN} {ALG} {}\n", lines::to_hex(key))
}

pub(super) fn controller(dir: &Path, bytes: &mut Vec<u8>) -> Result<Log> {
    let path = dir.join(PUBLIC);
    let meta = fs::symlink_metadata(&path).context("pqc_enrollment_required")?;
    ensure!(
        meta.is_file() && meta.len() == KEY as u64 && meta.permissions().mode() & 0o022 == 0,
        "controller_public_key_required"
    );
    let key = fs::read(path)?;
    ensure!(
        key.len() == KEY && key.iter().any(|b| *b != 0),
        "invalid_controller"
    );
    let initial = bytes.is_empty();
    if initial {
        bytes.extend_from_slice(header(&key).as_bytes());
    }
    let log = replay(bytes)?;
    ensure!(log.key.as_slice() == key, "controller_changed");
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
    let key = hex::<KEY>(
        std::str::from_utf8(first)?
            .strip_prefix(DOMAIN)
            .and_then(|s| s.strip_prefix(' '))
            .and_then(|s| s.strip_prefix(ALG))
            .and_then(|s| s.strip_prefix(' '))
            .and_then(|s| s.strip_suffix('\n'))
            .context("pqc_enrollment_required")?,
    )?;
    ensure!(key.iter().any(|b| *b != 0), "invalid_controller");
    let mut log = Log {
        key,
        head: None,
        last: None,
        state: Sha256::new(),
    };
    log.state.update(first);
    for row in rows {
        let (policy, signature): (Policy, &str) = serde_json::from_slice(row)?;
        ensure!(
            row == log.admit(policy, signature)?,
            "noncanonical_policy_record"
        );
    }
    Ok(log)
}

impl Log {
    pub fn digest(&self) -> String {
        lines::to_hex(&self.state.clone().finalize())
    }

    pub fn message(&self, policy: &Policy) -> Result<String> {
        policy.check(self.head.as_ref())?;
        Ok(serde_json::to_string(&(
            DOMAIN,
            ALG,
            self.digest(),
            policy,
        ))?)
    }

    pub fn admit(&mut self, policy: Policy, signature: &str) -> Result<Vec<u8>> {
        let message = self.message(&policy)?;
        let sig = hex::<SIG>(signature)?;
        UnparsedPublicKey::new(&ML_DSA_65, &self.key)
            .verify(message.as_bytes(), &sig)
            .map_err(|_| anyhow::anyhow!("invalid_policy_signature"))?;
        let mut row = serde_json::to_vec(&(&policy, signature))?;
        row.push(b'\n');
        self.state.update(&row);
        self.last = Some((hash(message.as_bytes()), signature.into()));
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
