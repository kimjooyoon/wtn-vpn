use super::*;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::Write,
    process::{Command, Stdio},
    time::Instant,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    device_id: String,
    user_id: String,
    department: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    organization: String,
    devices: BTreeMap<String, Binding>,
}

fn guid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn get(token: &str, path: &str) -> Result<Value> {
    let url = format!("https://graph.microsoft.com/v1.0/{path}");
    let mut cmd = Command::new("/usr/bin/curl")
        .env_clear()
        .args([
            "-q",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--max-time",
            "6",
            "--max-filesize",
            "65536",
            "--header",
            "@-",
            "--url",
            &url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = writeln!(cmd.stdin.take().unwrap(), "Authorization: Bearer {token}");
    let response = cmd.wait_with_output()?;
    sent?;
    ensure!(
        response.status.success(),
        "graph_unavailable_issuance_denied"
    );
    Ok(serde_json::from_slice(&response.stdout)?)
}

fn authorize(
    dir: &Directory,
    p: &policy::Policy,
    mut fetch: impl FnMut(&str) -> Result<Value>,
) -> Result<()> {
    ensure!(
        dir.organization == p.organization && p.expires_at.saturating_sub(p.issued_at) <= 300,
        "graph_requires_matching_organization_and_lease_of_300s_at_most"
    );
    for g in &p.grants {
        let b = dir.devices.get(&g.device).context("unbound_certificate")?;
        ensure!(
            guid(&b.device_id) && guid(&b.user_id) && b.department == g.department,
            "invalid_device_binding"
        );
        let device = fetch(&format!(
            "deviceManagement/managedDevices/{}?$select=id,userId,operatingSystem,complianceState,managementState",
            b.device_id
        ))?;
        ensure!(
            device["id"] == b.device_id
                && device["userId"] == b.user_id
                && device["operatingSystem"]
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case("macos"))
                && device["complianceState"] == "compliant"
                && device["managementState"] == "managed",
            "intune_denied"
        );
        let user = fetch(&format!(
            "users/{}?$select=id,accountEnabled,department",
            b.user_id
        ))?;
        ensure!(
            user["id"] == b.user_id
                && user["accountEnabled"] == true
                && user["department"] == g.department,
            "entra_denied"
        );
    }
    Ok(())
}

pub fn check(root: &Path, p: &policy::Policy, suite: Suite) -> Result<()> {
    if p.grants.is_empty() {
        return Ok(());
    }
    let file = root.join("bindings.json");
    if let Err(e) = fs::symlink_metadata(&file)
        && e.kind() == std::io::ErrorKind::NotFound
        && !p.organization.starts_with("mdm.")
        && !p.organization.starts_with("entra.")
    {
        return Ok(());
    }
    let private = |path: &Path, max: u64| -> Result<String> {
        let m = fs::symlink_metadata(path)?;
        ensure!(
            m.is_file() && m.len() <= max && m.permissions().mode() & 0o077 == 0,
            "expected_private_graph_configuration"
        );
        Ok(fs::read_to_string(path)?)
    };
    let dir: Directory = serde_json::from_str(&private(&file, 262144)?)?;
    if p.organization.starts_with("mdm.") {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            p.organization == dir.organization && p.live(now) && p.expires_at - p.issued_at <= 300,
            "mdm_scope_or_lifetime"
        );
        let folder = root.join("mdm");
        let meta = fs::symlink_metadata(&folder)?;
        ensure!(
            meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
            "private_mdm_state_required"
        );
        let (name, other) = match suite {
            V2 => ("mdm.db", "mdm-v3.db"),
            V3 => ("mdm-v3.db", "mdm.db"),
            _ => anyhow::bail!("unsupported_mdm_suite"),
        };
        ensure!(
            fs::symlink_metadata(folder.join(other))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "mdm_suite_mismatch"
        );
        // Resolve the platform temporary root before SQLite applies NOFOLLOW.
        // The state directory and database themselves must be regular entries.
        let path = folder.canonicalize()?.join(name);
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            meta.is_file() && meta.permissions().mode() & 0o077 == 0,
            "private_mdm_database_required"
        );
        let mut db = rusqlite::Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        let tx = db.transaction()?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            matches!((suite, version), (V2, 0) | (V3, 3)),
            "mdm_suite_mismatch"
        );
        let (org, dept): (String, String) =
            tx.query_row("SELECT org,dept FROM scope WHERE id=1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        ensure!(org == dir.organization, "mdm_organization_mismatch");
        let mut seen = std::collections::BTreeSet::new();
        for g in &p.grants {
            let b = dir.devices.get(&g.device).context("unbound_vpn_identity")?;
            ensure!(
                b.department == g.department
                    && dept == g.department
                    && !b.user_id.is_empty()
                    && b.device_id.len() == 64
                    && b.device_id.bytes().all(|c| c.is_ascii_hexdigit())
                    && seen.insert(&b.device_id),
                "mdm_binding_mismatch"
            );
            let body: Vec<u8> = tx.query_row(
                "SELECT body FROM devices WHERE pin=? AND length(body)<=16777216",
                [&b.device_id],
                |row| row.get(0),
            )?;
            let d: Value = serde_json::from_slice(&body)?;
            let transport_matches = match suite {
                V3 => d["posture_transport"] == "TLS1.3/secp384r1MLKEM1024/ML-DSA-87",
                V2 => d.get("posture_transport").is_none(),
                _ => false,
            };
            ensure!(
                d["phase"] == "active"
                    && transport_matches
                    && ["expires", "posture_until"]
                        .iter()
                        .all(|k| d[*k].as_u64().is_some_and(|t| t >= p.expires_at)),
                "fresh_wtn_mdm_security_report_required"
            );
        }
        return Ok(());
    }
    let raw = private(&root.join("graph.token"), 32768)?;
    let token = raw.trim();
    ensure!(
        !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()),
        "invalid_graph_credential"
    );
    let start = Instant::now();
    authorize(&dir, p, |path| {
        ensure!(
            start.elapsed() < Duration::from_secs(60),
            "graph_evaluation_timeout"
        );
        get(token, path)
    })?;
    ensure!(
        p.live(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()),
        "expired_during_evaluation"
    );
    Ok(())
}

#[test]
fn mdm_posture_is_bound_to_controller_suite() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let folder = dir.join("mdm");
    fs::create_dir(&folder)?;
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let pin = "a".repeat(64);
    let client = "b".repeat(64);
    let bindings = dir.join("bindings.json");
    fs::write(
        &bindings,
        serde_json::to_vec(&json!({"organization":"mdm.org","devices":{
            (client.as_str()):{"device_id":pin,"user_id":"test","department":"eng"}
        }}))?,
    )?;
    fs::set_permissions(&bindings, fs::Permissions::from_mode(0o600))?;
    let policy: policy::Policy = serde_json::from_value(
        json!({"organization":"mdm.org","reason":"test","revision":1,
        "issued_at":now,"expires_at":now+120,"attempt_limit":2,"grants":[{"device":client,"department":"eng",
        "local":"10.0.0.1","remote":"10.0.0.2","endpoint":"192.0.2.1:443","peer_sha256":"c".repeat(64),
        "tcp":[443],"udp":[]}]}),
    )?;
    let file = folder.join("mdm-v3.db");
    let db = rusqlite::Connection::open(&file)?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    db.execute_batch(
        "CREATE TABLE scope(id,org,dept);
        INSERT INTO scope VALUES (1,'mdm.org','eng');
        CREATE TABLE devices(pin PRIMARY KEY,body);",
    )?;
    let write = |value: &Value| -> Result<()> {
        db.execute(
            "INSERT OR REPLACE INTO devices VALUES (?1,?2)",
            rusqlite::params![pin, serde_json::to_vec(value)?],
        )?;
        Ok(())
    };
    let mut state = json!({"phase":"active","expires":now+360,"posture_until":now+240});
    write(&state)?;
    assert!(check(dir, &policy, V3).is_err());
    db.pragma_update(None, "user_version", 3)?;
    assert!(check(dir, &policy, V3).is_err());
    state["posture_transport"] = json!("TLS1.3/mtls/wtn-mdm/v2");
    write(&state)?;
    assert!(check(dir, &policy, V3).is_err());
    state["posture_transport"] = json!("TLS1.3/secp384r1MLKEM1024/ML-DSA-87");
    write(&state)?;
    check(dir, &policy, V3)?;
    assert!(check(dir, &policy, V2).is_err());
    db.pragma_update(None, "user_version", 0)?;
    assert!(check(dir, &policy, V3).is_err());
    drop(db);
    fs::rename(file, folder.join("mdm.db"))?;
    assert!(check(dir, &policy, V2).is_err());
    Ok(())
}

#[test]
fn directory_requires_both() {
    let d = "11111111-1111-1111-1111-111111111111";
    let u = "22222222-2222-2222-2222-222222222222";
    let pin = "a".repeat(64);
    let dir:Directory=serde_json::from_value(json!({"organization":"org","devices":{(pin.clone()):{"device_id":d,"user_id":u,"department":"dev"}}})).unwrap();
    let p:policy::Policy=serde_json::from_value(json!({"organization":"org","reason":"test","revision":1,"issued_at":100,"expires_at":400,"attempt_limit":2,"grants":[{"device":pin,"department":"dev","local":"10.0.0.1","remote":"10.0.0.2","endpoint":"192.0.2.1:443","peer_sha256":"b".repeat(64),"tcp":[443],"udp":[]}]})).unwrap();
    let dev = json!({"id":d,"userId":u,"operatingSystem":"macOS","managementState":"managed","complianceState":"compliant"});
    let user = json!({"id":u,"department":"dev","accountEnabled":true});
    let test = |dev: &Value, user: &Value| {
        authorize(&dir, &p, |path| {
            Ok(if path.starts_with("users/") {
                user.clone()
            } else {
                dev.clone()
            })
        })
    };
    test(&dev, &user).unwrap();
    for key in [
        "id",
        "userId",
        "operatingSystem",
        "managementState",
        "complianceState",
    ] {
        let mut bad = dev.clone();
        bad[key] = Value::Null;
        assert!(test(&bad, &user).is_err());
    }
    for key in ["id", "department", "accountEnabled"] {
        let mut bad = user.clone();
        bad[key] = json!(false);
        assert!(test(&dev, &bad).is_err());
    }
    assert!(authorize(&dir, &p, |_| anyhow::bail!("offline")).is_err());
}
