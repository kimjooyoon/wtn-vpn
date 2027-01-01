mod directory;
#[cfg(any(test, target_os = "macos"))]
mod flows;
#[cfg(target_os = "macos")]
mod macos;
mod policy;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use wtn_vpn::{Credentials, Route, Suite, V2, V3, identity};

fn graph(id: Option<&str>) -> Result<Value> {
    let graph: Value = serde_json::from_str(include_str!("../spec/graph.json"))?;
    let nodes = graph["nodes"].as_array().unwrap();
    let links = |n: &Value| json!({"href":format!("vpn:{}",n["id"].as_str().unwrap()),"argv":["wtn-vpn","graph",n["id"]],"op":n["op"]});
    let Some(id) = id else {
        return Ok(
            json!({"protocol":V3.protocol,"kx":V3.kx,"authentication":V3.algorithm,
                "existing":{"protocol":V2.protocol,"kx":V2.kx,"authentication":V2.algorithm},
                "fallback":false,"mtu":wtn_vpn::MTU,"_links":{"tasks":nodes.iter().map(links).collect::<Vec<_>>()}}),
        );
    };
    let current = nodes
        .iter()
        .find(|n| n["id"] == id)
        .context("unknown_node")?;
    let requires = |n: &Value, k: &str| {
        n["in"]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v == k))
    };
    Ok(json!({"node":current,"_links":{
        "requires":nodes.iter().filter(|n|requires(current,n["id"].as_str().unwrap())).map(links).collect::<Vec<_>>(),
        "enables":nodes.iter().filter(|n|requires(n,id)).map(links).collect::<Vec<_>>(),
        "home":{"argv":["wtn-vpn"]}}}))
}

async fn run() -> Result<Value> {
    let args: Vec<_> = env::args().skip(1).collect();
    let v: Vec<_> = args.iter().map(String::as_str).collect();
    if cfg!(feature = "managed") {
        match v.as_slice() {
            [] => {
                return Ok(
                    json!({"managed":true,"_links":{"observe":{"argv":["wtn-vpn","mac","status"]}}}),
                );
            }
            ["graph", "mac_status"] | ["mac", "daemon" | "status" | "check"] => {}
            _ => anyhow::bail!("managed_endpoint_policy_required"),
        }
    }
    match v.as_slice() {
        ["control"] => Ok(policy::discover()),
        ["control", dir] => policy::execute(
            Path::new(dir),
            std::io::stdin().lock(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        ),
        #[cfg(target_os = "macos")]
        ["mac", action] => macos::command(action).await,
        [] | ["graph"] => graph(None),
        ["graph", id] => graph(Some(id)),
        ["identity", dir] => {
            let dir = Path::new(dir);
            identity(dir)?;
            let public = dir.join("public.der");
            Ok(
                json!({"public":public,"peer":format!("{:x}",Sha256::digest(fs::read(&public)?)),
                    "authentication":V3.algorithm,"kx":V3.kx,"protocol":V3.protocol,
                    "_links":{"next":{"argv":["wtn-vpn","graph","listen"]}}}),
            )
        }
        [
            role @ ("listen" | "connect"),
            dir,
            cert,
            local,
            remote,
            addr,
            rest @ ..,
        ] => {
            ensure!(
                rest.is_empty() || (*role == "listen" && rest.len() == 1),
                "optional_trusted_pass_file_is_listener_only"
            );
            let route = Route::new(local.parse()?, remote.parse()?)?;
            let credentials = Credentials::read(Path::new(dir), Path::new(cert))?;
            let address: SocketAddr = addr.parse()?;
            let deadline = if let Some(path) = rest.first() {
                let meta = fs::symlink_metadata(path)?;
                ensure!(
                    meta.is_file() && meta.len() <= 65536 && meta.permissions().mode() & 0o077 == 0,
                    "expected_operator_only_pass_file"
                );
                let grant = fs::read(path)?;
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let duration = policy::lease(Path::new(dir), &grant, &credentials, now)?;
                Some(tokio::time::Instant::now() + duration)
            } else {
                ensure!(
                    *role != "listen" || !policy::pass_pinned(Path::new(dir))?,
                    "signed_pass_required"
                );
                None
            };
            let forward = async {
                let endpoint = if *role == "listen" {
                    credentials.listen(address)?
                } else {
                    credentials.dial(
                        if address.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        }
                        .parse()?,
                    )?
                };
                let tunnel = if *role == "listen" {
                    let tunnel = credentials.accept(&endpoint).await?;
                    // One session per process: nobody asks for the next one, so none is kept.
                    endpoint.set_server_config(None);
                    tunnel
                } else {
                    credentials.connect(&endpoint, address).await?
                };
                let dev = route.device()?;
                println!(
                    "{}",
                    json!({"state":"up","peer":credentials.peer_id(),"kx":credentials.suite().kx,
                        "authentication":credentials.suite().algorithm,"protocol":credentials.suite().protocol,
                        "local":local,"remote":remote})
                );
                tunnel.forward(route, &dev).await
            };
            tokio::select! {
                result=forward=>result?,
                signal=tokio::signal::ctrl_c()=>signal?,
                _=async{match deadline{Some(t)=>tokio::time::sleep_until(t).await,None=>std::future::pending().await}}=>{}
            }
            Ok(json!({"state":"down"}))
        }
        _ => anyhow::bail!("no_call"),
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(v) => {
            println!("{v}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", fault(&e));
            std::process::ExitCode::FAILURE
        }
    }
}

// Own errors are codes, what others say is in `said`.
fn fault(error: &anyhow::Error) -> Value {
    let text = error.to_string();
    let is_code = text
        .bytes()
        .all(|b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit());
    let cause = error.root_cause();
    let code = if is_code {
        &*text
    } else if cause.is::<std::io::Error>() {
        "io"
    } else if cause.is::<serde_json::Error>() {
        "json"
    } else {
        "failed"
    };
    let mut fault = json!({"error":code,"_links":{"home":{"argv":["wtn-vpn"]}}});
    let said = if is_code {
        cause.to_string()
    } else {
        format!("{error:#}")
    };
    if said != code {
        fault["said"] = said.into();
    }
    fault
}
