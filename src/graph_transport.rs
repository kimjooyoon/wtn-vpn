use super::{Directory, authorize, policy};
use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{AUTHORIZATION, CONTENT_ENCODING, HeaderValue},
};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, HandshakeKind, NamedGroup, ProtocolVersion, RootCertStore, client::Resumption,
    pki_types::CertificateDer,
};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use wtn_vpn::{provider, uses_v3_algorithm};

const HOST: &str = "graph.microsoft.com";
const LIMIT: usize = 65536;

fn connector(certs: Vec<CertificateDer<'static>>) -> Result<TlsConnector> {
    let mut store = RootCertStore::empty();
    for der in certs.into_iter().filter(uses_v3_algorithm) {
        store.add(der).context("graph_pq_anchor_invalid")?;
    }
    ensure!(!store.is_empty(), "graph_pq_trust_unavailable");
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.resumption = Resumption::disabled();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn native() -> Result<TlsConnector> {
    ensure!(
        ["SSL_CERT_FILE", "SSL_CERT_DIR"]
            .iter()
            .all(|k| std::env::var_os(k).is_none()),
        "graph_trust_override"
    );
    let roots = rustls_native_certs::load_native_certs();
    ensure!(roots.errors.is_empty(), "graph_native_roots_unavailable");
    connector(roots.certs)
}

async fn read<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    tls: &TlsConnector,
    stream: S,
    path: &str,
    credential: impl FnOnce() -> Result<HeaderValue>,
) -> Result<Value> {
    let socket = tls
        .connect(HOST.try_into()?, stream)
        .await
        .context("graph_pq_handshake")?;
    let (_, peer) = socket.get_ref();
    ensure!(
        peer.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            && matches!(
                peer.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
            && peer.negotiated_key_exchange_group().map(|g| g.name())
                == Some(NamedGroup::secp384r1MLKEM1024)
            && peer.alpn_protocol() == Some(b"http/1.1")
            && peer
                .peer_certificates()
                .is_some_and(|chain| !chain.is_empty() && chain.iter().all(uses_v3_algorithm)),
        "graph_pq_peer_required"
    );
    let (mut sender, conn) = http1::Builder::new()
        .max_buf_size(16384)
        .max_headers(64)
        .handshake(TokioIo::new(socket))
        .await?;
    let mut req = Request::get(format!("/v1.0/{path}"))
        .header(hyper::header::HOST, HOST)
        .header("connection", "close")
        .header("accept", "application/json")
        .body(Empty::<Bytes>::new())?;
    req.headers_mut().insert(AUTHORIZATION, credential()?);
    let driver = tokio::spawn(conn);
    let result = async {
        let res = sender.send_request(req).await?;
        ensure!(
            res.status() == StatusCode::OK && !res.headers().contains_key(CONTENT_ENCODING),
            "graph_unavailable_issuance_denied"
        );
        let mut data = Vec::new();
        let mut body = res.into_body();
        while let Some(frame) = body.frame().await {
            let bytes = frame?
                .into_data()
                .map_err(|_| anyhow::anyhow!("graph_response"))?;
            ensure!(bytes.len() <= LIMIT - data.len(), "graph_response_limit");
            data.extend_from_slice(&bytes);
        }
        Ok(serde_json::from_slice(&data)?)
    }
    .await;
    driver.abort();
    result
}

fn bearer(raw: &str) -> Result<HeaderValue> {
    let text = raw.trim();
    ensure!(
        !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic()),
        "invalid_graph_credential"
    );
    let mut value = HeaderValue::from_str(&format!("Bearer {text}"))?;
    value.set_sensitive(true);
    Ok(value)
}

fn query(
    dir: &Directory,
    p: &policy::Policy,
    token: impl FnOnce() -> Result<String>,
) -> Result<()> {
    let expires = Instant::now() + Duration::from_secs(60);
    let tls = native()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut source = Some(token);
    let mut cached: Option<HeaderValue> = None;
    authorize(dir, p, |path| {
        let until = expires.min(Instant::now() + Duration::from_secs(6));
        let fresh = || ensure_fresh(until);
        runtime.block_on(async {
            fresh()?;
            let result = tokio::time::timeout_at(until.into(), async {
                let stream = TcpStream::connect((HOST, 443))
                    .await
                    .context("graph_unavailable")?;
                read(&tls, stream, path, || {
                    fresh()?;
                    if let Some(value) = &cached {
                        return Ok(value.clone());
                    }
                    let raw = source.take().context("graph_credential_missing")?()?;
                    let value = bearer(&raw)?;
                    fresh()?;
                    cached = Some(value.clone());
                    Ok(value)
                })
                .await
            })
            .await
            .context("graph_evaluation_timeout")??;
            fresh()?;
            Ok(result)
        })
    })
}

fn ensure_fresh(until: Instant) -> Result<()> {
    ensure!(Instant::now() < until, "graph_evaluation_timeout");
    Ok(())
}

pub(super) fn evaluate(
    dir: &Directory,
    p: &policy::Policy,
    token: impl FnOnce() -> Result<String> + Send,
) -> Result<()> {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .spawn_scoped(s, move || query(dir, p, token))?
            .join()
            .map_err(|_| anyhow::anyhow!("graph_unavailable_issuance_denied"))?
    })
}

#[cfg(test)]
#[path = "graph_transport_tests.rs"]
mod tests;
