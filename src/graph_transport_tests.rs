use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ML_DSA_65, PKCS_ML_DSA_87,
};
use rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer};
use std::cell::Cell;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

fn root() -> Result<(CertificateDer<'static>, Issuer<'static, KeyPair>)> {
    let mut ca = CertificateParams::new(Vec::new())?;
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    Ok((ca.self_signed(&key)?.der().clone(), Issuer::new(ca, key)))
}

fn pair(mode: &str) -> Result<(TlsConnector, TlsAcceptor)> {
    let (anchor, issuer) = root()?;
    let key = KeyPair::generate_for(match mode {
        "ml65" => &PKCS_ML_DSA_65,
        "classical" => &PKCS_ECDSA_P256_SHA256,
        _ => &PKCS_ML_DSA_87,
    })?;
    let host = if mode == "name" {
        "other.invalid"
    } else {
        HOST
    };
    let mut leaf = CertificateParams::new(vec![host.to_string()])?;
    if mode == "expired" {
        leaf.not_after = rcgen::date_time_ymd(2001, 1, 1)
    }
    let mut chain = vec![leaf.signed_by(&key, &issuer)?.der().clone()];
    if mode == "extra" {
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        chain.push(
            CertificateParams::new(vec![])?
                .self_signed(&other)?
                .der()
                .clone(),
        );
    }
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![match mode {
        "x25519" => aws_lc_rs::kx_group::X25519,
        "hybrid768" => aws_lc_rs::kx_group::X25519MLKEM768,
        _ => aws_lc_rs::kx_group::SECP384R1MLKEM1024,
    }];
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, PrivatePkcs8KeyDer::from(key.serialize_der()).into())?;
    if mode != "missing_alpn" {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()]
    }
    let trust = if mode == "untrusted" {
        root()?.0
    } else {
        anchor
    };
    Ok((connector(vec![trust])?, TlsAcceptor::from(Arc::new(cfg))))
}

#[test]
fn trust_requires_ml87() {
    assert!(connector(Vec::new()).is_err());
    for alg in [
        &PKCS_ML_DSA_65,
        &PKCS_ECDSA_P256_SHA256,
        &rcgen::PKCS_ML_DSA_44,
    ] {
        let key = KeyPair::generate_for(alg).unwrap();
        let cert = CertificateParams::new(Vec::new())
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert!(connector(vec![cert.der().clone()]).is_err());
    }
}

#[tokio::test]
async fn no_private_input_before_transport() -> Result<()> {
    for mode in [
        "untrusted",
        "expired",
        "name",
        "x25519",
        "hybrid768",
        "ml65",
        "classical",
        "missing_alpn",
        "extra",
    ] {
        let (tls, server) = pair(mode)?;
        let (a, b) = duplex(65536);
        let calls = Cell::new(0);
        let request = read(&tls, a, "users/fixture", || {
            calls.set(1);
            Ok(HeaderValue::from_static("test"))
        });
        let observe = async {
            if let Ok(mut stream) = server.accept(b).await {
                let mut bytes = [0u8; 1];
                assert_eq!(stream.read(&mut bytes).await.unwrap_or(0), 0, "{mode}");
            }
        };
        timeout(Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(request, observe);
            assert!(result.is_err(), "{mode}");
            assert_eq!(calls.get(), 0, "{mode}");
        })
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn graph_is_one_bounded_read() -> Result<()> {
    let (tls, server) = pair("ok")?;
    for (status, size, pass) in [
        (200, 2, true),
        (200, LIMIT, true),
        (200, LIMIT + 1, false),
        (302, 2, false),
        (401, 2, false),
    ] {
        let (a, b) = duplex(131072);
        let calls = Cell::new(0);
        let request = read(&tls, a, "users/fixture", || {
            calls.set(calls.get() + 1);
            Ok(HeaderValue::from_static("Bearer fixture"))
        });
        let serve = async {
            let mut stream = server.accept(b).await.unwrap();
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                buf.push(stream.read_u8().await.unwrap());
                assert!(buf.len() < 1024)
            }
            let head = String::from_utf8(buf).unwrap().to_ascii_lowercase();
            assert!(head.starts_with("get /v1.0/users/fixture http/1.1\r\n"));
            assert!(head.contains("\r\nhost: graph.microsoft.com\r\n"));
            assert!(head.contains("\r\nauthorization: bearer fixture\r\n"));
            let message = format!(
                "HTTP/1.1 {status} Test\r\nContent-Length: {size}\r\nLocation: https://other.invalid/\r\n\r\n{{}}{}",
                " ".repeat(size - 2)
            );
            stream.write_all(message.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        };
        let result = timeout(Duration::from_secs(2), async {
            tokio::join!(request, serve).0
        })
        .await?;
        assert_eq!(result.is_ok(), pass, "{status} {size}: {result:?}");
        assert_eq!(calls.get(), 1);
    }
    Ok(())
}

#[test]
fn credential_stays_local_until_ready() {
    for raw in ["", "\n", "x\ry", "x y", "x\0y"] {
        assert!(bearer(raw).is_err());
    }
    let header = bearer("fixture\n").unwrap();
    assert!(header.is_sensitive());
    assert!(!format!("{header:?}").contains("fixture"));
    assert!(ensure_fresh(Instant::now()).is_err());
}
