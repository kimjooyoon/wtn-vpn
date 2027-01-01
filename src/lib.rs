use anyhow::{Context, Result, ensure};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore, SignatureScheme,
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
    server::WebPkiClientVerifier,
};
use std::{
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::task::{AbortHandle, JoinSet};

const DNS: &str = "peer.wtn.invalid";
mod suite;
use suite::provider;
pub use suite::{Suite, V2, V3};
pub const MTU: u16 = 1100;
/// The most handshakes at a time. One more ends the oldest of the network that has the most.
const HANDSHAKES: usize = 64;
const HANDSHAKE_TIME: Duration = Duration::from_secs(8);

/// Whoever has one IPv6 address has all of its /64.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64).into(),
        ip => ip,
    }
}
/// The first of those that occur most often.
fn crowded(sources: &[IpAddr]) -> usize {
    let count = |at: &usize| sources.iter().filter(|ip| **ip == sources[*at]).count();
    (0..sources.len()).rev().max_by_key(count).unwrap_or(0)
}

pub fn identity(dir: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let cert = rcgen::CertificateParams::new(vec![DNS.into()])?.self_signed(&key)?;
    for (name, bytes) in [
        ("private.key", key.serialize_der()),
        ("public.der", cert.der().to_vec()),
    ] {
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(name))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

pub struct Credentials {
    suite: Suite,
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    peer: CertificateDer<'static>,
}
fn check_identity(der: &CertificateDer<'_>) -> Result<Suite> {
    let (rest, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| anyhow::anyhow!("invalid_certificate"))?;
    let leaf = webpki::EndEntityCert::try_from(der)?;
    let suite = suite::identity_suite(&cert.public_key().algorithm.algorithm.to_id_string())?;
    let algorithms = provider(suite).signature_verification_algorithms.all;
    ensure!(
        rest.is_empty()
            && cert.issuer() == cert.subject()
            && cert.signature_algorithm == cert.tbs_certificate.signature
            && cert.signature_algorithm == cert.public_key().algorithm
            && cert.signature_value.unused_bits == 0
            && leaf
                .verify_signature(
                    algorithms[0],
                    cert.tbs_certificate.as_ref(),
                    &cert.signature_value.data
                )
                .is_ok(),
        "invalid_ml_dsa_identity"
    );
    leaf.verify_is_valid_for_subject_name(&DNS.try_into()?)?;
    let roots = [webpki::anchor_from_trusted_cert(der)?];
    for usage in [
        webpki::KeyUsage::server_auth(),
        webpki::KeyUsage::client_auth(),
    ] {
        leaf.verify_for_usage(algorithms, &roots, &[], UnixTime::now(), usage, None, None)?;
    }
    Ok(suite)
}
fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_uni_streams(0_u8.into())
        .max_concurrent_bidi_streams(0_u8.into())
        .datagram_receive_buffer_size(Some(128 * 1024))
        .datagram_send_buffer_size(128 * 1024)
        .keep_alive_interval(Some(Duration::from_secs(10)));
    Arc::new(t)
}
impl Credentials {
    pub fn suite(&self) -> Suite {
        self.suite
    }
    pub fn local_id(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(self.cert.as_ref()))
    }
    pub fn peer_id(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(self.peer.as_ref()))
    }
    pub fn read(dir: &Path, peer: &Path) -> Result<Self> {
        let home = fs::symlink_metadata(dir)?;
        ensure!(
            home.is_dir() && home.permissions().mode() & 0o077 == 0,
            "private_identity_directory_required"
        );
        let path = dir.join("private.key");
        let file = fs::symlink_metadata(&path)?;
        ensure!(
            file.is_file() && file.len() <= 16384 && file.permissions().mode() & 0o077 == 0,
            "private_key_requires_owner_only_access"
        );
        let certificate = |path: &Path| -> Result<CertificateDer<'static>> {
            let m = fs::symlink_metadata(path)?;
            ensure!(
                m.is_file() && m.len() <= 16384 && m.permissions().mode() & 0o022 == 0,
                "unsafe_identity_certificate"
            );
            Ok(CertificateDer::from(fs::read(path)?))
        };
        let cert = certificate(&dir.join("public.der"))?;
        let peer = certificate(peer)?;
        ensure!(cert != peer, "peer_must_have_its_own_identity");
        let suite = check_identity(&cert)?;
        ensure!(check_identity(&peer)? == suite, "mixed_identity_suites");
        let key = PrivatePkcs8KeyDer::from(fs::read(path)?);
        rustls::sign::CertifiedKey::from_der(
            vec![cert.clone()],
            key.clone_key().into(),
            &provider(suite),
        )?
        .keys_match()?;
        Ok(Self {
            cert,
            peer,
            key,
            suite,
        })
    }
    fn trust(&self) -> Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.peer.clone())?;
        Ok(roots)
    }
    pub fn listen(&self, addr: SocketAddr) -> Result<Endpoint> {
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(self.trust()?),
            provider(self.suite),
        )
        .build()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider(self.suite))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert.clone()], self.key.clone_key().into())?;
        tls.alpn_protocols = vec![self.suite.protocol.as_bytes().to_vec()];
        tls.send_tls13_tickets = 0;
        let mut config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        config.transport_config(transport());
        Ok(Endpoint::server(config, addr)?)
    }
    pub fn dial(&self, bind: SocketAddr) -> Result<Endpoint> {
        self.client(bind, provider(self.suite))
    }
    fn client(&self, bind: SocketAddr, crypto: Arc<CryptoProvider>) -> Result<Endpoint> {
        let mut tls = rustls::ClientConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(self.trust()?)
            .with_client_auth_cert(vec![self.cert.clone()], self.key.clone_key().into())?;
        tls.alpn_protocols = vec![self.suite.protocol.as_bytes().to_vec()];
        let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        config.transport_config(transport());
        let mut endpoint = Endpoint::client(bind)?;
        endpoint.set_default_client_config(config);
        Ok(endpoint)
    }
    pub async fn connect(&self, ep: &Endpoint, remote: SocketAddr) -> Result<Tunnel> {
        let c = ep.connect(remote, DNS)?.await?;
        self.authorize(c)
    }
    /// Waits until the paired peer is in. Others neither end the wait nor hold it up.
    pub async fn accept(&self, ep: &Endpoint) -> Result<Tunnel> {
        let mut running = JoinSet::new();
        let mut open: Vec<(IpAddr, AbortHandle)> = Vec::new();
        loop {
            tokio::select! {
                incoming = ep.accept() => {
                    let incoming = incoming.context("listener_closed")?;
                    // Nothing is kept for an address until it has answered.
                    if !incoming.remote_address_validated() {
                        let _ = incoming.retry();
                        continue;
                    }
                    open.retain(|(_, handshake)| !handshake.is_finished());
                    if open.len() >= HANDSHAKES {
                        let sources: Vec<_> = open.iter().map(|(from, _)| *from).collect();
                        open.remove(crowded(&sources)).1.abort();
                    }
                    let from = network(incoming.remote_address().ip());
                    if let Ok(connecting) = incoming.accept() {
                        let handshake = tokio::time::timeout(HANDSHAKE_TIME, connecting);
                        open.push((from, running.spawn(handshake)));
                    }
                }
                Some(done) = running.join_next() => {
                    if let Ok(Ok(Ok(c))) = done && let Ok(tunnel) = self.authorize(c) {
                        return Ok(tunnel);
                    }
                }
            }
        }
    }
    fn authorize(&self, c: Connection) -> Result<Tunnel> {
        let chain = c
            .peer_identity()
            .and_then(|p| p.downcast::<Vec<CertificateDer<'static>>>().ok())
            .context("missing_certificate")?;
        ensure!(
            chain.first() == Some(&self.peer),
            "certificate_pin_mismatch"
        );
        ensure!(
            c.max_datagram_size().is_some_and(|n| n >= usize::from(MTU)),
            "path_mtu_too_small"
        );
        Ok(Tunnel(c))
    }
}

#[derive(Clone, Copy)]
pub struct Route {
    local: Ipv4Addr,
    peer: Ipv4Addr,
}
impl Route {
    pub fn new(local: Ipv4Addr, peer: Ipv4Addr) -> Result<Self> {
        let a = u32::from(local);
        let b = u32::from(peer);
        ensure!(
            local.is_private() && a ^ b == 3 && matches!(a & 3, 1 | 2),
            "use_the_two_host_addresses_of_one_private_30"
        );
        Ok(Self { local, peer })
    }
    fn allows(self, p: &[u8]) -> bool {
        (20..=usize::from(MTU)).contains(&p.len())
            && p[0] == 0x45
            && usize::from(u16::from_be_bytes([p[2], p[3]])) == p.len()
            && p[6] & 0xbf == 0
            && p[7] == 0
            && p[8] != 0
            && p[12..16] == self.local.octets()
            && p[16..20] == self.peer.octets()
    }
    fn reverse(self) -> Self {
        Self {
            local: self.peer,
            peer: self.local,
        }
    }
    pub fn device(self) -> Result<tun::AsyncDevice> {
        let mut config = tun::Configuration::default();
        config
            .address(self.local)
            .destination(self.peer)
            .netmask((255, 255, 255, 252))
            .mtu(MTU)
            .up();
        Ok(tun::create_as_async(&config)?)
    }
}
pub struct Tunnel(Connection);
impl Tunnel {
    pub fn send(&self, route: Route, packet: &[u8]) -> Result<bool> {
        if !route.allows(packet) {
            return Ok(false);
        }
        self.0.send_datagram(packet.to_vec().into())?;
        Ok(true)
    }
    pub async fn recv(&self, route: Route, buf: &mut [u8]) -> Result<usize> {
        loop {
            let packet = self.0.read_datagram().await?;
            if route.reverse().allows(&packet) {
                ensure!(buf.len() >= packet.len(), "receive_buffer_too_small");
                buf[..packet.len()].copy_from_slice(&packet);
                return Ok(packet.len());
            }
        }
    }
    pub async fn forward(&self, route: Route, dev: &tun::AsyncDevice) -> Result<()> {
        self.forward_if(route, dev, |_, _| true).await
    }
    pub async fn forward_if(
        &self,
        route: Route,
        dev: &tun::AsyncDevice,
        mut allow: impl FnMut(&[u8], bool) -> bool,
    ) -> Result<()> {
        let mut tx = [0u8; MTU as usize + 1];
        let mut rx = [0u8; MTU as usize];
        loop {
            tokio::select! {
                n=dev.recv(&mut tx)=>{ let packet=&tx[..n?];if route.allows(packet)&&allow(packet,true){self.0.send_datagram(packet.to_vec().into())?;} }
                n=self.recv(route,&mut rx)=>{let n=n?;if !allow(&rx[..n],false){continue;}ensure!(dev.send(&rx[..n]).await?==n,"short_tun_write");}
            }
        }
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
