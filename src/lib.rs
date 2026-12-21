use anyhow::{Context, Result, ensure};
use quinn::{
    Connection, Endpoint, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{
    fs,
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};

const DNS: &str = "peer.wtn.invalid";
const ALPN: &[u8] = b"wtn-ip/1";
pub const MTU: u16 = 1100;

pub fn identity(dir: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let pair = rcgen::generate_simple_self_signed(vec![DNS.into()])?;
    for (name, bytes) in [
        ("private.key", pair.signing_key.serialize_der()),
        ("public.der", pair.cert.der().to_vec()),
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
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    peer: CertificateDer<'static>,
}
fn provider() -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(p)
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
    pub fn peer_id(&self) -> String {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(self.peer.as_ref()))
    }
    pub fn read(dir: &Path, peer: &Path) -> Result<Self> {
        let path = dir.join("private.key");
        let file = fs::symlink_metadata(&path)?;
        ensure!(
            file.is_file() && file.permissions().mode() & 0o077 == 0,
            "private.key requires owner-only access"
        );
        let cert = CertificateDer::from(fs::read(dir.join("public.der"))?);
        let peer = CertificateDer::from(fs::read(peer)?);
        ensure!(cert != peer, "peer must have its own identity");
        Ok(Self {
            cert,
            peer,
            key: fs::read(path)?.into(),
        })
    }
    fn trust(&self) -> Result<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.peer.clone())?;
        Ok(roots)
    }
    pub fn listen(&self, addr: SocketAddr) -> Result<Endpoint> {
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(self.trust()?), provider())
                .build()?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert.clone()], self.key.clone_key().into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.send_tls13_tickets = 0;
        let mut config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
        config.transport_config(transport());
        Ok(Endpoint::server(config, addr)?)
    }
    pub fn dial(&self, bind: SocketAddr) -> Result<Endpoint> {
        self.client(bind, provider())
    }
    fn client(&self, bind: SocketAddr, crypto: Arc<CryptoProvider>) -> Result<Endpoint> {
        let mut tls = rustls::ClientConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(self.trust()?)
            .with_client_auth_cert(vec![self.cert.clone()], self.key.clone_key().into())?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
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
    pub async fn accept(&self, ep: &Endpoint) -> Result<Tunnel> {
        let incoming = ep.accept().await.context("listener closed")?;
        let c = tokio::time::timeout(Duration::from_secs(8), incoming).await??;
        self.authorize(c)
    }
    fn authorize(&self, c: Connection) -> Result<Tunnel> {
        let chain = c
            .peer_identity()
            .and_then(|p| p.downcast::<Vec<CertificateDer<'static>>>().ok())
            .context("missing certificate")?;
        ensure!(
            chain.first() == Some(&self.peer),
            "certificate pin mismatch"
        );
        ensure!(
            c.max_datagram_size().is_some_and(|n| n >= usize::from(MTU)),
            "path MTU too small"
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
            "use the two host addresses of one private /30"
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
                ensure!(buf.len() >= packet.len(), "receive buffer too small");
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
                n=self.recv(route,&mut rx)=>{let n=n?;if !allow(&rx[..n],false){continue;}ensure!(dev.send(&rx[..n]).await?==n,"short TUN write");}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }
    fn peers() -> (Credentials, Credentials) {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        identity(&a).unwrap();
        identity(&b).unwrap();
        assert!(identity(&a).is_err());
        assert!(Credentials::read(&a, &a.join("public.der")).is_err());
        (
            Credentials::read(&a, &b.join("public.der")).unwrap(),
            Credentials::read(&b, &a.join("public.der")).unwrap(),
        )
    }
    fn packet(route: Route) -> Vec<u8> {
        let mut p = vec![0; MTU as usize];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&MTU.to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&route.local.octets());
        p[16..20].copy_from_slice(&route.peer.octets());
        p
    }
    #[test]
    fn peer_scope() {
        let a = Ipv4Addr::new(10, 42, 1, 1);
        let b = Ipv4Addr::new(10, 42, 1, 2);
        assert!(Route::new(a, a).is_err());
        assert!(Route::new(a, Ipv4Addr::new(10, 42, 2, 2)).is_err());
        assert!(Route::new(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 1, 1, 2)).is_err());
        let route = Route::new(a, b).unwrap();
        for i in [0, 2, 3, 6, 7, 12, 16] {
            let mut p = packet(route);
            p[i] ^= 1;
            assert!(!route.allows(&p));
        }
        assert!(!route.allows(&[]));
        assert!(!route.allows(&vec![0; MTU as usize + 1]));
    }
    #[tokio::test]
    async fn hybrid_udp_round_trip() -> Result<()> {
        let (a, b) = peers();
        assert_eq!(provider().kx_groups.len(), 1);
        assert_eq!(
            provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        let server = a.listen(loopback())?;
        let client = b.dial(loopback())?;
        let route = Route::new("10.42.1.1".parse()?, "10.42.1.2".parse()?)?;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (x, y) =
                tokio::try_join!(a.accept(&server), b.connect(&client, server.local_addr()?))?;
            let mut buf = [0; MTU as usize];
            for (src, dst, r) in [(&x, &y, route), (&y, &x, route.reverse())] {
                let p = packet(r);
                assert!(!src.send(r.reverse(), &p)?);
                src.0.send_datagram(packet(r.reverse()).into())?;
                assert!(src.send(r, &p)?);
                let n = dst.recv(r.reverse(), &mut buf).await?;
                assert_eq!(p, &buf[..n]);
            }
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }
    #[tokio::test]
    async fn rejects_classical_only_and_unknown_identities() -> Result<()> {
        for wrong_key in [false, true] {
            let (a, mut b) = peers();
            let server = a.listen(loopback())?;
            let client = if wrong_key {
                let (_, other) = peers();
                b.key = other.key;
                b.cert = other.cert;
                b.dial(loopback())?
            } else {
                let mut p = aws_lc_rs::default_provider();
                p.kx_groups = vec![aws_lc_rs::kx_group::X25519];
                b.client(loopback(), Arc::new(p))?
            };
            let addr = server.local_addr()?;
            let (listener, dialer) = tokio::time::timeout(Duration::from_secs(4), async {
                tokio::join!(a.accept(&server), b.connect(&client, addr))
            })
            .await?;
            assert!(listener.is_err());
            if !wrong_key {
                assert!(dialer.is_err());
            }
        }
        Ok(())
    }
}
