use super::*;
use tokio::net::UdpSocket;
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
fn identity_requires_ml_dsa() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let new = tmp.path().join("new");
    let old = tmp.path().join("old");
    identity(&new)?;
    identity(&old)?;
    let public = new.join("public.der");
    let peer = old.join("public.der");
    let mut broken = fs::read(&peer)?;
    *broken.last_mut().unwrap() ^= 1;
    fs::write(&peer, &broken)?;
    assert!(Credentials::read(&new, &peer).is_err());
    for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ML_DSA_44] {
        let key = rcgen::KeyPair::generate_for(algorithm)?;
        let cert = rcgen::CertificateParams::new(vec![DNS.into()])?.self_signed(&key)?;
        fs::write(&peer, cert.der())?;
        for (dir, other) in [(&new, &peer), (&old, &public)] {
            assert_eq!(
                Credentials::read(dir, other).err().unwrap().to_string(),
                "unsupported_identity_suite"
            );
        }
    }
    assert_eq!(
        provider(V3)
            .signature_verification_algorithms
            .supported_schemes(),
        [SignatureScheme::ML_DSA_87]
    );
    Ok(())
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
    assert_eq!(provider(V3).kx_groups.len(), 1);
    assert_eq!(
        provider(V3).kx_groups[0].name(),
        rustls::NamedGroup::secp384r1MLKEM1024
    );
    let server = a.listen(loopback())?;
    let client = b.dial(loopback())?;
    let route = Route::new("10.42.1.1".parse()?, "10.42.1.2".parse()?)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (x, y) = tokio::try_join!(a.accept(&server), b.connect(&client, server.local_addr()?))?;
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
        let refused = async {
            match b.connect(&client, addr).await {
                // The dialer is done before the listener has seen its certificate.
                Ok(tunnel) if wrong_key => drop(tunnel.0.closed().await),
                dialer => assert!(dialer.is_err()),
            }
        };
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::select! {
                _ = a.accept(&server) => panic!("a stranger is in"),
                () = refused => {}
            }
        })
        .await?;
    }
    Ok(())
}
/// What a dialer sends first, taken by a socket that never answers.
async fn first_datagram(stranger: &Credentials) -> Result<Vec<u8>> {
    let trap = UdpSocket::bind(loopback()).await?;
    let ep = stranger.dial(loopback())?;
    let mut buf = vec![0; 2048];
    tokio::select! {
        _ = stranger.connect(&ep, trap.local_addr()?) => panic!("nobody answers"),
        n = trap.recv(&mut buf) => buf.truncate(n?),
    }
    Ok(buf)
}
/// A dialer that gets the first answer alone: enough to prove its address, and never to finish.
async fn half_open(stranger: &Credentials, server: SocketAddr) -> Result<()> {
    let near = UdpSocket::bind(loopback()).await?;
    let far = UdpSocket::bind(loopback()).await?;
    far.connect(server).await?;
    let ep = stranger.dial(loopback())?;
    let relay = async {
        let (mut sent, mut answer) = (vec![0; 2048], vec![0; 2048]);
        let (mut dialer, mut answers) = (None, 0);
        loop {
            tokio::select! {
                got = near.recv_from(&mut sent) => {
                    let (n, from) = got?;
                    dialer = Some(from);
                    far.send(&sent[..n]).await?;
                }
                n = far.recv(&mut answer) => {
                    answers += 1;
                    if answers == 1 && let Some(dialer) = dialer {
                        near.send_to(&answer[..n?], dialer).await?;
                    }
                }
            }
        }
    };
    tokio::select! {
        _ = stranger.connect(&ep, near.local_addr()?) => Ok(()),
        result = relay => result,
    }
}
#[tokio::test]
async fn strangers_do_not_hold_up_the_paired_peer() -> Result<()> {
    let (a, b) = peers();
    let (mut stranger, other) = peers();
    stranger.peer = b.peer.clone();
    drop(other);
    let stranger = Arc::new(stranger);
    let server = a.listen(loopback())?;
    let address = server.local_addr()?;
    let first = first_datagram(&stranger).await?;
    let scene = async {
        let mut sockets = Vec::new();
        for _ in 0..4 * HANDSHAKES {
            let socket = UdpSocket::bind(loopback()).await?;
            socket.send_to(&first, address).await?;
            sockets.push(socket);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(server.open_connections(), 0, "kept for a mere datagram");
        let mut strangers = JoinSet::new();
        for _ in 0..HANDSHAKES + 16 {
            let stranger = stranger.clone();
            strangers.spawn(async move { half_open(&stranger, address).await });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let late = std::time::Instant::now();
        while server.open_connections() < HANDSHAKES {
            let came = server.open_connections();
            assert!(late.elapsed() < Duration::from_secs(3), "{came} came");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        println!("the strangers were late by {:?}", late.elapsed());
        let client = b.dial(loopback())?;
        let start = std::time::Instant::now();
        let tunnel = b.connect(&client, address).await?;
        Ok::<_, anyhow::Error>((tunnel, client, start.elapsed()))
    };
    let done = async { tokio::try_join!(a.accept(&server), scene) };
    let (near, (far, _client, waited)) =
        tokio::time::timeout(Duration::from_secs(8), done).await??;
    println!("the paired peer waited {waited:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    // As `listen` does it: no further handshake, and the tunnel stays.
    server.set_server_config(None);
    let next = || tokio::time::timeout(Duration::from_millis(200), server.accept());
    // Those who came just before.
    while next().await.is_ok() {}
    let socket = UdpSocket::bind(loopback()).await?;
    socket.send_to(&first, address).await?;
    assert!(next().await.is_err(), "a stranger is kept for nobody");
    let route = Route::new("10.42.1.1".parse()?, "10.42.1.2".parse()?)?;
    assert!(near.send(route, &packet(route))?);
    let mut buf = [0; MTU as usize];
    let got = tokio::time::timeout(Duration::from_secs(2), far.recv(route.reverse(), &mut buf));
    assert_eq!(got.await??, usize::from(MTU));
    Ok(())
}
#[test]
fn the_oldest_of_the_most_crowded_network_goes_first() {
    let ips = |all: &str| -> Vec<IpAddr> {
        all.split(' ')
            .map(|ip| network(ip.parse().unwrap()))
            .collect()
    };
    for (all, at) in [
        ("10.0.0.1 10.0.0.2 10.0.0.2", 1),
        ("10.0.0.1 10.0.0.2 10.0.0.3", 0),
        ("10.0.0.1 2001:db8::1 2001:db8::2:1", 1),
        ("2001:db8::1 2001:db8:0:1::1 2001:db8:0:1::2", 1),
        ("10.0.0.2 10.0.0.1 ::ffff:10.0.0.1", 1),
    ] {
        assert_eq!(crowded(&ips(all)), at, "{all}");
    }
}

#[test]
fn ready_requires_current_names_and_matching_key() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let local = tmp.path().join("local");
    let other = tmp.path().join("other");
    identity(&local)?;
    identity(&other)?;
    let peer = other.join("public.der");
    let read = || Credentials::read(&local, &peer);
    read()?;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let cert =
        rcgen::CertificateParams::new(vec!["different.invalid".into()])?.self_signed(&key)?;
    fs::write(&peer, cert.der())?;
    assert!(read().is_err());
    let mut params = rcgen::CertificateParams::new(vec![DNS.into()])?;
    params.not_after = rcgen::date_time_ymd(2005, 1, 1);
    fs::write(&peer, params.self_signed(&key)?.der())?;
    assert!(read().is_err());
    let valid = rcgen::CertificateParams::new(vec![DNS.into()])?.self_signed(&key)?;
    fs::write(&peer, valid.der())?;
    read()?;
    fs::write(local.join("private.key"), key.serialize_der())?;
    assert!(read().is_err());
    Ok(())
}

#[tokio::test]
async fn existing_pair_is_explicit_and_mixed_pairs_are_denied() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    for dir in [&a, &b] {
        identity(dir)?;
    }
    let public_a = a.join("public.der");
    let public_b = b.join("public.der");
    for dir in [&a, &b] {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let cert = rcgen::CertificateParams::new(vec![DNS.into()])?.self_signed(&key)?;
        fs::write(dir.join("private.key"), key.serialize_der())?;
        fs::write(dir.join("public.der"), cert.der())?;
        if dir == &a {
            assert!(Credentials::read(&a, &public_b).is_err());
            assert!(Credentials::read(&b, &public_a).is_err());
        }
    }
    let local = Credentials::read(&a, &public_b)?;
    let peer = Credentials::read(&b, &public_a)?;
    assert_eq!(local.suite(), V2);
    assert_eq!(
        provider(V2).kx_groups[0].name(),
        rustls::NamedGroup::X25519MLKEM768
    );
    let server = local.listen(loopback())?;
    let client = peer.dial(loopback())?;
    let exchange = async {
        tokio::try_join!(
            local.accept(&server),
            peer.connect(&client, server.local_addr()?)
        )
    };
    tokio::time::timeout(Duration::from_secs(5), exchange).await??;
    Ok(())
}
