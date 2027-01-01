use super::*;
use anyhow::Context;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    pub domain: &'static str,
    pub algorithm: &'static str,
    pub kx: &'static str,
    pub protocol: &'static str,
    pub controller: &'static str,
    pub key: usize,
    pub signature: usize,
    oid: &'static str,
}

pub const V2: Suite = Suite {
    domain: "wtn-vpn/v2",
    algorithm: "ML-DSA-65",
    kx: "X25519MLKEM768",
    protocol: "wtn-ip/1",
    controller: "controller.ml65.pub",
    key: 1952,
    signature: 3309,
    oid: "2.16.840.1.101.3.4.3.18",
};

pub const V3: Suite = Suite {
    domain: "wtn-vpn/v3",
    algorithm: "ML-DSA-87",
    kx: "secp384r1MLKEM1024",
    protocol: "wtn-ip/2",
    controller: "controller.ml87.pub",
    key: 2592,
    signature: 4627,
    oid: "2.16.840.1.101.3.4.3.19",
};

pub(super) fn identity_suite(oid: &str) -> Result<Suite> {
    [V3, V2]
        .into_iter()
        .find(|s| s.oid == oid)
        .context("unsupported_identity_suite")
}

pub(super) fn provider(suite: Suite) -> Arc<CryptoProvider> {
    static ML65: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[webpki::aws_lc_rs::ML_DSA_65],
        mapping: &[(SignatureScheme::ML_DSA_65, &[webpki::aws_lc_rs::ML_DSA_65])],
    };
    static ML87: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[webpki::aws_lc_rs::ML_DSA_87],
        mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
    };
    let mut p = aws_lc_rs::default_provider();
    (p.kx_groups, p.signature_verification_algorithms) = match suite {
        V3 => (vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024], ML87),
        V2 => (vec![aws_lc_rs::kx_group::X25519MLKEM768], ML65),
        _ => unreachable!(),
    };
    Arc::new(p)
}
