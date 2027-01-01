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
    (oid == V3.oid)
        .then_some(V3)
        .context("unsupported_identity_suite")
}

pub fn provider() -> Arc<CryptoProvider> {
    static ML87: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
        all: &[webpki::aws_lc_rs::ML_DSA_87],
        mapping: &[(SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87])],
    };
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];
    p.signature_verification_algorithms = ML87;
    Arc::new(p)
}

pub fn uses_v3_algorithm(der: &CertificateDer<'_>) -> bool {
    let Ok(([], cert)) = x509_parser::parse_x509_certificate(der) else {
        return false;
    };
    let algorithm = &cert.public_key().algorithm;
    algorithm.algorithm.to_id_string() == V3.oid
        && algorithm.parameters.is_none()
        && cert.signature_algorithm == *algorithm
        && cert.tbs_certificate.signature == *algorithm
}
