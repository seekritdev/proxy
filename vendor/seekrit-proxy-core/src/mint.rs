//! Minting the interception CA and its per-host leaves, as DER — no files, no
//! TLS configuration, no clock.
//!
//! To read an HTTPS request the proxy has to terminate TLS with a certificate
//! the workload trusts for the host it dialed: a **local CA** the operator
//! installs into the workload's trust store, and a **leaf** per host, minted on
//! demand and signed by it. This module is that arithmetic and nothing else. The
//! self-hosted proxy persists the CA and caches a rustls config per host on top
//! (`apps/proxy/src/ca.rs`); the hosted engine keeps the CA key in its object's
//! storage and hands leaves to its own TLS stack.
//!
//! **Curves are the caller's choice, with defaults.** [`CA_CURVE`] is P-384 and
//! [`LEAF_CURVE`] P-256, following the 2026-12 root-program direction (Chrome
//! distrusts P-256 CA keys in its root store from 2027-03-15): the rule is about
//! CA keys, and a P-384 leaf costs ~2 ms more per handshake while the CA's curve
//! costs only at mint time. Every function takes a [`Curve`], so a P-256 CA
//! already on disk keeps working and a later change of mind is a constant.
//!
//! **Signing is RustCrypto, not ring.** rcgen is used through its backend-free
//! API ([`rcgen::SigningKey`]), with `p256`/`p384` doing the ECDSA — the same
//! curve crates `seekrit-core` uses. That is what lets this module build for
//! `wasm32-unknown-unknown` with no C toolchain and no JS glue, so the hosted
//! proxy mints with exactly this code. The certificates are the ones rcgen's
//! `ring` backend produced, field for field: the serial number and the CA's
//! subject key identifier are derived by the same SHA-256 rules rcgen applies
//! internally when it has a backend (see [`rcgen_serial`] / [`key_identifier`]),
//! and a key written by the old `ring`-backed code loads here unchanged.

use p256::elliptic_curve::sec1::ToSec1Point;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyIdMethod, KeyUsagePurpose, PublicKeyData, SerialNumber, SigningKey,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub use rcgen::{SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};

/// Why minting failed. Carries rcgen/pkcs8's own description, which never
/// includes key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    /// The OS (or the embedder's) CSPRNG was unavailable.
    Random,
    /// A key could not be parsed as PKCS#8 P-256 or P-384.
    Key(String),
    /// rcgen refused the parameters (e.g. a host that is not a valid DNS name
    /// or IP address).
    Cert(String),
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MintError::Random => write!(f, "secure RNG unavailable"),
            MintError::Key(m) => write!(f, "key error: {m}"),
            MintError::Cert(m) => write!(f, "certificate error: {m}"),
        }
    }
}

impl std::error::Error for MintError {}

/// The ECDSA curves a CA or leaf key can be on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

impl Curve {
    /// The signature algorithm a key on this curve signs with.
    pub fn algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            Curve::P256 => &PKCS_ECDSA_P256_SHA256,
            Curve::P384 => &PKCS_ECDSA_P384_SHA384,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
        }
    }
}

/// A newly generated CA's curve: P-384, per the root programs' direction.
pub const CA_CURVE: Curve = Curve::P384;

/// Every leaf's curve: P-256, cheaper per handshake and unaffected by CA rules.
pub const LEAF_CURVE: Curve = Curve::P256;

enum Inner {
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

/// An ECDSA private key on [`Curve`], usable as an rcgen signer.
///
/// No `Debug` that could print it, and the scalar zeroizes on drop (the
/// RustCrypto signing keys do so themselves).
pub struct EcKey {
    inner: Inner,
    /// Uncompressed SEC1 public point — what goes in a SubjectPublicKeyInfo.
    public: Vec<u8>,
}

impl std::fmt::Debug for EcKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcKey")
            .field("curve", &self.curve())
            .finish_non_exhaustive()
    }
}

impl EcKey {
    /// A fresh key on `curve` from the CSPRNG (rejection-sampled, so uniform).
    pub fn generate(curve: Curve) -> Result<EcKey, MintError> {
        match curve {
            Curve::P256 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                loop {
                    getrandom::fill(seed.as_mut()).map_err(|_| MintError::Random)?;
                    if let Ok(k) = p256::ecdsa::SigningKey::from_slice(seed.as_ref()) {
                        return Ok(EcKey::from_inner(Inner::P256(k)));
                    }
                }
            }
            Curve::P384 => {
                let mut seed = Zeroizing::new([0u8; 48]);
                loop {
                    getrandom::fill(seed.as_mut()).map_err(|_| MintError::Random)?;
                    if let Ok(k) = p384::ecdsa::SigningKey::from_slice(seed.as_ref()) {
                        return Ok(EcKey::from_inner(Inner::P384(k)));
                    }
                }
            }
        }
    }

    fn from_inner(inner: Inner) -> EcKey {
        let public = match &inner {
            Inner::P256(k) => p256::PublicKey::from(k.verifying_key())
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
            Inner::P384(k) => p384::PublicKey::from(k.verifying_key())
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        };
        EcKey { inner, public }
    }

    /// Parse a PKCS#8 (DER) private key on either curve — including the
    /// documents the earlier `ring`-backed rcgen wrote.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<EcKey, MintError> {
        use p256::pkcs8::DecodePrivateKey;
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
            return Ok(EcKey::from_inner(Inner::P384(k)));
        }
        p256::ecdsa::SigningKey::from_pkcs8_der(der)
            .map(|k| EcKey::from_inner(Inner::P256(k)))
            .map_err(|_| MintError::Key("not a PKCS#8 P-256 or P-384 private key".into()))
    }

    /// Parse a `-----BEGIN PRIVATE KEY-----` PEM document.
    pub fn from_pkcs8_pem(pem: &str) -> Result<EcKey, MintError> {
        use p256::pkcs8::DecodePrivateKey;
        if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_pem(pem) {
            return Ok(EcKey::from_inner(Inner::P384(k)));
        }
        p256::ecdsa::SigningKey::from_pkcs8_pem(pem)
            .map(|k| EcKey::from_inner(Inner::P256(k)))
            .map_err(|_| MintError::Key("not a PKCS#8 P-256 or P-384 private key".into()))
    }

    /// The key as PKCS#8 DER — secret, so zeroized on drop.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, MintError> {
        use p256::pkcs8::EncodePrivateKey;
        let doc = match &self.inner {
            Inner::P256(k) => k.to_pkcs8_der(),
            Inner::P384(k) => k.to_pkcs8_der(),
        }
        .map_err(|e| MintError::Key(e.to_string()))?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    /// The key as a PKCS#8 PEM document (LF line endings) — secret.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, MintError> {
        use p256::pkcs8::{EncodePrivateKey, LineEnding};
        let pem = match &self.inner {
            Inner::P256(k) => k.to_pkcs8_pem(LineEnding::LF),
            Inner::P384(k) => k.to_pkcs8_pem(LineEnding::LF),
        }
        .map_err(|e| MintError::Key(e.to_string()))?;
        Ok(Zeroizing::new(pem.as_str().to_string()))
    }

    pub fn curve(&self) -> Curve {
        match self.inner {
            Inner::P256(_) => Curve::P256,
            Inner::P384(_) => Curve::P384,
        }
    }
}

impl PublicKeyData for EcKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.curve().algorithm()
    }
}

impl SigningKey for EcKey {
    /// ECDSA over SHA-256 (P-256) or SHA-384 (P-384), DER-encoded — the
    /// `ecdsa-with-SHA*` encoding X.509 carries. RFC 6979 deterministic nonces.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        use p256::ecdsa::signature::Signer;
        Ok(match &self.inner {
            Inner::P256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
            Inner::P384(k) => {
                let sig: p384::ecdsa::Signature = k.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
        })
    }
}

/// A key's subject key identifier: RFC 7093 method 1, the first 20 bytes of
/// SHA-256 over the SubjectPublicKeyInfo — rcgen's `KeyIdMethod::Sha256`.
pub fn key_identifier(key: &impl PublicKeyData) -> Vec<u8> {
    Sha256::digest(key.subject_public_key_info())[..20].to_vec()
}

/// The serial number rcgen derives when none is set and it has a backend: the
/// first 20 bytes of SHA-256 over the subject's public key, top bit cleared.
/// Reproduced here because the backend-free API requires one to be supplied.
pub fn rcgen_serial(key: &impl PublicKeyData) -> SerialNumber {
    let mut serial = Sha256::digest(key.der_bytes())[..20].to_vec();
    serial[0] &= 0x7f;
    SerialNumber::from_slice(&serial)
}

/// The fixed CA certificate parameters for `key`. Kept in one place so a
/// generated CA and one rebuilt from its persisted key carry a byte-identical
/// subject and key identifier — leaves must chain to the certificate the
/// workload already trusts.
fn ca_params(key: &EcKey) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "seekrit-proxy local CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "seekrit");
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    params.key_identifier_method = KeyIdMethod::PreSpecified(key_identifier(key));
    params.serial_number = Some(rcgen_serial(key));
    params
}

/// A leaf certificate and its private key. `Debug` prints the (public)
/// certificate and the key's curve, never the key.
#[derive(Debug)]
pub struct Leaf {
    pub cert_der: Vec<u8>,
    pub key: EcKey,
}

/// A signing CA: its key plus the fixed parameters leaves are issued under.
pub struct CertificateAuthority {
    issuer: Issuer<'static, EcKey>,
}

impl std::fmt::Debug for CertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateAuthority")
            .field("curve", &self.key().curve())
            .finish_non_exhaustive()
    }
}

impl CertificateAuthority {
    /// Generate a new CA on `curve`, returning it with its self-signed
    /// certificate (DER). The certificate is what a workload installs; it is not
    /// secret.
    pub fn generate(curve: Curve) -> Result<(CertificateAuthority, Vec<u8>), MintError> {
        let key = EcKey::generate(curve)?;
        let params = ca_params(&key);
        let cert = params
            .self_signed(&key)
            .map_err(|e| MintError::Cert(e.to_string()))?;
        let der = cert.der().to_vec();
        Ok((
            CertificateAuthority {
                issuer: Issuer::new(params, key),
            },
            der,
        ))
    }

    /// Rebuild a CA from its persisted key and the fixed parameters. Same key and
    /// subject let leaves chain to the CA certificate already trusted, without
    /// parsing it.
    pub fn from_key(key: EcKey) -> CertificateAuthority {
        let params = ca_params(&key);
        CertificateAuthority {
            issuer: Issuer::new(params, key),
        }
    }

    /// The self-signed certificate for this CA, re-issued from its key. Same
    /// subject, key and serial as the one generated with it — but a fresh
    /// signature, so it is not byte-identical: prefer the persisted original.
    pub fn self_signed_der(&self) -> Result<Vec<u8>, MintError> {
        let key = self.key();
        ca_params(key)
            .self_signed(key)
            .map(|c| c.der().to_vec())
            .map_err(|e| MintError::Cert(e.to_string()))
    }

    pub fn key(&self) -> &EcKey {
        self.issuer.key()
    }

    /// The CA key's signature algorithm, e.g. ECDSA P-384 with SHA-384.
    pub fn key_algorithm(&self) -> &'static SignatureAlgorithm {
        self.key().curve().algorithm()
    }

    /// A leaf for `host` (a DNS name or an IP address literal), on a fresh key on
    /// `curve`, signed by this CA: CN and SAN are the host, `serverAuth` only,
    /// with an authority key identifier pointing at this CA.
    pub fn mint_leaf(&self, host: &str, curve: Curve) -> Result<Leaf, MintError> {
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|e| MintError::Cert(e.to_string()))?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);

        let key = EcKey::generate(curve)?;
        params.serial_number = Some(rcgen_serial(&key));
        let leaf = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| MintError::Cert(e.to_string()))?;
        Ok(Leaf {
            cert_der: leaf.der().to_vec(),
            key,
        })
    }
}

/// PEM-armor a DER certificate (`-----BEGIN CERTIFICATE-----`, LF, 64 columns)
/// — the framing rcgen's `Certificate::pem` produces.
pub fn cert_pem(der: &[u8]) -> String {
    use p256::pkcs8::der::pem::{encode_string, LineEnding};
    encode_string("CERTIFICATE", LineEnding::LF, der).expect("PEM encoding of a DER buffer")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fresh_ca_is_p384_and_its_leaves_are_p256() {
        let (ca, der) = CertificateAuthority::generate(CA_CURVE).unwrap();
        assert!(!der.is_empty());
        assert_eq!(ca.key_algorithm(), &PKCS_ECDSA_P384_SHA384);
        let leaf = ca.mint_leaf("api.example.com", LEAF_CURVE).unwrap();
        assert_eq!(leaf.key.curve(), Curve::P256);
        assert!(!leaf.cert_der.is_empty());
    }

    #[test]
    fn keys_round_trip_through_pkcs8() {
        for curve in [Curve::P256, Curve::P384] {
            let key = EcKey::generate(curve).unwrap();
            let der = key.to_pkcs8_der().unwrap();
            let back = EcKey::from_pkcs8_der(&der).unwrap();
            assert_eq!(back.curve(), curve);
            assert_eq!(back.der_bytes(), key.der_bytes());
            let pem = key.to_pkcs8_pem().unwrap();
            assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
            assert_eq!(
                EcKey::from_pkcs8_pem(&pem).unwrap().der_bytes(),
                key.der_bytes()
            );
        }
        assert!(EcKey::from_pkcs8_der(b"not a key").is_err());
    }

    #[test]
    fn a_ca_rebuilt_from_its_key_issues_under_the_same_identity() {
        let (ca, _) = CertificateAuthority::generate(CA_CURVE).unwrap();
        let der = ca.key().to_pkcs8_der().unwrap();
        let rebuilt = CertificateAuthority::from_key(EcKey::from_pkcs8_der(&der).unwrap());
        assert_eq!(
            key_identifier(rebuilt.key()),
            key_identifier(ca.key()),
            "leaves' AKI must point at the persisted CA's SKI"
        );
    }

    #[test]
    fn a_host_that_is_not_a_name_is_refused_with_no_key_material() {
        let (ca, _) = CertificateAuthority::generate(Curve::P256).unwrap();
        // An IP literal is fine (SAN iPAddress); a name that is not IA5 text is not.
        ca.mint_leaf("127.0.0.1", LEAF_CURVE).unwrap();
        let err = ca.mint_leaf("b\u{e9}cher.test", LEAF_CURVE).unwrap_err();
        assert!(matches!(err, MintError::Cert(_)), "{err:?}");
        // Debug names the curve and nothing else.
        assert_eq!(
            format!("{ca:?}"),
            "CertificateAuthority { curve: P256, .. }"
        );
    }
}
