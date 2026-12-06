//! The local certificate authority used to intercept TLS in forward mode.
//!
//! To read the plaintext of an HTTPS request the proxy has to terminate TLS,
//! which means presenting a certificate the workload will trust for the host it
//! dialed. We do the standard MITM dance: a **local CA** (generated once and
//! persisted) that the operator installs into the workload's trust store, and a
//! per-host **leaf** certificate minted on demand and signed by that CA.
//!
//! The CA private key never leaves this host, and it only ever signs leaves for
//! hosts the config says to intercept. Everything is in-memory except the two
//! persisted CA files.
//!
//! **Key sizes follow the 2026-12 root-program direction** (Chrome distrusts
//! P-256 CA keys in its root store from 2027-03-15; Chrome and Mozilla both
//! point CAs at P-384 or RSA-3072). This CA is trusted by the workload, not by a
//! root program, so nothing breaks either way — but a generated CA is **P-384**
//! so it does not become the odd one out. Leaves stay **P-256**: the rule is
//! about CA keys, and a P-384 leaf costs ~2 ms more per handshake, where the
//! CA's curve costs only at mint time (once per host). A P-256 CA already on
//! disk keeps working; [`Ca::is_legacy_p256`] lets the caller say so.
//! Key exchange is [`crate::tls`]'s, which negotiates X25519MLKEM768.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

#[derive(Debug)]
pub enum CaError {
    Io(String),
    Cert(String),
    Tls(String),
}

impl std::fmt::Display for CaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CaError::Io(m) => write!(f, "CA file error: {m}"),
            CaError::Cert(m) => write!(f, "certificate error: {m}"),
            CaError::Tls(m) => write!(f, "TLS config error: {m}"),
        }
    }
}

impl std::error::Error for CaError {}

/// The interception CA plus a cache of per-host TLS server configs.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    /// host → a rustls `ServerConfig` presenting that host's minted leaf.
    cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Ca {
    /// Load the CA from `cert_path`/`key_path`, generating and persisting a new
    /// one if either file is missing.
    pub fn load_or_generate(cert_path: &str, key_path: &str) -> Result<Ca, CaError> {
        let have_cert = std::path::Path::new(cert_path).exists();
        let have_key = std::path::Path::new(key_path).exists();
        if have_cert && have_key {
            Self::load(cert_path, key_path)
        } else {
            Self::generate(cert_path, key_path)
        }
    }

    fn load(cert_path: &str, key_path: &str) -> Result<Ca, CaError> {
        let key_pem = std::fs::read_to_string(key_path).map_err(|e| CaError::Io(e.to_string()))?;
        let cert_pem =
            std::fs::read_to_string(cert_path).map_err(|e| CaError::Io(e.to_string()))?;
        let key = KeyPair::from_pem(&key_pem).map_err(|e| CaError::Cert(e.to_string()))?;
        // Rebuild the issuer from the persisted key and fixed CA parameters.
        // Same key and subject let leaves chain to the on-disk CA the operator
        // already trusts, without parsing its X.509 certificate.
        Ok(Ca::new(Issuer::new(ca_params()?, key), cert_pem))
    }

    fn generate(cert_path: &str, key_path: &str) -> Result<Ca, CaError> {
        let key = KeyPair::generate_for(CA_ALG).map_err(|e| CaError::Cert(e.to_string()))?;
        let params = ca_params()?;
        let cert = params
            .self_signed(&key)
            .map_err(|e| CaError::Cert(e.to_string()))?;
        let cert_pem = cert.pem();

        std::fs::write(cert_path, &cert_pem).map_err(|e| CaError::Io(e.to_string()))?;
        write_private(key_path, &key.serialize_pem())?;

        Ok(Ca::new(Issuer::new(params, key), cert_pem))
    }

    fn new(issuer: Issuer<'static, KeyPair>, cert_pem: String) -> Ca {
        Ca {
            issuer,
            cert_pem,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The CA certificate in PEM — this is what the operator installs into the
    /// workload's trust store. It is not secret.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The CA key's signature algorithm, e.g. ECDSA P-384 with SHA-384.
    pub fn key_algorithm(&self) -> &'static SignatureAlgorithm {
        self.issuer.key().algorithm()
    }

    /// Whether this is a P-256 CA from before CAs were generated on P-384. It
    /// still works — the workload, not a root program, decides what it trusts —
    /// so the caller warns rather than rotating it: a silent rotation would
    /// break every workload that trusts the old certificate.
    pub fn is_legacy_p256(&self) -> bool {
        self.key_algorithm() == &PKCS_ECDSA_P256_SHA256
    }

    /// A rustls `ServerConfig` presenting a freshly minted (and cached) leaf for
    /// `host`, so we can terminate TLS for that host.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, CaError> {
        if let Some(cfg) = self.cache.lock().unwrap().get(host).cloned() {
            return Ok(cfg);
        }
        let cfg = Arc::new(self.mint_server_config(host)?);
        self.cache
            .lock()
            .unwrap()
            .insert(host.to_string(), cfg.clone());
        Ok(cfg)
    }

    fn mint_server_config(&self, host: &str) -> Result<ServerConfig, CaError> {
        let (leaf, leaf_key) = self.mint_leaf(host)?;
        let cert_chain: Vec<CertificateDer<'static>> = vec![leaf];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        // Explicit provider so we never depend on a process-wide default; it is
        // the one that offers X25519MLKEM768.
        ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| CaError::Tls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .map_err(|e| CaError::Tls(e.to_string()))
    }

    /// A leaf for `host`, on a fresh [`LEAF_ALG`] key, signed by this CA.
    fn mint_leaf(&self, host: &str) -> Result<(CertificateDer<'static>, KeyPair), CaError> {
        let mut params = CertificateParams::new(vec![host.to_string()])
            .map_err(|e| CaError::Cert(e.to_string()))?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.use_authority_key_identifier_extension = true;
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);

        let leaf_key = KeyPair::generate_for(LEAF_ALG).map_err(|e| CaError::Cert(e.to_string()))?;
        let leaf = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| CaError::Cert(e.to_string()))?;
        Ok((leaf.der().clone(), leaf_key))
    }
}

/// A newly generated CA's key: P-384, per the root programs' direction for CAs.
const CA_ALG: &SignatureAlgorithm = &PKCS_ECDSA_P384_SHA384;

/// Every leaf's key: P-256, cheaper per handshake and unaffected by CA rules.
const LEAF_ALG: &SignatureAlgorithm = &PKCS_ECDSA_P256_SHA256;

/// The fixed CA certificate parameters. Kept in one place so `generate` and
/// `load` produce a byte-identical subject (leaves must chain to the same CA).
fn ca_params() -> Result<CertificateParams, CaError> {
    let mut params =
        CertificateParams::new(Vec::new()).map_err(|e| CaError::Cert(e.to_string()))?;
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
    Ok(params)
}

/// Write a file containing secret key material with `0600` perms on Unix.
fn write_private(path: &str, contents: &str) -> Result<(), CaError> {
    std::fs::write(path, contents).map_err(|e| CaError::Io(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| CaError::Io(e.to_string()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_persists_and_mints() {
        let dir =
            std::env::temp_dir().join(format!("seekrit-proxy-ca-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("ca.pem");
        let key = dir.join("ca-key.pem");
        let cert_s = cert.to_str().unwrap();
        let key_s = key.to_str().unwrap();

        // First call generates + persists.
        let ca = Ca::load_or_generate(cert_s, key_s).unwrap();
        assert!(ca.cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(cert.exists() && key.exists());

        // Minting a leaf for a host builds a usable server config, and is cached.
        let c1 = ca.server_config("api.example.com").unwrap();
        let c2 = ca.server_config("api.example.com").unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));

        // A second load reads the persisted CA back and can still mint.
        let ca2 = Ca::load_or_generate(cert_s, key_s).unwrap();
        assert_eq!(ca2.cert_pem(), ca.cert_pem());
        ca2.server_config("other.example.com").unwrap();

        std::fs::remove_dir_all(&dir).ok();
    }

    fn temp_paths(tag: &str) -> (std::path::PathBuf, String, String) {
        let dir =
            std::env::temp_dir().join(format!("seekrit-proxy-ca-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("ca.pem").to_str().unwrap().to_string();
        let key = dir.join("ca-key.pem").to_str().unwrap().to_string();
        (dir, cert, key)
    }

    #[test]
    fn a_fresh_ca_is_p384_and_its_leaves_are_p256() {
        let (dir, cert, key) = temp_paths("curves");
        let ca = Ca::load_or_generate(&cert, &key).unwrap();
        assert_eq!(ca.key_algorithm(), &PKCS_ECDSA_P384_SHA384);
        assert!(!ca.is_legacy_p256());
        // Persisted as P-384: reading the key back gives the same curve.
        let reloaded = Ca::load_or_generate(&cert, &key).unwrap();
        assert_eq!(reloaded.key_algorithm(), &PKCS_ECDSA_P384_SHA384);

        let (_leaf, leaf_key) = ca.mint_leaf("api.example.com").unwrap();
        assert_eq!(leaf_key.algorithm(), &PKCS_ECDSA_P256_SHA256);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A CA generated before the switch: loaded as-is, flagged, still minting.
    #[test]
    fn a_p256_ca_on_disk_keeps_working_and_is_flagged() {
        let (dir, cert, key) = temp_paths("legacy");
        let legacy_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let legacy_cert = ca_params().unwrap().self_signed(&legacy_key).unwrap();
        std::fs::write(&cert, legacy_cert.pem()).unwrap();
        std::fs::write(&key, legacy_key.serialize_pem()).unwrap();

        let ca = Ca::load_or_generate(&cert, &key).unwrap();
        assert!(ca.is_legacy_p256());
        // Not rotated: the certificate the workload trusts is the one on disk.
        assert_eq!(ca.cert_pem(), legacy_cert.pem());
        assert_eq!(
            std::fs::read_to_string(&key).unwrap(),
            legacy_key.serialize_pem()
        );
        ca.server_config("api.example.com").unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
