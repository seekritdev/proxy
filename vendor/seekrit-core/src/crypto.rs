//! Client-side decryption, bit-compatible with `packages/crypto` (WebCrypto).
//!
//! A service token carries its own P-256 private key. With it we:
//!   1. unwrap each environment DEK from its `wd1.` blob
//!      (ECDH P-256 -> HKDF-SHA256 -> AES-256-GCM), and
//!   2. decrypt each secret from its `sc1.` blob
//!      (AES-256-GCM, AAD = `<environmentId>/<NAME>`).
//!
//! Plaintext is produced only here, in-process, and never touches disk or the
//! network. The 32-byte DEK is zeroized as soon as a layer is drained.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::DecodePrivateKey;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::b64;
use crate::error::{CoreError, CoreResult};

/// Must match `HKDF_INFO` in `packages/crypto/src/wrap.ts`.
const WRAP_HKDF_INFO: &[u8] = b"seekrit/wrap-dek/v1";
const TOKEN_PREFIX: &str = "skt_";

/// Encrypt bytes directly to a requester's public P-256 JWK, matching wrapDek.
/// No private recipient key or plaintext is sent to the control plane.
pub fn wrap_to_public_key(plaintext: &[u8], recipient_jwk: &str) -> CoreResult<String> {
    let jwk: serde_json::Value = serde_json::from_str(recipient_jwk)
        .map_err(|_| CoreError::Crypto("invalid recipient public key".into()))?;
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk.get("d").is_some() {
        return Err(CoreError::Crypto("expected a public P-256 key".into()));
    }
    let coordinate = |name: &str| -> CoreResult<Vec<u8>> {
        let value = jwk[name]
            .as_str()
            .ok_or_else(|| CoreError::Crypto("missing public coordinate".into()))?;
        let bytes = b64::decode(value)
            .map_err(|_| CoreError::Crypto("invalid public coordinate".into()))?;
        if bytes.len() != 32 {
            return Err(CoreError::Crypto("invalid public coordinate".into()));
        }
        Ok(bytes)
    };
    let mut point = vec![4];
    point.extend(coordinate("x")?);
    point.extend(coordinate("y")?);
    let recipient = PublicKey::from_sec1_bytes(&point)
        .map_err(|_| CoreError::Crypto("invalid recipient public key".into()))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    let ephemeral = loop {
        getrandom::fill(seed.as_mut())
            .map_err(|_| CoreError::Crypto("secure RNG unavailable".into()))?;
        if let Ok(key) = SecretKey::from_slice(seed.as_ref()) {
            break key;
        }
    };
    let shared = diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto("secure RNG unavailable".into()))?;
    getrandom::fill(&mut iv).map_err(|_| CoreError::Crypto("secure RNG unavailable".into()))?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes());
    let mut wrapping = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_HKDF_INFO, wrapping.as_mut())
        .map_err(|_| CoreError::Crypto("key wrapping failed".into()))?;
    let ciphertext = aes_gcm_encrypt(&wrapping, &iv, plaintext, &[])?;
    Ok(format!(
        "wd1.{}.{}.{}.{}",
        b64::encode(ephemeral.public_key().to_sec1_point(false).as_bytes()),
        b64::encode(&salt),
        b64::encode(&iv),
        b64::encode(&ciphertext)
    ))
}

/// Whether a local credential advertises the ML-KEM-1024 grant capability.
pub fn has_ml_kem(token: &str) -> bool {
    token
        .strip_prefix(TOKEN_PREFIX)
        .and_then(|rest| rest.split_once('_'))
        .is_some_and(|(_, fields)| fields.starts_with("v3."))
}

/// Return only the independent v2 auth credential. Legacy tokens fail closed.
/// Accept a full local bundle or an already stripped credential; never a key.
pub fn service_token_auth(token: &str) -> CoreResult<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    if let Some((id, fields)) = token.split_once("_v3.") {
        let mut parts = fields.split('.');
        let (Some(auth), Some(key), Some(seed), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(CoreError::MalformedToken(
                "invalid upgraded service-token bundle".into(),
            ));
        };
        if !id
            .strip_prefix("skt_")
            .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
            || auth.len() != 43
            || !base64url(auth)
            || !base64url(key)
            || seed.len() != 86
            || !base64url(seed)
            || !matches!(seed.as_bytes().last(), Some(b'A' | b'Q' | b'g' | b'w'))
        {
            return Err(CoreError::MalformedToken(
                "invalid upgraded service-token bundle".into(),
            ));
        }
        let bearer = format!("{id}_v2.{auth}");
        return Ok(Cow::Owned(bearer));
    }
    v2_auth(token).map(Cow::Borrowed)
}

fn base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn v2_auth(token: &str) -> CoreResult<&str> {
    let invalid = || {
        CoreError::MalformedToken(
            "a v2 service token is required for API access; replace legacy tokens in the dashboard"
                .into(),
        )
    };
    let rest = token.strip_prefix("skt_").ok_or_else(invalid)?;
    let (id, parts) = rest.split_once("_v2.").ok_or_else(invalid)?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(invalid());
    }
    let (auth, key) = match parts.split_once('.') {
        Some((auth, key)) => (auth, Some(key)),
        None => (parts, None),
    };
    if auth.len() != 43 || !base64url(auth) || key.is_some_and(|k| !base64url(k)) {
        return Err(invalid());
    }
    Ok(&token[..4 + id.len() + 4 + auth.len()])
}

/// The private half of a service token, recovered from the `skt_…` string.
pub struct TokenKey {
    pub(crate) recipient: Option<Box<crate::token::MlKemRecipient>>,
    secret: SecretKey,
}

pub struct ProvisionerKeys {
    pub decryption: TokenKey,
    target_key: crate::token::MlKemRecipient,
    pub authentication: Zeroizing<Vec<u8>>,
    pub authorization: Zeroizing<Vec<u8>>,
    pub id: String,
}

impl ProvisionerKeys {
    /// The registered P-256 identity signs the ML-KEM-1024 target key derived from the
    /// same root. The key is deterministic, so the proof is too in what it binds: the
    /// dashboard computes the identical proof at registration, and a provisioner
    /// registered before target keys existed publishes it once. The broker can relay
    /// the proof but cannot substitute a recipient, because only the root signs.
    pub fn target_key_proof(&self) -> CoreResult<String> {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        let public = self.target_key.public_key()?;
        let binding = serde_json::to_vec(&["seekrit/provisioner-target-key/v1", &self.id, public])
            .map_err(|e| CoreError::Crypto(e.to_string()))?;
        let signer = SigningKey::from(&self.decryption.secret);
        let signature: Signature = signer.sign(&binding);
        Ok(format!("{public}.{}", b64::encode(&signature.to_bytes())))
    }

    pub fn open_target(
        &self,
        wrapped: &str,
        org_id: &str,
        target_id: &str,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        if wrapped.starts_with("wd1.") {
            return unwrap_wrapped_key(wrapped, &self.decryption);
        }
        let fields = split_blob(wrapped, "ptc1", 2)?;
        let info = serde_json::to_vec(&[
            "seekrit/provisioner-target/ptc1",
            org_id,
            &self.id,
            target_id,
            self.target_key.public_key()?,
        ])
        .map_err(|e| CoreError::Crypto(e.to_string()))?;
        self.target_key.open_hpke(fields[0], fields[1], &info)
    }
}

/// Separate authentication from decryption even when deployment supplies only
/// one root environment variable. The broker receives only the derived MAC key.
pub fn provisioner_keys(root: &[u8]) -> CoreResult<ProvisionerKeys> {
    use sha2::Digest;
    if root.len() != 32 {
        return Err(CoreError::Crypto(
            "provisioner root must be 32 bytes".into(),
        ));
    }
    let hk = Hkdf::<Sha256>::new(Some(&[]), root);
    let mut scalar = Zeroizing::new([0u8; 32]);
    hk.expand(b"seekrit/provisioner/decryption/v2", scalar.as_mut())
        .map_err(|_| CoreError::Crypto("key derivation failed".into()))?;
    let secret = SecretKey::from_slice(scalar.as_ref())
        .map_err(|_| CoreError::Crypto("invalid provisioner root; generate another key".into()))?;
    let mut authentication = Zeroizing::new(vec![0u8; 32]);
    hk.expand(
        b"seekrit/provisioner/authentication/v2",
        authentication.as_mut(),
    )
    .map_err(|_| CoreError::Crypto("key derivation failed".into()))?;
    let public = secret.public_key().to_sec1_point(false);
    let mut authorization = Zeroizing::new(vec![0u8; 32]);
    hk.expand(
        b"seekrit/provisioner/authorization/v2",
        authorization.as_mut(),
    )
    .map_err(|_| CoreError::Crypto("key derivation failed".into()))?;
    let bytes = public.as_bytes();
    let digest = Sha256::digest(
        format!(
            "{}.{}",
            b64::encode(&bytes[1..33]),
            b64::encode(&bytes[33..65])
        )
        .as_bytes(),
    );
    let id = format!("prv_{}", &b64::encode(digest.as_ref())[..32]);
    let mut seed = Zeroizing::new(vec![0u8; 64]);
    hk.expand(b"seekrit/provisioner/target/ml-kem-1024/v1", seed.as_mut())
        .map_err(|_| CoreError::Crypto("target key derivation failed".into()))?;
    Ok(ProvisionerKeys {
        target_key: crate::token::MlKemRecipient::from_seed_bytes(&id, seed)?,
        decryption: TokenKey {
            secret,
            recipient: None,
        },
        authentication,
        authorization,
        id,
    })
}

impl TokenKey {
    /// Parse the private key from a v2 bundle, or a legacy token for offline use.
    pub fn parse(token: &str) -> CoreResult<TokenKey> {
        if !token.starts_with(TOKEN_PREFIX) {
            return Err(CoreError::MalformedToken("must start with skt_".into()));
        }
        // token = "skt_" + id + "_" + key ; split off the id, keep the rest.
        let rest = &token[TOKEN_PREFIX.len()..];
        let sep = rest
            .find('_')
            .ok_or_else(|| CoreError::MalformedToken("missing key segment".into()))?;
        let mut key_b64 = &rest[sep + 1..];
        if let Some(v3) = key_b64.strip_prefix("v3.") {
            service_token_auth(token)?;
            let mut fields = v3.split('.').skip(1);
            let (Some(pkcs8), Some(seed)) = (fields.next(), fields.next()) else {
                return Err(CoreError::MalformedToken(
                    "missing private key material".into(),
                ));
            };
            let mut key = Self::from_pkcs8_base64(pkcs8)?;
            key.recipient = Some(Box::new(crate::token::MlKemRecipient::from_seed(
                &token[..TOKEN_PREFIX.len() + sep],
                seed,
            )?));
            return Ok(key);
        }
        if key_b64.starts_with("v2.") {
            service_token_auth(token)?;
            key_b64 = key_b64
                .strip_prefix("v2.")
                .unwrap()
                .split_once('.')
                .ok_or_else(|| {
                    CoreError::MalformedToken("auth credential has no private key".into())
                })?
                .1;
        }
        if key_b64.is_empty() {
            return Err(CoreError::MalformedToken("empty key segment".into()));
        }
        Self::from_pkcs8_base64(key_b64)
    }

    pub fn recipient(&self) -> Option<&crate::token::MlKemRecipient> {
        self.recipient.as_deref()
    }

    /// Open a versioned KMS grant using the original local service credential.
    pub fn open_kms_grant(
        &self,
        org: &str,
        key_id: &str,
        version: u32,
        purpose: &str,
        wrapped: &str,
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        if wrapped.starts_with("wd1.") {
            return unwrap_wrapped_key(wrapped, self);
        }
        self.recipient()
            .ok_or_else(|| {
                CoreError::Crypto("KMS grant requires an upgraded service token".into())
            })?
            .open_kms(org, key_id, version, purpose, wrapped)
    }

    pub fn open_layer(
        &self,
        org_id: Option<&str>,
        layer: &crate::resolve::Layer,
    ) -> CoreResult<Dek> {
        crate::token::open_layer(self, self.recipient.as_deref(), org_id, layer)
    }

    /// Recover the P-256 part shared by the v2 and upgraded local bundles.
    pub fn from_pkcs8_base64(key_b64: &str) -> CoreResult<TokenKey> {
        let der = Zeroizing::new(
            b64::decode(key_b64)
                .map_err(|e| CoreError::MalformedToken(format!("key is not base64url: {e}")))?,
        );
        let secret = SecretKey::from_pkcs8_der(&der)
            .map_err(|_| CoreError::MalformedToken("private key is corrupted".into()))?;
        Ok(TokenKey {
            secret,
            recipient: None,
        })
    }
}

/// Unwrap a `wd1.<eph>.<salt>.<iv>.<ct>` grant to its raw plaintext bytes using
/// the token's private key: ECDH P-256 → HKDF-SHA256 → AES-256-GCM, matching
/// `wrapDek`/`unwrapDek` in `packages/crypto/src/wrap.ts`.
///
/// The grant may wrap key material of any length: a 32-byte environment/KMS DEK
/// (see [`unwrap_dek`]) or a longer PKCS8 private key for a KMS `sign` key (see
/// [`crate::sign`]). Bytes are returned zeroizing.
pub fn unwrap_wrapped_key(wrapped: &str, key: &TokenKey) -> CoreResult<Zeroizing<Vec<u8>>> {
    let parts = split_blob(wrapped, "wd1", 4)?;
    let eph_raw = b64::decode(parts[0]).map_err(|e| crypto_err("wrapped key", e))?;
    let salt = b64::decode(parts[1]).map_err(|e| crypto_err("wrapped key", e))?;
    let iv = b64::decode(parts[2]).map_err(|e| crypto_err("wrapped key", e))?;
    let ct = b64::decode(parts[3]).map_err(|e| crypto_err("wrapped key", e))?;

    // Ephemeral public key: raw SEC1 uncompressed point (0x04 || X || Y).
    let ephemeral = PublicKey::from_sec1_bytes(&eph_raw)
        .map_err(|_| CoreError::Crypto("wrapped key: bad ephemeral public key".into()))?;

    // ECDH shared secret == X-coordinate of the shared point (matches
    // WebCrypto deriveBits(ECDH, .., 256)).
    let shared = diffie_hellman(self_scalar(key), ephemeral.as_affine());
    let mut ikm = shared.raw_secret_bytes().to_vec();

    // HKDF-SHA256(salt, info) -> 32-byte AES-256-GCM wrapping key.
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut wrapping = [0u8; 32];
    hk.expand(WRAP_HKDF_INFO, &mut wrapping)
        .map_err(|_| CoreError::Crypto("wrapped key: HKDF expand failed".into()))?;
    ikm.zeroize();

    let plaintext = aes_gcm_decrypt(&wrapping, &iv, &ct, &[]).map_err(|_| {
        CoreError::Crypto("key unwrap failed: wrong private key or tampered grant".into())
    })?;
    wrapping.zeroize();
    Ok(Zeroizing::new(plaintext))
}

/// Unwrap an environment/KMS DEK from a `wd1.` grant using the token's private
/// key. Like [`unwrap_wrapped_key`] but pins the result to a 32-byte AES key.
pub fn unwrap_dek(wrapped: &str, key: &TokenKey) -> CoreResult<Dek> {
    let bytes = unwrap_wrapped_key(wrapped, key)?;
    if bytes.len() != 32 {
        return Err(CoreError::Crypto(
            "DEK unwrap produced a non-256-bit key".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(Dek(out))
}

/// A 32-byte environment data-encryption key. Zeroized on drop.
///
/// The same type also carries the raw material of a KMS `encrypt` key — a
/// managed AES-256-GCM key reaches a client as a `wd1.` grant, exactly like an
/// environment DEK, so [`unwrap_dek`] recovers both. The KMS envelope
/// operations live in [`crate::kms`] and read this material via
/// [`Dek::material`].
pub struct Dek([u8; 32]);

impl Dek {
    /// Construct a DEK from raw 32-byte material a client already holds.
    ///
    /// The zero-knowledge invariant is about the *server*, which never possesses
    /// key bytes; a client legitimately does. The usual path is [`unwrap_dek`]
    /// from a `wd1.` grant, but the KMS gateway's tests (and any caller importing
    /// external key material) build a DEK directly. The bytes are copied into a
    /// `Dek`, which zeroizes them on drop.
    pub fn from_material(material: [u8; 32]) -> Dek {
        Dek(material)
    }

    /// Borrow the 32-byte key for a client that performs its own AES-GCM decryption.
    pub fn material(&self) -> &[u8; 32] {
        &self.0
    }

    /// Decrypt one `sc1.<iv>.<ct>` secret blob. `aad` binds the ciphertext to
    /// `<environmentId>/<NAME>`; a mismatch fails the GCM tag check.
    pub fn decrypt_secret(&self, blob: &str, aad: &[u8]) -> CoreResult<String> {
        let parts = split_blob(blob, "sc1", 2)?;
        let iv = b64::decode(parts[0]).map_err(|e| crypto_err("secret", e))?;
        let ct = b64::decode(parts[1]).map_err(|e| crypto_err("secret", e))?;
        let plaintext = aes_gcm_decrypt(&self.0, &iv, &ct, aad).map_err(|_| {
            CoreError::Crypto(
                "secret decryption failed: wrong key, tampered data, or mismatched context".into(),
            )
        })?;
        // Secret values are UTF-8 (same as the browser/CLI, which TextDecode).
        String::from_utf8(plaintext)
            .map_err(|_| CoreError::Crypto("secret is not valid UTF-8".into()))
    }
}

impl Drop for Dek {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn self_scalar(key: &TokenKey) -> p256::NonZeroScalar {
    key.secret.to_nonzero_scalar()
}

/// AES-256-GCM decrypt. `ct` is ciphertext||tag (WebCrypto layout); `iv` is 12
/// bytes; `aad` is the additional authenticated data (may be empty).
pub(crate) fn aes_gcm_decrypt(
    key32: &[u8; 32],
    iv: &[u8],
    ct: &[u8],
    aad: &[u8],
) -> CoreResult<Vec<u8>> {
    if iv.len() != 12 {
        return Err(CoreError::Crypto("invalid GCM nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key32)
        .map_err(|_| CoreError::Crypto("invalid AES key length".into()))?;
    let mut nonce = Nonce::default();
    nonce.copy_from_slice(iv);
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| CoreError::Crypto("AES-GCM authentication failed".into()))
}

/// AES-256-GCM encrypt. Returns ciphertext||tag (WebCrypto layout, matching what
/// `crypto.subtle.encrypt` produces). `iv` is 12 bytes; `aad` may be empty.
pub(crate) fn aes_gcm_encrypt(
    key32: &[u8; 32],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> CoreResult<Vec<u8>> {
    if iv.len() != 12 {
        return Err(CoreError::Crypto("invalid GCM nonce length".into()));
    }
    let cipher = Aes256Gcm::new_from_slice(key32)
        .map_err(|_| CoreError::Crypto("invalid AES key length".into()))?;
    let mut nonce = Nonce::default();
    nonce.copy_from_slice(iv);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Crypto("AES-GCM encryption failed".into()))
}

/// Split `prefix.part1.part2.…` into exactly `count` dot-separated parts after
/// verifying the version prefix. Mirrors `splitBlob` in the TS crypto package.
pub(crate) fn split_blob<'a>(
    blob: &'a str,
    prefix: &str,
    count: usize,
) -> CoreResult<Vec<&'a str>> {
    let mut it = blob.split('.');
    let got = it.next();
    if got != Some(prefix) {
        return Err(CoreError::Crypto(format!(
            "expected {prefix}. blob, got {}",
            got.unwrap_or("")
        )));
    }
    let parts: Vec<&str> = it.collect();
    if parts.len() != count {
        return Err(CoreError::Crypto(format!(
            "malformed {prefix} blob: expected {count} parts, got {}",
            parts.len()
        )));
    }
    Ok(parts)
}

fn crypto_err(what: &str, e: String) -> CoreError {
    CoreError::Crypto(format!("{what}: {e}"))
}

/// AAD binding a secret ciphertext to its environment + name.
/// Matches `secretAad` in `packages/crypto/src/aes.ts`.
pub fn secret_aad(environment_id: &str, name: &str) -> Vec<u8> {
    format!("{environment_id}/{name}").into_bytes()
}
