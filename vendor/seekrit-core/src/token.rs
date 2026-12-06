//! A local service-token bundle. Only `auth` leaves the process.

use std::borrow::Cow;
use std::sync::OnceLock;

use crate::grant::{Grant, GrantMetadata};
use crate::resolve::Layer;
use crate::{
    b64,
    crypto::{service_token_auth, unwrap_dek, Dek, TokenKey},
};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha512, kem::MlKem1024, Deserializable, Kem, OpModeR, Serializable,
};
use zeroize::Zeroizing;

use crate::{CoreError as Error, CoreResult as Result};

pub struct ServiceToken<'a> {
    pub auth: Cow<'a, str>,
    key: Option<TokenKey>,
}

impl<'a> ServiceToken<'a> {
    pub fn parse(token: &'a str) -> Result<Self> {
        let auth = service_token_auth(token)?;
        let key = if auth == token {
            None
        } else {
            Some(TokenKey::parse(token)?)
        };
        Ok(Self { auth, key })
    }

    pub fn legacy_key(&self) -> Result<&TokenKey> {
        self.key
            .as_ref()
            .ok_or_else(|| Error::MalformedToken("auth credential has no private key".into()))
    }

    pub fn recipient(&self) -> Option<&MlKemRecipient> {
        self.key.as_ref()?.recipient.as_deref()
    }
}

pub struct MlKemRecipient {
    principal_id: String,
    seed: Zeroizing<Vec<u8>>,
    // Expand once, only when a switched layer actually needs the key.
    key: OnceLock<std::result::Result<RecipientKey, hpke::HpkeError>>,
}

struct RecipientKey {
    private: <MlKem1024 as Kem>::PrivateKey,
    public: String,
}

impl MlKemRecipient {
    /// Load the ML-KEM part of a local service token without its API credential.
    pub fn from_seed(id: &str, seed: &str) -> Result<Self> {
        let seed = Zeroizing::new(
            b64::decode(seed)
                .map_err(|_| Error::MalformedToken("invalid ML-KEM-1024 seed".into()))?,
        );
        Self::from_seed_bytes(id, seed)
    }

    pub(crate) fn from_seed_bytes(id: &str, seed: Zeroizing<Vec<u8>>) -> Result<Self> {
        if seed.len() != 64 {
            return Err(Error::MalformedToken(
                "invalid ML-KEM-1024 seed length".into(),
            ));
        }
        Ok(Self {
            principal_id: id.into(),
            seed,
            key: OnceLock::new(),
        })
    }

    fn key(&self) -> Result<&RecipientKey> {
        self.key
            .get_or_init(|| {
                let private = <MlKem1024 as Kem>::PrivateKey::from_bytes(&self.seed)?;
                let public = format!(
                    "mlkem1024.{}",
                    b64::encode(&MlKem1024::sk_to_pk(&private).to_bytes())
                );
                Ok(RecipientKey { private, public })
            })
            .as_ref()
            .map_err(|_| Error::MalformedToken("invalid ML-KEM-1024 seed".into()))
    }

    pub(crate) fn public_key(&self) -> Result<&str> {
        Ok(&self.key()?.public)
    }

    /// Authenticate an upgraded grant and recover its environment key.
    pub fn open_grant(
        &self,
        org_id: Option<&str>,
        environment_id: &str,
        metadata: &GrantMetadata,
        wrapped: &str,
    ) -> Result<Dek> {
        let Grant::MlKem1024 {
            recipient,
            encapsulation,
            ciphertext,
        } = metadata
            .parse_envelope(wrapped)
            .map_err(|e| Error::Crypto(e.into()))?
        else {
            return Err(Error::Crypto("expected an ML-KEM-1024 grant".into()));
        };
        let org_id = org_id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| Error::Crypto("missing resolve organization id".into()))?;
        if environment_id.is_empty()
            || recipient.principal_type != "service_token"
            || recipient.principal_id != self.principal_id
        {
            return Err(Error::Crypto(
                "ML-KEM-1024 grant does not address this environment and service token".into(),
            ));
        }
        let key = self.key()?;
        // The exact HPKE info tuple used by @seekrit/crypto's grantInfo.
        let info = serde_json::to_vec(&[
            "seekrit/environment-grant/wd3",
            org_id,
            environment_id,
            &recipient.principal_type,
            &self.principal_id,
            &metadata.key_generation,
            &key.public,
        ])
        .map_err(|e| Error::Crypto(e.to_string()))?;
        let bytes = self.open_hpke(encapsulation, ciphertext, &info)?;
        Ok(Dek::from_material(bytes.as_slice().try_into().map_err(
            |_| Error::Crypto("invalid environment key length".into()),
        )?))
    }

    pub(crate) fn open_hpke(
        &self,
        encapsulation: &str,
        ciphertext: &str,
        info: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let invalid = || Error::Crypto("ML-KEM-1024 grant authentication failed".into());
        let enc = b64::decode(encapsulation).map_err(|_| invalid())?;
        let enc = <MlKem1024 as Kem>::EncappedKey::from_bytes(&enc).map_err(|_| invalid())?;
        let ct = b64::decode(ciphertext).map_err(|_| invalid())?;
        hpke::single_shot_open::<AesGcm256, HkdfSha512, MlKem1024>(
            &OpModeR::Base,
            &self.key()?.private,
            &enc,
            info,
            &ct,
            &[],
        )
        .map(Zeroizing::new)
        .map_err(|_| invalid())
    }

    pub(crate) fn open_kms(
        &self,
        org: &str,
        key_id: &str,
        version: u32,
        purpose: &str,
        wrapped: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let parts = crate::crypto::split_blob(wrapped, "kw1", 2)?;
        let info = serde_json::to_vec(&(
            "seekrit/kms-grant/kw1",
            org,
            key_id,
            version,
            purpose,
            "service_token",
            &self.principal_id,
            &self.key()?.public,
        ))
        .map_err(|e| Error::Crypto(e.to_string()))?;
        self.open_hpke(parts[0], parts[1], &info)
    }
}

/// Open a grant using the suite bound to this physical layer.
pub fn open_layer(
    key: &TokenKey,
    recipient_key: Option<&MlKemRecipient>,
    org_id: Option<&str>,
    layer: &Layer,
) -> Result<Dek> {
    if layer.grant.key_generation == "legacy" {
        layer
            .grant
            .parse_envelope(&layer.wrapped_dek)
            .map_err(|e| Error::Crypto(e.into()))?;
        return unwrap_dek(&layer.wrapped_dek, key);
    }
    recipient_key
        .ok_or_else(|| {
            Error::Crypto("ML-KEM-1024 grant requires an upgraded service token".into())
        })?
        .open_grant(
            org_id,
            &layer.environment_id,
            &layer.grant,
            &layer.wrapped_dek,
        )
}
