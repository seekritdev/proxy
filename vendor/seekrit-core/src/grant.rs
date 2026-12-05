//! Layer grant metadata used by both the launcher and its ciphertext cache.
//! Keep the wire checks in step with `packages/core/src/environment-rekey.ts`.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recipient {
    pub principal_type: String,
    pub principal_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantMetadata {
    #[serde(default = "legacy_generation")]
    pub key_generation: String,
    pub recipient: Option<Recipient>,
}

fn legacy_generation() -> String {
    "legacy".into()
}

pub enum Grant<'a> {
    Legacy,
    MlKem1024 {
        recipient: &'a Recipient,
        encapsulation: &'a str,
        ciphertext: &'a str,
    },
}

impl GrantMetadata {
    /// Validate the generation, recipient and envelope together, before using a layer.
    pub fn parse_envelope<'a>(&'a self, wrapped: &'a str) -> Result<Grant<'a>, &'static str> {
        if self.key_generation == "legacy" {
            return if self.recipient.is_none() && wrapped.starts_with("wd1.") {
                Ok(Grant::Legacy)
            } else {
                Err("invalid legacy resolve grant")
            };
        }
        if !generation_uuid(&self.key_generation) {
            return Err("invalid resolve key generation");
        }
        let recipient = self
            .recipient
            .as_ref()
            .filter(|r| !r.principal_type.is_empty() && !r.principal_id.is_empty())
            .ok_or("missing resolve grant recipient")?;
        let (encapsulation, ciphertext) = wrapped
            .strip_prefix("wd3.")
            .and_then(|parts| parts.split_once('.'))
            .ok_or("unsupported resolve grant format")?;
        // Unpadded base64url for 1568 bytes and 48 bytes; the encapsulation has
        // two unused bits in its last sextet.
        if encapsulation.len() != 2091
            || ciphertext.len() != 64
            || !base64url(encapsulation)
            || !base64url(ciphertext)
            || !b"AEIMQUYcgkosw048".contains(&encapsulation.as_bytes()[2090])
        {
            return Err("invalid ML-KEM-1024 resolve grant");
        }
        Ok(Grant::MlKem1024 {
            recipient,
            encapsulation,
            ciphertext,
        })
    }
}

fn base64url(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

// Match the UUIDs (including nil and max) accepted by the API's keyGenerationSchema.
fn generation_uuid(value: &str) -> bool {
    if matches!(
        value,
        "00000000-0000-0000-0000-000000000000" | "ffffffff-ffff-ffff-ffff-ffffffffffff"
    ) {
        return true;
    }
    value.len() == 36
        && value.bytes().enumerate().all(|(pos, byte)| match pos {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => matches!(byte, b'1'..=b'8'),
            19 => matches!(byte.to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_hexdigit(),
        })
}
