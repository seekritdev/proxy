//! The TLS crypto both legs of the proxy run on.
//!
//! The proxy speaks TLS twice per intercepted request: as a **server** to the
//! workload (a leaf minted by [`crate::ca`]) and as a **client** to the upstream
//! (through reqwest). Both legs use [`provider`], which is *ring* plus one key
//! exchange *ring* does not have: **X25519MLKEM768**, the hybrid post-quantum
//! group Chrome, Firefox, Cloudflare and OpenSSL 3.5+ negotiate by default.
//!
//! Why not rustls' own hybrid: rustls ships X25519MLKEM768 only for its
//! `aws-lc-rs` provider, which would put a C/CMake (and, on Windows, NASM) build
//! into all seven release targets — including the `cross` musl builds and the
//! `scratch` image this binary is designed around. The ML-KEM half here is
//! RustCrypto's `ml-kem`, already in this binary through `seekrit-core`'s HPKE,
//! and the X25519 half is *ring*'s. The combiner is the same shape as rustls'
//! `aws_lc_rs::pq::hybrid`, and `tests/pq_tls.rs` checks it against that
//! independent implementation in both directions.
//!
//! Group *selection* is the client's call in rustls (the server takes the first
//! group in the client's `supported_groups` it also supports), so the order of
//! [`KX_GROUPS`] decides what the upstream leg *offers*; on the interception
//! leg it only matters that the hybrid is present.

use std::sync::{Arc, OnceLock};

use rustls::crypto::ring::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{ClientConfig, RootCertStore};

/// Key exchange groups, most preferred first: the post-quantum hybrid, then the
/// classical groups behind it for peers that do not speak it yet.
pub static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// The X25519MLKEM768 hybrid group (`0x11EC`,
/// draft-ietf-tls-ecdhe-mlkem), usable as client and server.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &hybrid::X25519MlKem768;

/// *ring*'s provider with [`KX_GROUPS`] in place of its own key exchange list.
///
/// Built once and shared. Everything that builds a rustls config in this crate
/// passes it explicitly, so nothing depends on a process-wide default.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            // rustls 0.23.48 deprecates this constructor because *ring* has no
            // post-quantum key exchange; that gap is what `kx_groups` fills.
            #[allow(deprecated)]
            let ring = rustls::crypto::ring::default_provider();
            Arc::new(CryptoProvider {
                kx_groups: KX_GROUPS.to_vec(),
                ..ring
            })
        })
        .clone()
}

/// The upstream leg's TLS config: [`provider`], the Mozilla root set reqwest's
/// `rustls-tls` feature trusts (`webpki-roots`), and the ALPN list reqwest
/// would set itself (`h2`, then `http/1.1`).
pub fn client_config() -> ClientConfig {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    client_config_with_roots(roots)
}

/// [`client_config`] against an explicit root store — what the tests use to
/// reach an upstream holding a test certificate.
pub fn client_config_with_roots(roots: RootCertStore) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    // reqwest only fills ALPN in on configs it builds; a preconfigured one is
    // used as-is, so without this every upstream would be HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem §3), from RustCrypto ML-KEM-768
/// and *ring* X25519.
///
/// - client share: ML-KEM-768 encapsulation key (1184) ‖ X25519 public (32)
/// - server share: ML-KEM-768 ciphertext (1088) ‖ X25519 public (32)
/// - shared secret: ML-KEM shared key (32) ‖ X25519 shared secret (32)
///
/// ML-KEM comes *first* in every field — the reverse of SecP256r1MLKEM768, and
/// the detail most likely to be got wrong, which is why the interop test exists.
mod hybrid {
    use ml_kem::array::Array;
    use ml_kem::{
        Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport, MlKem768, Seed, B32,
    };
    use rustls::crypto::ring::kx_group::X25519;
    use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
    use rustls::ffdhe_groups::FfdheGroup;
    use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
    use zeroize::Zeroizing;

    const EK_LEN: usize = 1184;
    const CT_LEN: usize = 1088;
    const X25519_LEN: usize = 32;

    fn invalid_share() -> Error {
        Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
    }

    /// Fill `buf` from the provider's CSPRNG (*ring*'s `SystemRandom`), so a
    /// failing OS RNG is a handshake error rather than a panic.
    fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
        super::provider()
            .secure_random
            .fill(buf)
            .map_err(|_| Error::FailedToGetRandomBytes)
    }

    #[derive(Debug)]
    pub(super) struct X25519MlKem768;

    impl SupportedKxGroup for X25519MlKem768 {
        /// Client role: a fresh ML-KEM-768 key pair and a fresh X25519 share.
        fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            // FIPS 203 ML-KEM.KeyGen from a 64-byte (d ‖ z) seed.
            let mut seed = Zeroizing::new(Seed::default());
            fill_random(seed.as_mut_slice())?;
            let dk = DecapsulationKey768::from_seed(*seed);
            let classical = X25519.start()?;

            let mut pub_key = Vec::with_capacity(EK_LEN + X25519_LEN);
            pub_key.extend_from_slice(&dk.encapsulation_key().to_bytes());
            pub_key.extend_from_slice(classical.pub_key());
            Ok(Box::new(Active {
                dk,
                classical,
                pub_key,
            }))
        }

        /// Server role: encapsulate to the client's key and answer its X25519
        /// share, in one step.
        fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
            if client_share.len() != EK_LEN + X25519_LEN {
                return Err(invalid_share());
            }
            let (ek, x25519_share) = client_share.split_at(EK_LEN);
            let ek = Array::try_from(ek).map_err(|_| invalid_share())?;
            // `new` runs FIPS 203 §7.2's encapsulation-key (modulus) check.
            let ek = EncapsulationKey768::new(&ek).map_err(|_| invalid_share())?;
            let mut m = Zeroizing::new(B32::default());
            fill_random(m.as_mut_slice())?;
            // ML-KEM.Encaps_internal with 32 fresh random bytes is exactly
            // ML-KEM.Encaps; taking the randomness here keeps an RNG failure
            // a returned error.
            let (ct, ss_pq) = ek.encapsulate_deterministic(&m);
            let ss_pq = Zeroizing::new(ss_pq);
            let classical = X25519.start_and_complete(x25519_share)?;

            let mut pub_key = Vec::with_capacity(CT_LEN + X25519_LEN);
            pub_key.extend_from_slice(&ct);
            pub_key.extend_from_slice(&classical.pub_key);
            Ok(CompletedKeyExchange {
                group: NamedGroup::X25519MLKEM768,
                pub_key,
                secret: concat_secret(&ss_pq, classical.secret.secret_bytes()),
            })
        }

        fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
            None
        }

        fn name(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }

        fn usable_for_version(&self, version: ProtocolVersion) -> bool {
            version == ProtocolVersion::TLSv1_3
        }
    }

    /// A client-side exchange in flight.
    struct Active {
        dk: DecapsulationKey768,
        classical: Box<dyn ActiveKeyExchange>,
        pub_key: Vec<u8>,
    }

    impl ActiveKeyExchange for Active {
        fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
            if server_share.len() != CT_LEN + X25519_LEN {
                return Err(invalid_share());
            }
            let (ct, x25519_share) = server_share.split_at(CT_LEN);
            let ct: ml_kem::Ciphertext<MlKem768> =
                Array::try_from(ct).map_err(|_| invalid_share())?;
            // Implicit rejection: a bad ciphertext yields a pseudorandom key,
            // and the handshake then fails at Finished, as the spec intends.
            let ss_pq = Zeroizing::new(self.dk.decapsulate(&ct));
            let Active { classical, .. } = *self;
            let ss_classical = classical.complete(x25519_share)?;
            Ok(concat_secret(&ss_pq, ss_classical.secret_bytes()))
        }

        /// Lets a rustls client also offer the plain X25519 share (computed
        /// once) in the same ClientHello, so a server without the hybrid
        /// answers without a HelloRetryRequest.
        fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
            Some((NamedGroup::X25519, self.classical.pub_key()))
        }

        fn complete_hybrid_component(
            self: Box<Self>,
            peer_pub_key: &[u8],
        ) -> Result<SharedSecret, Error> {
            let Active { classical, .. } = *self;
            classical.complete(peer_pub_key)
        }

        fn pub_key(&self) -> &[u8] {
            &self.pub_key
        }

        fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
            None
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::X25519MLKEM768
        }
    }

    /// ML-KEM shared key ‖ X25519 shared secret. `SharedSecret` zeroizes on drop.
    fn concat_secret(pq: &[u8], classical: &[u8]) -> SharedSecret {
        let mut secret = Vec::with_capacity(pq.len() + classical.len());
        secret.extend_from_slice(pq);
        secret.extend_from_slice(classical);
        SharedSecret::from(secret)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn shares_have_the_draft_lengths() {
            let client = X25519MlKem768.start().unwrap();
            assert_eq!(client.pub_key().len(), EK_LEN + X25519_LEN);
            assert_eq!(
                client.hybrid_component().map(|(g, k)| (g, k.len())),
                Some((NamedGroup::X25519, X25519_LEN))
            );
            // The X25519 half of the hybrid share *is* the standalone share.
            assert_eq!(
                &client.pub_key()[EK_LEN..],
                client.hybrid_component().unwrap().1
            );

            let server = X25519MlKem768.start_and_complete(client.pub_key()).unwrap();
            assert_eq!(server.pub_key.len(), CT_LEN + X25519_LEN);
            assert_eq!(server.secret.secret_bytes().len(), 64);
        }

        #[test]
        fn both_roles_agree() {
            let client = X25519MlKem768.start().unwrap();
            let server = X25519MlKem768.start_and_complete(client.pub_key()).unwrap();
            let secret = client.complete(&server.pub_key).unwrap();
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        }

        /// The server's secret, rebuilt from its two halves computed separately:
        /// ML-KEM first, X25519 second. Swapped halves would still agree with
        /// our own client, which is why this is checked on its own.
        #[test]
        fn server_secret_is_ml_kem_then_x25519() {
            let dk = DecapsulationKey768::from_seed(Seed::from([7u8; 64]));
            let x25519 = X25519.start().unwrap();
            let mut share = dk.encapsulation_key().to_bytes().to_vec();
            share.extend_from_slice(x25519.pub_key());

            let server = X25519MlKem768.start_and_complete(&share).unwrap();
            let (ct, server_x25519) = server.pub_key.split_at(CT_LEN);
            let ct: ml_kem::Ciphertext<MlKem768> = Array::try_from(ct).unwrap();
            let ss_pq = dk.decapsulate(&ct);
            let ss_x25519 = x25519.complete(server_x25519).unwrap();

            let mut expected = ss_pq.to_vec();
            expected.extend_from_slice(ss_x25519.secret_bytes());
            assert_eq!(server.secret.secret_bytes(), &expected[..]);
        }

        #[test]
        fn rejects_malformed_shares() {
            assert!(matches!(
                X25519MlKem768.start_and_complete(&[0u8; 10]),
                Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
            ));
            // Right length, but an encapsulation key whose coefficients are not
            // reduced mod q fails FIPS 203's input check.
            let bad = vec![0xffu8; EK_LEN + X25519_LEN];
            assert!(X25519MlKem768.start_and_complete(&bad).is_err());

            let client = X25519MlKem768.start().unwrap();
            assert!(client.complete(&[0u8; CT_LEN]).is_err());
        }

        #[test]
        fn hybrid_component_completes_plain_x25519() {
            let client = X25519MlKem768.start().unwrap();
            let x25519_share = client.hybrid_component().unwrap().1.to_vec();
            let server = X25519.start_and_complete(&x25519_share).unwrap();
            let secret = client.complete_hybrid_component(&server.pub_key).unwrap();
            assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        }
    }
}
