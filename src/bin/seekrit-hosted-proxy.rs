use std::error::Error;
use std::sync::Arc;

use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use seekrit_proxy::hosted::{serve, HostedProxy};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cert = std::env::var("SEEKRIT_PROXY_TLS_CERT")?;
    let key = Zeroizing::new(std::env::var("SEEKRIT_PROXY_TLS_KEY")?);
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        CertificateDer::pem_slice_iter(cert.as_bytes()).collect::<Result<_, _>>()?,
        PrivateKeyDer::from_pem_slice(key.as_bytes())?,
    )?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let addr = std::env::var("SEEKRIT_PROXY_LISTEN").unwrap_or_else(|_| "0.0.0.0:8443".into());
    let listener = TcpListener::bind(addr).await?;
    eprintln!(
        "seekrit hosted HTTPS proxy listening on {}",
        listener.local_addr()?
    );
    serve(
        listener,
        TlsAcceptor::from(Arc::new(tls)),
        Arc::new(HostedProxy::new()?),
    )
    .await?;
    Ok(())
}
