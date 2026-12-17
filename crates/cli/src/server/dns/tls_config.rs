use anyhow::Context;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use tracing::warn;

/// Loads a `rustls::ServerConfig` from PEM certificate and key files.
///
/// Returns `Ok(None)` if either file is absent — the caller should skip the
/// encrypted listener and continue with plain transport. Returns `Err` only when a
/// file exists but cannot be parsed or contains an invalid key.
pub fn load_server_tls_config(
    cert_path: &str,
    key_path: &str,
    listener_name: &str,
    alpn: &[&[u8]],
) -> anyhow::Result<Option<Arc<rustls::ServerConfig>>> {
    if !Path::new(cert_path).exists() {
        warn!(
            path = cert_path,
            listener = listener_name,
            "TLS cert file not found — {listener_name} disabled"
        );
        return Ok(None);
    }
    if !Path::new(key_path).exists() {
        warn!(
            path = key_path,
            listener = listener_name,
            "TLS key file not found — {listener_name} disabled"
        );
        return Ok(None);
    }

    let cert_file =
        File::open(cert_path).with_context(|| format!("Failed to open TLS cert: {cert_path}"))?;
    let key_file =
        File::open(key_path).with_context(|| format!("Failed to open TLS key: {key_path}"))?;

    let certs: Vec<CertificateDer> = CertificateDer::pem_reader_iter(cert_file)
        .collect::<Result<_, _>>()
        .with_context(|| format!("Failed to parse TLS cert: {cert_path}"))?;

    let key = PrivateKeyDer::from_pem_reader(key_file)
        .with_context(|| format!("No valid private key found in {key_path}"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to build rustls ServerConfig")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to build rustls ServerConfig")?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();

    Ok(Some(Arc::new(config)))
}
