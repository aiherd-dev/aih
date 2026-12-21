//! Client trust roots: the bundled Mozilla set plus whatever the machine trusts.
use std::sync::{Arc, OnceLock};

/// ⚠️ The system store is added, never substituted: a box with no readable
/// keychain (the sandbox, `errSecNoKeychain`) must still have usable roots.
pub fn root_store() -> rustls::RootCertStore {
    static STORE: OnceLock<rustls::RootCertStore> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            roots
        })
        .clone()
}

pub fn config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(root_store())
                    .with_no_client_auth(),
            )
        })
        .clone()
}

#[cfg(test)]
mod tests {
    #[test]
    fn keeps_bundled_roots() {
        assert!(super::root_store().len() >= webpki_roots::TLS_SERVER_ROOTS.len());
    }
}
