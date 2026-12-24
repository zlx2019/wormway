//! TLS of Wormway: the certificates of the listeners, and the rustls settings that present them.
//!
//! [`Certificates`] loads the certificates of every configuration as an engine of the runtime,
//! and builds the rustls [`ServerConfig`] of each TLS listener. A handshake gets, among the
//! certificates of its listener, the one whose names cover the host name the client sends
//! (SNI). Replaced certificate files take effect for new handshakes when the configuration is
//! applied again, without touching the listeners or their connections. Certificates that the
//! configuration gets through ACME are installed as they are issued, and the [`Challenges`]
//! hold the answers to the HTTP-01 challenges meanwhile. Listeners can ask clients for
//! certificates as well, whose [`ClientIdentity`] tells who they are. [`client_config`] is for
//! the other side, connections to servers.
//!
//! Signatures and key exchange use aws-lc-rs, with post-quantum key exchange first, whatever
//! the process-wide default of rustls is.

mod challenge;
mod client;
mod client_auth;
mod engine;
mod load;
mod publish;
mod resolve;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, UNIX_EPOCH};

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::server::{NoServerSessionStorage, ServerSessionMemoryCache};
use wormway_core::config::{Issue, ListenerTls, Name, UpstreamTls};
use wormway_runtime::{CertificateReport, Services, TlsReport};
use x509_parser::extensions::ParsedExtension;

pub use crate::challenge::Challenges;
pub use crate::client::{ClientSettings, client_config, fingerprint};
pub use crate::client_auth::ClientIdentity;
use crate::client_auth::ListenerVerifier;
use crate::engine::Loader;
pub use crate::load::{CertificateInfo, ClientCertificate};
use crate::load::{Loaded, parse_issued};
use crate::publish::Published;
use crate::resolve::ListenerResolver;

/// TLS 1.2 sessions that each listener keeps for resumption by session ID.
const SESSION_CACHE_SIZE: usize = 4096;

/// The certificates of the listeners. Clones share them.
#[derive(Clone)]
pub struct Certificates {
    /// Directory that relative certificate paths are resolved against.
    base: PathBuf,
    /// The certificates in effect and the index of every TLS listener, with what they are
    /// built from.
    published: Arc<Published>,
    /// The answers to the HTTP-01 challenges in progress.
    challenges: Challenges,
}

impl Certificates {
    /// Creates the certificates of a configuration file in directory `base`: relative
    /// certificate paths are resolved against it.
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self {
            base: base.into(),
            published: Arc::default(),
            challenges: Challenges::default(),
        }
    }

    /// Returns the directory that relative paths are resolved against: that of the
    /// configuration file.
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// Registers the engine that loads the certificates of every configuration with
    /// `services`, and the report of the certificates in effect.
    pub fn register(&self, services: &mut Services) {
        services.add_engine(Loader::new(self.base.clone(), self.published.clone()));
        services.set_tls_report(self.clone());
    }

    /// Builds the rustls settings of TLS listener `listener`, which offers the application
    /// protocols `alpn`, such as `h2` and `http/1.1`, in order of preference, and asks clients
    /// for certificates if `settings`, its TLS settings, say so. Every handshake takes its
    /// certificate, and the authorities for that of the client, from the ones in effect when it
    /// starts.
    pub fn server_config(
        &self,
        listener: &Name,
        settings: &ListenerTls,
        alpn: &[&[u8]],
    ) -> Result<Arc<ServerConfig>, rustls::Error> {
        let resolver = ListenerResolver::new(listener.clone(), self.published.clone());
        let builder = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?;
        let builder = match &settings.client_auth {
            Some(_) => {
                let verifier = ListenerVerifier::new(listener.clone(), self.published.clone());
                builder.with_client_cert_verifier(Arc::new(verifier))
            }
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        if settings.client_auth.is_some() {
            // A resumed session does not show the certificate again: a client would stay in
            // after its authority is gone.
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
        } else {
            // Resumption: stateless tickets for TLS 1.3 and 1.2, and a cache for TLS 1.2 session
            // IDs. Both belong to this listener and start over when it is rebuilt.
            config.session_storage = ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
            config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()?;
        }
        Ok(Arc::new(config))
    }

    /// Reads the certificate authorities in the PEM file at `path`, relative to the directory of
    /// the configuration file. The problem comes with path `at`. It reads the file, so call it
    /// on the blocking pool.
    pub fn read_authorities(
        &self,
        path: &Path,
        at: &str,
    ) -> Result<Vec<CertificateDer<'static>>, Issue> {
        load::load_authorities(&self.base.join(path)).map_err(|problem| Issue::new(at, problem))
    }

    /// Reads the files of `tls`, the settings at `at` for connections to servers, relative to the
    /// directory of the configuration file, and checks that the key belongs to the client
    /// certificate. All problems are returned, with paths under `at`, such as `<at>.ca`. It
    /// reads files, so call it on the blocking pool.
    pub fn read_client_settings(
        &self,
        tls: &UpstreamTls,
        at: &str,
    ) -> Result<ClientSettings, Vec<Issue>> {
        let authorities = tls.ca.as_ref();
        let authorities = authorities.map(|ca| self.read_authorities(ca, &format!("{at}.ca")));
        let certificate = tls.cert.as_ref().zip(tls.key.as_ref()).map(|(cert, key)| {
            let (cert, key) = (self.base.join(cert), self.base.join(key));
            load::load_client_certificate(&provider(), &cert, &key, at)
        });
        match (authorities.transpose(), certificate.transpose()) {
            (Ok(authorities), Ok(certificate)) => Ok(ClientSettings {
                authorities,
                certificate,
                unchecked: !tls.verify(),
                pins: tls.pins.clone(),
                alpn: Vec::new(),
            }),
            (authorities, certificate) => {
                let problems = [authorities.err(), certificate.err()];
                Err(problems.into_iter().flatten().collect())
            }
        }
    }

    /// Returns the details of the certificates in effect, by name.
    pub fn details(&self) -> BTreeMap<Name, CertificateInfo> {
        self.published
            .snapshot
            .load()
            .certificates
            .iter()
            .map(|(name, loaded)| (name.clone(), loaded.info.clone()))
            .collect()
    }

    /// Returns the details of certificate `name`, if it is in effect.
    pub fn info(&self, name: &Name) -> Option<CertificateInfo> {
        let snapshot = self.published.snapshot.load();
        Some(snapshot.certificates.get(name)?.info.clone())
    }

    /// Reads a certificate chain and its private key from PEM text, as ACME issues them, and
    /// checks that the key belongs to the leaf certificate. It parses the key, which takes some
    /// CPU time.
    pub fn read_issued(&self, chain: &str, key: &str) -> Result<IssuedCertificate, String> {
        parse_issued(&provider(), chain, key).map(|loaded| IssuedCertificate(Arc::new(loaded)))
    }

    /// Presents `certificate` as certificate `name` from the next handshake on, while the
    /// configuration gets `name` through ACME, in place of the one presented before.
    pub fn install(&self, name: &Name, certificate: &IssuedCertificate) {
        self.published.set_issued(name, Some(certificate.0.clone()));
    }

    /// Stops presenting the certificate issued for `name`.
    pub fn uninstall(&self, name: &Name) {
        self.published.set_issued(name, None);
    }

    /// Returns the certificate installed for `name`, if any.
    pub fn issued(&self, name: &Name) -> Option<IssuedCertificate> {
        self.published.issued(name).map(IssuedCertificate)
    }

    /// Returns the answers to the HTTP-01 challenges, which the HTTP listeners serve.
    pub fn challenges(&self) -> &Challenges {
        &self.challenges
    }
}

/// A certificate that ACME issued, read and checked, ready to be installed. Clones share it.
#[derive(Clone, Debug)]
pub struct IssuedCertificate(Arc<Loaded>);

impl IssuedCertificate {
    /// Returns the details of the leaf certificate.
    pub fn info(&self) -> &CertificateInfo {
        &self.0.info
    }

    /// Returns what identifies the certificate to ACME renewal information (RFC 9773): the key
    /// identifier of its authority and its serial number, as they are encoded in it; `None`
    /// without an authority key identifier.
    pub fn renewal_id(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let leaf = self.0.leaf()?;
        let (_, parsed) = x509_parser::parse_x509_certificate(leaf).ok()?;
        let authority =
            parsed
                .iter_extensions()
                .find_map(|extension| match extension.parsed_extension() {
                    ParsedExtension::AuthorityKeyIdentifier(authority) => {
                        authority.key_identifier.as_ref().map(|id| id.0.to_vec())
                    }
                    _ => None,
                })?;
        Some((authority, parsed.tbs_certificate.raw_serial().to_vec()))
    }
}

impl TlsReport for Certificates {
    /// Returns the certificates in effect, in name order. Validity before 1970 counts as 1970.
    fn certificates(&self) -> Vec<CertificateReport> {
        let time = |secs: i64| UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or(0));
        self.details()
            .into_iter()
            .map(|(name, info)| CertificateReport {
                name,
                not_before: time(info.not_before),
                not_after: time(info.not_after),
                names: info.names,
                issuer: info.issuer,
            })
            .collect()
    }
}

/// Returns the crypto provider of Wormway's TLS: aws-lc-rs, with post-quantum key exchange
/// first. The other TLS clients of Wormway use it too, whatever the process-wide default of
/// rustls is.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa,
        KeyPair, SerialNumber, date_time_ymd,
    };

    use super::*;
    use crate::publish::ConfigCertificates;

    /// The report tells the host names, the issuer and the validity of each certificate in
    /// effect.
    #[test]
    fn reports_the_certificates_in_effect() {
        let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        authority.distinguished_name = DistinguishedName::new();
        authority
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        let issuer = CertifiedIssuer::self_signed(authority, KeyPair::generate().unwrap()).unwrap();
        let names = vec!["site.test".to_owned(), "WWW.site.test".to_owned()];
        let mut params = CertificateParams::new(names).unwrap();
        params.not_before = date_time_ymd(2026, 1, 2);
        params.not_after = date_time_ymd(2027, 3, 4);
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        let loaded = parse_issued(&provider(), &cert.pem(), &key.serialize_pem()).unwrap();
        assert_ne!(loaded.info.subject, "CN=Test CA");
        let site: Name = "site".parse().unwrap();
        let certificates = Certificates::new(".");
        certificates
            .published
            .set_config(Arc::new(ConfigCertificates {
                files: BTreeMap::from([(site.clone(), Arc::new(loaded))]),
                ..ConfigCertificates::default()
            }));

        let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(
            TlsReport::certificates(&certificates),
            [CertificateReport {
                name: site,
                names: vec!["site.test".to_owned(), "www.site.test".to_owned()],
                issuer: "CN=Test CA".to_owned(),
                not_before: at(1_767_312_000),
                not_after: at(1_804_118_400),
            }]
        );
    }

    /// A certificate signed by an authority tells the key identifier of the authority and its
    /// serial number; a self-signed one has no authority key identifier.
    #[test]
    fn tells_the_renewal_id() {
        let certificates = Certificates::new(".");
        let mut authority = CertificateParams::new(Vec::<String>::new()).unwrap();
        authority.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let issuer = CertifiedIssuer::self_signed(authority, KeyPair::generate().unwrap()).unwrap();
        let mut params = CertificateParams::new(vec!["site.test".to_owned()]).unwrap();
        params.serial_number = Some(SerialNumber::from(vec![1, 2, 3]));
        params.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &issuer).unwrap();
        let signed = certificates
            .read_issued(&leaf.pem(), &key.serialize_pem())
            .unwrap();
        let (authority_id, serial) = signed.renewal_id().unwrap();
        assert!(!authority_id.is_empty());
        assert_eq!(serial, [1, 2, 3]);

        let own = KeyPair::generate().unwrap();
        let self_signed = CertificateParams::new(vec!["site.test".to_owned()])
            .unwrap()
            .self_signed(&own)
            .unwrap();
        let unsigned = certificates
            .read_issued(&self_signed.pem(), &own.serialize_pem())
            .unwrap();
        assert_eq!(unsigned.renewal_id(), None);
        let mismatch = certificates.read_issued(&leaf.pem(), &own.serialize_pem());
        assert!(mismatch.is_err());
    }
}
