//! Reading certificates: the chain and key from PEM files, checked against each other, and the
//! details of the leaf certificate.

use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use rustls::{Error as TlsError, InconsistentKeys};
use rustls_pki_types::pem::{self, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use wormway_core::config::{Fingerprint, Issue, Name};
use x509_parser::extensions::GeneralName;

use crate::client::fingerprint;

/// A certificate ready for handshakes, with its details.
#[derive(Debug)]
pub(crate) struct Loaded {
    /// The chain and the signing key, as rustls presents them.
    pub(crate) key: Arc<CertifiedKey>,
    /// Details of the leaf certificate.
    pub(crate) info: CertificateInfo,
}

impl Loaded {
    /// Returns the leaf certificate, to tell whether a certificate changed.
    pub(crate) fn leaf(&self) -> Option<&CertificateDer<'static>> {
        self.key.cert.first()
    }
}

/// Details of a certificate, read from its leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateInfo {
    /// Host names the certificate covers, from its subject alternative names, in lowercase. A
    /// name such as `*.example.com` covers one label in front of `example.com`.
    pub names: Vec<String>,
    /// Distinguished name of the subject.
    pub subject: String,
    /// Distinguished name of the issuer.
    pub issuer: String,
    /// Start of the validity, in seconds since the Unix epoch.
    pub not_before: i64,
    /// End of the validity, in seconds since the Unix epoch.
    pub not_after: i64,
    /// The SHA-256 of the certificate.
    pub fingerprint: Fingerprint,
    /// The SHA-256 of its public key with the algorithm, by which clients can know it as well.
    pub public_key: [u8; 32],
}

impl CertificateInfo {
    /// Whether nobody else vouches for the certificate, so that clients have to know it.
    pub fn is_self_signed(&self) -> bool {
        self.subject == self.issuer
    }

    /// Whether the certificate covers the host name `host`, in lowercase.
    pub fn covers(&self, host: &str) -> bool {
        let parent = host.split_once('.').map(|(_, parent)| parent);
        self.names.iter().any(|name| match name.strip_prefix("*.") {
            Some(wildcard) => parent == Some(wildcard),
            None => name == host,
        })
    }

    /// Reads the details of the leaf certificate `der`.
    fn parse(der: &CertificateDer<'_>) -> Result<Self, String> {
        let (_, leaf) = x509_parser::parse_x509_certificate(der)
            .map_err(|error| format!("invalid certificate: {error}"))?;
        let names = match leaf.subject_alternative_name() {
            Ok(Some(extension)) => extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(dns.to_ascii_lowercase()),
                    _ => None,
                })
                .collect(),
            Ok(None) => Vec::new(),
            Err(error) => return Err(format!("invalid subject alternative names: {error}")),
        };
        let validity = leaf.validity();
        Ok(Self {
            names,
            subject: leaf.subject().to_string(),
            issuer: leaf.issuer().to_string(),
            not_before: validity.not_before.timestamp(),
            not_after: validity.not_after.timestamp(),
            fingerprint: fingerprint(der),
            public_key: Sha256::digest(leaf.public_key().raw).into(),
        })
    }
}

/// Reads certificate `name` from the files `cert` and `key`, relative paths resolved against
/// `base`, and checks that the key belongs to the certificate. The problem comes back with the
/// path of the setting it concerns.
pub(crate) fn load(
    provider: &CryptoProvider,
    base: &Path,
    name: &Name,
    cert: &Path,
    key: &Path,
) -> Result<Loaded, Issue> {
    let at = |field: &str| format!("certificates.{name}.{field}");
    let chain = read_chain(&base.join(cert)).map_err(|e| Issue::new(at("cert"), e))?;
    let key = read_key(&base.join(key)).map_err(|e| Issue::new(at("key"), e))?;
    let info = chain
        .first()
        .ok_or_else(|| "no certificate found".to_owned())
        .and_then(CertificateInfo::parse)
        .map_err(|e| Issue::new(at("cert"), e))?;
    let key = certify(provider, chain, key, &format!("certificates.{name}"))?;
    Ok(Loaded {
        key: Arc::new(key),
        info,
    })
}

/// Reads a certificate chain and its private key from PEM text, as ACME issues them, and checks
/// that the key belongs to the leaf certificate.
pub(crate) fn parse_issued(
    provider: &CryptoProvider,
    chain: &str,
    key: &str,
) -> Result<Loaded, String> {
    let chain = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot parse the certificate chain: {error}"))?;
    let info = chain
        .first()
        .ok_or_else(|| "no certificate found".to_owned())
        .and_then(CertificateInfo::parse)?;
    let key = PrivateKeyDer::from_pem_slice(key.as_bytes())
        .map_err(|error| format!("cannot parse the private key: {error}"))?;
    let key = certify(provider, chain, key, "certificate").map_err(|issue| issue.to_string())?;
    Ok(Loaded {
        key: Arc::new(key),
        info,
    })
}

/// Pairs `chain` with `key` and checks that the key belongs to the leaf certificate. Problems
/// come with paths under `at`: `<at>.cert`, `<at>.key` or `at` itself.
fn certify(
    provider: &CryptoProvider,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    at: &str,
) -> Result<CertifiedKey, Issue> {
    let signing = provider
        .key_provider
        .load_private_key(key)
        .map_err(|error| {
            Issue::new(
                format!("{at}.key"),
                format!("unusable private key: {error}"),
            )
        })?;
    let key = CertifiedKey::new(chain, signing);
    match key.keys_match() {
        // Some keys cannot tell their public key; the handshake still works with them.
        Ok(()) | Err(TlsError::InconsistentKeys(InconsistentKeys::Unknown)) => Ok(key),
        Err(TlsError::InconsistentKeys(InconsistentKeys::KeyMismatch)) => Err(Issue::new(
            at,
            "the private key does not belong to the certificate",
        )),
        Err(error) => Err(Issue::new(
            format!("{at}.cert"),
            format!("unusable certificate: {error}"),
        )),
    }
}

/// A certificate chain and its private key, which Wormway presents to servers that ask for one.
#[derive(PartialEq, Eq)]
pub struct ClientCertificate {
    /// The chain, leaf first.
    pub chain: Vec<CertificateDer<'static>>,
    /// The private key, in a format that can be told from its bytes alone.
    pub key: PrivateKeyDer<'static>,
}

/// Reads the client certificate in the PEM files at `cert` and `key` and checks that the key
/// belongs to it. Problems come with paths under `at`.
pub(crate) fn load_client_certificate(
    provider: &CryptoProvider,
    cert: &Path,
    key: &Path,
    at: &str,
) -> Result<ClientCertificate, Issue> {
    let chain = read_chain(cert)
        .and_then(|chain| check_certificates(cert, chain))
        .map_err(|e| Issue::new(format!("{at}.cert"), e))?;
    let key = read_key(key).map_err(|e| Issue::new(format!("{at}.key"), e))?;
    // Pingora tells the format of the key from its bytes, and panics if it cannot.
    if PrivateKeyDer::try_from(key.secret_der()).is_err() {
        return Err(Issue::new(
            format!("{at}.key"),
            "unsupported private key format",
        ));
    }
    certify(provider, chain.clone(), key.clone_key(), at)?;
    Ok(ClientCertificate { chain, key })
}

/// Reads the certificate authorities in the PEM file at `path`.
pub(crate) fn load_authorities(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    read_chain(path).and_then(|certificates| check_certificates(path, certificates))
}

/// Checks that each of `certificates`, read from `path`, is an X.509 certificate.
fn check_certificates(
    path: &Path,
    certificates: Vec<CertificateDer<'static>>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    for certificate in &certificates {
        if let Err(error) = x509_parser::parse_x509_certificate(certificate) {
            return Err(format!(
                "invalid certificate in {}: {error}",
                path.display()
            ));
        }
    }
    Ok(certificates)
}

/// Reads the certificate chain in the PEM file at `path`.
fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let pem = read(path)?;
    let chain = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot parse {}: {error}", path.display()))?;
    if chain.is_empty() {
        return Err(format!("no certificate found in {}", path.display()));
    }
    Ok(chain)
}

/// Reads the private key in the PEM file at `path`: PKCS #8, PKCS #1 (RSA) or SEC1 (EC).
fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let pem = read(path)?;
    PrivateKeyDer::from_pem_slice(&pem).map_err(|error| match error {
        pem::Error::NoItemsFound => format!("no private key found in {}", path.display()),
        error => format!("cannot parse {}: {error}", path.display()),
    })
}

/// Reads the file at `path`, with the path in the error.
fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

#[cfg(test)]
pub(crate) mod tests {
    use rcgen::{CertificateParams, KeyPair, PublicKeyData};
    use tempfile::TempDir;
    use wormway_core::config::Certificate;

    use super::*;
    use crate::provider;

    /// Writes a self-signed certificate for `names` and its key into `dir` as `<file>.crt` and
    /// `<file>.key`, and returns the certificate setting for them.
    pub(crate) fn write_certificate(dir: &Path, file: &str, names: &[&str]) -> Certificate {
        let key = KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let cert = CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(dir.join(format!("{file}.crt")), cert.pem()).unwrap();
        std::fs::write(dir.join(format!("{file}.key")), key.serialize_pem()).unwrap();
        Certificate {
            cert: Some(format!("{file}.crt").into()),
            key: Some(format!("{file}.key").into()),
            acme: None,
        }
    }

    /// Loads `certificate` from `dir` as certificate `site`.
    fn load_from(dir: &TempDir, certificate: &Certificate) -> Result<Loaded, Issue> {
        load(
            &provider(),
            dir.path(),
            &"site".parse().unwrap(),
            certificate.cert.as_deref().unwrap(),
            certificate.key.as_deref().unwrap(),
        )
    }

    /// A certificate and its key are read, with the names and validity of the leaf.
    #[test]
    fn reads_certificates_and_their_details() {
        let dir = TempDir::new().unwrap();
        let certificate = write_certificate(dir.path(), "site", &["Example.com", "*.example.com"]);
        let loaded = load_from(&dir, &certificate).unwrap();
        assert_eq!(loaded.info.names, ["example.com", "*.example.com"]);
        assert!(loaded.info.not_before < loaded.info.not_after);
        assert_eq!(loaded.key.cert.len(), 1);

        // Absolute paths are used as they are.
        let absolute = Certificate {
            cert: Some(dir.path().join("site.crt")),
            key: Some(dir.path().join("site.key")),
            acme: None,
        };
        let elsewhere = TempDir::new().unwrap();
        assert!(load_from(&elsewhere, &absolute).is_ok());
    }

    /// The details tell what pins the certificate, whether it signs itself, and which hosts it
    /// covers: a wildcard stands for one label.
    #[test]
    fn tells_what_clients_have_to_know() {
        let authority = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let issuer = rcgen::Issuer::new(params, authority);
        let key = KeyPair::generate().unwrap();
        let mut params =
            CertificateParams::new(vec!["example.com".to_owned(), "*.example.org".to_owned()])
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "example.com");
        let own = params.self_signed(&key).unwrap();
        let signed = params.signed_by(&key, &issuer).unwrap();
        let [own_info, info] =
            [&own, &signed].map(|cert| CertificateInfo::parse(cert.der()).unwrap());
        assert!(own_info.is_self_signed());
        assert!(!info.is_self_signed());
        assert_eq!(info.fingerprint, fingerprint(signed.der()));
        assert_ne!(info.fingerprint, own_info.fingerprint);
        let public_key: [u8; 32] = Sha256::digest(key.subject_public_key_info()).into();
        assert_eq!(
            (info.public_key, own_info.public_key),
            (public_key, public_key)
        );
        for (host, covered) in [
            ("example.com", true),
            ("www.example.com", false),
            ("a.example.org", true),
            ("example.org", false),
            ("a.b.example.org", false),
            ("com", false),
        ] {
            assert_eq!(info.covers(host), covered, "{host}");
        }
    }

    /// Missing and malformed files, and a key of another certificate, are reported at their
    /// setting.
    #[test]
    fn reports_unusable_files() {
        let dir = TempDir::new().unwrap();
        let site = write_certificate(dir.path(), "site", &["example.com"]);
        let other = write_certificate(dir.path(), "other", &["example.org"]);
        let issue = |certificate: Certificate| load_from(&dir, &certificate).unwrap_err();

        let missing = issue(Certificate {
            cert: Some("missing.crt".into()),
            ..site.clone()
        });
        assert_eq!(missing.path, "certificates.site.cert");
        assert!(missing.message.starts_with("cannot read"), "{missing}");

        let key_as_cert = issue(Certificate {
            cert: site.key.clone(),
            ..site.clone()
        });
        assert_eq!(key_as_cert.path, "certificates.site.cert");
        assert!(
            key_as_cert.message.starts_with("no certificate found"),
            "{key_as_cert}"
        );

        let cert_as_key = issue(Certificate {
            key: site.cert.clone(),
            ..site.clone()
        });
        assert_eq!(cert_as_key.path, "certificates.site.key");
        assert!(
            cert_as_key.message.starts_with("no private key found"),
            "{cert_as_key}"
        );

        let mismatch = issue(Certificate {
            key: other.key,
            ..site
        });
        assert_eq!(mismatch.path, "certificates.site");
        assert_eq!(
            mismatch.message,
            "the private key does not belong to the certificate"
        );
    }

    /// A client certificate comes with its key; a key of another certificate is reported at
    /// the TLS settings.
    #[test]
    fn reads_client_certificates() {
        let dir = TempDir::new().unwrap();
        write_certificate(dir.path(), "wormway", &["wormway.test"]);
        write_certificate(dir.path(), "other", &["other.test"]);
        let read = |cert: &str, key: &str| {
            load_client_certificate(
                &provider(),
                &dir.path().join(cert),
                &dir.path().join(key),
                "upstreams.api.tls",
            )
        };
        let client = read("wormway.crt", "wormway.key").unwrap();
        assert_eq!(client.chain.len(), 1);
        let mismatch = read("wormway.crt", "other.key").err().unwrap();
        assert_eq!(mismatch.path, "upstreams.api.tls");
        let missing = read("wormway.crt", "missing.key").err().unwrap();
        assert_eq!(missing.path, "upstreams.api.tls.key");
    }

    /// Certificate authorities are read from PEM; a file without certificates or with a
    /// malformed one is rejected.
    #[test]
    fn reads_certificate_authorities() {
        let dir = TempDir::new().unwrap();
        write_certificate(dir.path(), "ca", &["ca.test"]);
        assert_eq!(
            load_authorities(&dir.path().join("ca.crt")).unwrap().len(),
            1
        );
        let none = load_authorities(&dir.path().join("ca.key")).unwrap_err();
        assert!(none.starts_with("no certificate found"), "{none}");
        let garbage = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        std::fs::write(dir.path().join("bad.crt"), garbage).unwrap();
        let bad = load_authorities(&dir.path().join("bad.crt")).unwrap_err();
        assert!(bad.starts_with("invalid certificate"), "{bad}");
    }
}
