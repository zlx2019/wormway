//! The certificates of clients, for the listeners that ask for them.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use wormway_core::config::Name;
use x509_parser::extensions::GeneralName;

use crate::provider;
use crate::publish::Published;

/// Builds the check of client certificates that must come from one of `authorities`. Clients
/// without a certificate pass too if `optional`.
pub(crate) fn verifier(
    authorities: &[CertificateDer<'static>],
    optional: bool,
) -> Result<Arc<dyn ClientCertVerifier>, String> {
    let mut roots = RootCertStore::empty();
    for authority in authorities {
        roots
            .add(authority.clone())
            .map_err(|error| format!("unusable certificate authority: {error}"))?;
    }
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider());
    let builder = if optional {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    builder
        .build()
        .map_err(|error| format!("unusable certificate authorities: {error}"))
}

/// Checks the client certificates of one listener with the check in effect, so that a changed
/// file of authorities takes effect without rebuilding the listener.
#[derive(Debug)]
pub(crate) struct ListenerVerifier {
    /// The listener.
    listener: Name,
    /// The checks in effect.
    published: Arc<Published>,
}

impl ListenerVerifier {
    /// Creates the check of `listener`.
    pub(crate) fn new(listener: Name, published: Arc<Published>) -> Self {
        Self {
            listener,
            published,
        }
    }

    /// Returns the check in effect. The listener asks for certificates, so there is one, except
    /// while the listener is being taken away: then no certificate passes.
    fn current(&self) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
        let snapshot = self.published.snapshot.load();
        snapshot
            .verifier(self.listener.as_str())
            .ok_or_else(|| TlsError::General("no check of client certificates".to_owned()))
    }
}

impl ClientCertVerifier for ListenerVerifier {
    /// Whether clients without a certificate are refused.
    fn client_auth_mandatory(&self) -> bool {
        self.current()
            .map_or(true, |verifier| verifier.client_auth_mandatory())
    }

    /// No hints: the authorities may change while the listener lives, and clients then offer
    /// what they have.
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// Checks the chain of a client.
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.current()?
            .verify_client_cert(end_entity, intermediates, now)
    }

    /// Checks the signature of a client with TLS 1.2.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.current()?.verify_tls12_signature(message, cert, dss)
    }

    /// Checks the signature of a client with TLS 1.3.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.current()?.verify_tls13_signature(message, cert, dss)
    }

    /// The signatures that the crypto provider can check.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Who a client is, by the certificate that it showed and a listener checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The certificate, in DER.
    pub certificate: Vec<u8>,
    /// Distinguished name of the subject.
    pub subject: String,
    /// The common name of the subject, or else the first alternative name; empty without both.
    pub name: String,
    /// The serial number, in lowercase hex without leading zeros.
    pub serial: String,
    /// The SHA-256 of the certificate, in lowercase hex.
    pub fingerprint: String,
}

impl ClientIdentity {
    /// Reads the identity in `certificate`, in DER.
    pub fn read(certificate: &[u8]) -> Result<Self, String> {
        let (_, parsed) = x509_parser::parse_x509_certificate(certificate)
            .map_err(|error| format!("invalid certificate: {error}"))?;
        let common_name = parsed
            .subject()
            .iter_common_name()
            .find_map(|name| name.as_str().ok())
            .filter(|name| !name.is_empty());
        let alternative_name = || {
            let names = parsed.subject_alternative_name().ok().flatten()?;
            names
                .value
                .general_names
                .iter()
                .find_map(|name| match name {
                    GeneralName::DNSName(name)
                    | GeneralName::RFC822Name(name)
                    | GeneralName::URI(name) => Some(*name),
                    _ => None,
                })
        };
        let name = common_name.or_else(alternative_name).unwrap_or_default();
        Ok(Self {
            subject: parsed.subject().to_string(),
            name: name.to_owned(),
            serial: format!("{:x}", parsed.tbs_certificate.serial),
            fingerprint: Sha256::digest(certificate)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            certificate: certificate.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType, SerialNumber};

    use super::*;

    /// The identity in a certificate for `common_name`, if set, with alternative names `names`.
    fn identity(common_name: Option<&str>, names: &[&str]) -> ClientIdentity {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        if let Some(name) = common_name {
            params.distinguished_name.push(DnType::CommonName, name);
        }
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Acme");
        params.serial_number = Some(SerialNumber::from_slice(&[0x0A, 0xBC]));
        params.subject_alt_names = names
            .iter()
            .map(|name| SanType::DnsName((*name).try_into().unwrap()))
            .collect();
        let certificate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        ClientIdentity::read(certificate.der()).unwrap()
    }

    /// The name comes from the common name, or else from the first alternative name.
    #[test]
    fn reads_identities() {
        let alice = identity(Some("alice"), &["laptop.test"]);
        assert_eq!(alice.name, "alice");
        assert!(alice.subject.contains("CN=alice") && alice.subject.contains("O=Acme"));
        assert_eq!(alice.serial, "abc");
        assert_eq!(alice.fingerprint.len(), 64);
        let hash = Sha256::digest(&alice.certificate);
        assert!(alice.fingerprint.starts_with(&format!("{:02x}", hash[0])));
        assert_eq!(identity(None, &["laptop.test"]).name, "laptop.test");
        assert_eq!(identity(None, &[]).name, "");
        assert!(ClientIdentity::read(b"nonsense").is_err());
    }
}
