//! TLS to servers that Wormway connects to itself, other than through Pingora: the rustls settings
//! with the authorities, the client certificate and the checks that a configuration asks for.

use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use wormway_core::config::Fingerprint;

use crate::load::ClientCertificate;
use crate::provider;

/// What the connections to a server check, and what they show it.
#[derive(Default, PartialEq, Eq)]
pub struct ClientSettings {
    /// Authorities that the certificate of the server must come from, in place of those that the
    /// system trusts.
    pub authorities: Option<Vec<CertificateDer<'static>>>,
    /// The certificate for servers that ask for one.
    pub certificate: Option<ClientCertificate>,
    /// Whether any certificate of the server will do, whoever issued it and whatever names it
    /// has.
    pub unchecked: bool,
    /// The only certificates that will do, whoever issued them and whatever names they have, if
    /// there are some.
    pub pins: Vec<Fingerprint>,
    /// Application protocols to offer, such as `h2`, in order of preference.
    pub alpn: Vec<Vec<u8>>,
}

/// Returns the fingerprint of the certificate that `bytes` are.
pub fn fingerprint(bytes: &[u8]) -> Fingerprint {
    Fingerprint::from(<[u8; 32]>::from(Sha256::digest(bytes)))
}

/// Builds the rustls settings that `settings` ask for. Connections that share them can resume
/// each other's sessions. The first call that needs the authorities of the system reads them
/// from files, so call it on the blocking pool.
pub fn client_config(settings: &ClientSettings) -> Result<Arc<ClientConfig>, String> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?;
    let builder = if settings.unchecked || !settings.pins.is_empty() {
        let verifier = Arc::new(WhoeverIssued {
            pins: settings.pins.clone(),
            provider,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
    } else {
        let authorities = match &settings.authorities {
            Some(certificates) => Arc::new(store(certificates)?),
            None => system_authorities()?,
        };
        builder.with_root_certificates(authorities)
    };
    let mut config = match &settings.certificate {
        Some(ClientCertificate { chain, key }) => builder
            .with_client_auth_cert(chain.clone(), key.clone_key())
            .map_err(|error| format!("unusable client certificate: {error}"))?,
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols.clone_from(&settings.alpn);
    Ok(Arc::new(config))
}

/// Trusts `certificates` as authorities.
fn store(certificates: &[CertificateDer<'static>]) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    for certificate in certificates {
        store
            .add(certificate.clone())
            .map_err(|error| format!("unusable certificate authority: {error}"))?;
    }
    Ok(store)
}

/// Returns the authorities that the system trusts, or those of `SSL_CERT_FILE` and
/// `SSL_CERT_DIR`, read once. Those that rustls cannot use are left out.
fn system_authorities() -> Result<Arc<RootCertStore>, String> {
    static SYSTEM: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    if let Some(store) = SYSTEM.get() {
        return Ok(store.clone());
    }
    let found = rustls_native_certs::load_native_certs();
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(found.certs);
    if store.is_empty() {
        let reason = found
            .errors
            .first()
            .map_or_else(|| "none found".to_owned(), ToString::to_string);
        return Err(format!(
            "cannot read the certificate authorities of the system, check SSL_CERT_FILE and \
             SSL_CERT_DIR: {reason}"
        ));
    }
    Ok(SYSTEM.get_or_init(|| Arc::new(store)).clone())
}

/// Takes certificates whoever issued them: any, or only certain ones. The server still has to prove
/// that it has the key.
#[derive(Debug)]
struct WhoeverIssued {
    /// The only ones that it takes, if there are some.
    pins: Vec<Fingerprint>,
    /// Checks the signatures.
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for WhoeverIssued {
    /// Takes the certificate by its fingerprint, if that matters. Nothing else about it does.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !self.pins.is_empty() {
            let found = fingerprint(end_entity);
            if !self.pins.contains(&found) {
                let problem =
                    format!("the certificate of the server has another fingerprint: {found}");
                return Err(rustls::Error::General(problem));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    /// Checks the signature of the handshake as usual.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Checks the signature of the handshake as usual.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Returns the signature schemes that are checked.
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let algorithms = &self.provider.signature_verification_algorithms;
        algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use rustls::version::{TLS12, TLS13};
    use rustls::{CertificateError, ClientConnection, ServerConfig, ServerConnection};

    use super::*;

    /// The rustls settings of a server with a certificate for `name`, and that certificate.
    fn server(name: &str) -> (Arc<ServerConfig>, CertificateDer<'static>) {
        let made = generate_simple_self_signed([name.to_owned()]).unwrap();
        let (cert, key) = (made.cert, made.signing_key.serialize_der());
        let key = PrivateKeyDer::try_from(key).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        (Arc::new(config), cert.der().clone())
    }

    /// Makes a handshake for `site.test` in memory, and returns the application protocol.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<Option<Vec<u8>>, rustls::Error> {
        let name = ServerName::try_from("site.test").unwrap();
        let mut client = ClientConnection::new(client, name)?;
        let mut server = ServerConnection::new(server)?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            server.read_tls(&mut bytes.as_slice()).unwrap();
            server.process_new_packets()?;
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            client.read_tls(&mut bytes.as_slice()).unwrap();
            client.process_new_packets()?;
        }
        Ok(client.alpn_protocol().map(<[u8]>::to_vec))
    }

    /// Servers are checked against the authorities given, and by name, unless the checks are
    /// off; the application protocols are offered.
    #[test]
    fn checks_servers_as_asked() {
        let (site, authority) = server("site.test");
        let (other, other_authority) = server("other.test");
        let trusting = |certificate: &CertificateDer<'static>| {
            client_config(&ClientSettings {
                authorities: Some(vec![certificate.clone()]),
                alpn: vec![b"h2".to_vec()],
                ..ClientSettings::default()
            })
            .unwrap()
        };
        let agreed = handshake(trusting(&authority), site.clone()).unwrap();
        assert_eq!(agreed.as_deref(), Some(b"h2".as_slice()));
        handshake(trusting(&other_authority), site.clone()).expect_err("another authority");
        handshake(trusting(&other_authority), other.clone()).expect_err("another name");

        let unchecked = client_config(&ClientSettings {
            unchecked: true,
            ..ClientSettings::default()
        })
        .unwrap();
        assert_eq!(handshake(unchecked.clone(), site.clone()), Ok(None));
        assert_eq!(handshake(unchecked, other.clone()), Ok(None));

        let pinned = client_config(&ClientSettings {
            pins: vec![Fingerprint::from([1; 32]), fingerprint(&authority)],
            ..ClientSettings::default()
        })
        .unwrap();
        assert_eq!(handshake(pinned.clone(), site), Ok(None));
        let refused = handshake(pinned, other).expect_err("another certificate");
        let found = fingerprint(&other_authority).to_string();
        assert!(refused.to_string().ends_with(&found), "{refused}");
    }

    /// A certificate is for everybody to see, so a server that has not got its key is refused, even
    /// if little else matters.
    #[test]
    fn refuses_servers_without_the_key() {
        let (_, shown) = server("site.test");
        let another = generate_simple_self_signed(["site.test".to_owned()]).unwrap();
        let key = PrivateKeyDer::try_from(another.signing_key.serialize_der()).unwrap();
        let key = provider().key_provider.load_private_key(key).unwrap();
        let unchecked = ClientSettings {
            unchecked: true,
            ..ClientSettings::default()
        };
        let pinned = ClientSettings {
            pins: vec![fingerprint(&shown)],
            ..ClientSettings::default()
        };
        for version in [&TLS12, &TLS13] {
            for settings in [&unchecked, &pinned] {
                let own = CertifiedKey::new(vec![shown.clone()], key.clone());
                let config = ServerConfig::builder_with_provider(provider())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(SingleCertAndKey::from(own)));
                let refused = handshake(client_config(settings).unwrap(), Arc::new(config));
                let expected = rustls::Error::InvalidCertificate(CertificateError::BadSignature);
                assert_eq!(refused.expect_err("no key"), expected);
            }
        }
    }

    /// Authorities that are no certificates are refused.
    #[test]
    fn refuses_broken_authorities() {
        let broken = client_config(&ClientSettings {
            authorities: Some(vec![CertificateDer::from(b"no certificate".to_vec())]),
            ..ClientSettings::default()
        });
        let problem = broken.expect_err("a broken authority");
        assert!(
            problem.starts_with("unusable certificate authority"),
            "{problem}"
        );
    }
}
