//! Tests against small DNS servers on this machine, over every transport.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::RootCertStore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

use super::*;

/// How long any lookup of a test may take, so that a test that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);

/// What a test server knows and counts.
#[derive(Default)]
struct Zone {
    /// Questions answered so far.
    questions: AtomicUsize,
}

impl Zone {
    /// Answers `question`, a DNS message, by the first label of its name: `both` and `late` have
    /// an address of each kind, `four` and `six` have one, `slow` has none of version 6 but no
    /// answer about it either, `broken` makes the server fail, and others do not exist.
    fn answer(&self, question: &[u8]) -> Option<Vec<u8>> {
        self.questions.fetch_add(1, Ordering::SeqCst);
        let end = 12 + question[12..].iter().position(|&b| b == 0)? + 5;
        let label = &question[13..13 + usize::from(question[12])];
        let kind = u16::from_be_bytes([question[end - 4], question[end - 3]]);
        let (four, six) = (kind == 1, kind == 28);
        let address: Vec<u8> = match label {
            b"both" | b"late" | b"four" if four => vec![192, 0, 2, 1],
            b"both" | b"late" | b"six" if six => {
                [&[0x20, 1, 0xd, 0xb8][..], &[0; 11], &[1]].concat()
            }
            b"slow" if four => vec![192, 0, 2, 2],
            b"slow" => return None,
            _ => Vec::new(),
        };
        let code = match label {
            b"broken" => 2,
            b"both" | b"late" | b"four" | b"six" | b"slow" => 0,
            _ => 3,
        };
        let mut answer = question[..2].to_vec();
        // An answer with recursion, one question, and one record if there is an address.
        answer.extend([
            0x81,
            0x80 | code,
            0,
            1,
            0,
            u8::from(!address.is_empty()),
            0,
            0,
            0,
            0,
        ]);
        answer.extend(&question[12..end]);
        if !address.is_empty() {
            // The name of the question, the type, class IN and 60 seconds.
            answer.extend([0xc0, 12, 0, question[end - 3], 0, 1, 0, 0, 0, 60]);
            answer.extend((address.len() as u16).to_be_bytes());
            answer.extend(address);
        }
        Some(answer)
    }
}

/// Starts a server on UDP at `addr`. It takes a little longer to say which addresses of version 6
/// `late` has.
async fn udp_server(addr: &str) -> (SocketAddr, Arc<Zone>) {
    let socket = Arc::new(UdpSocket::bind(addr).await.unwrap());
    let (addr, zone) = (socket.local_addr().unwrap(), Arc::new(Zone::default()));
    let known = zone.clone();
    tokio::spawn(async move {
        let mut buffer = [0; 4096];
        while let Ok((len, peer)) = socket.recv_from(&mut buffer).await {
            let question = &buffer[..len];
            let Some(answer) = known.answer(question) else {
                continue;
            };
            let is_late = question[13..].starts_with(b"late") && question.contains(&28);
            let delay = Duration::from_millis(if is_late { 5 } else { 0 });
            let socket = socket.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&answer, peer).await;
            });
        }
    });
    (addr, zone)
}

/// The TLS settings of a server for `name` that offers `alpn`, and of clients that trust it.
fn tls(name: &str, alpn: &[&[u8]]) -> (TlsAcceptor, ClientConfig) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    server.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (TlsAcceptor::from(Arc::new(server)), client)
}

/// A resolver that asks `server`, with `tls` if set.
fn resolver(server: &str, tls: Option<ClientConfig>) -> Resolver {
    let settings = DnsSettings {
        servers: vec![server.parse().unwrap()],
        ..DnsSettings::default()
    };
    Resolver::with_tls(settings, tls)
}

/// Looks up `name`, whose addresses are written as text.
async fn lookup(resolver: &Resolver, name: &str) -> Result<Vec<String>, LookupError> {
    let found = tokio::time::timeout(LIMIT, resolver.lookup(name)).await;
    let found = found.expect("in time")?;
    Ok(found.iter().map(ToString::to_string).collect())
}

/// Names have the addresses of both kinds, those preferred first; answers are kept, and names
/// without addresses are told from servers that fail.
#[tokio::test]
async fn looks_names_up() {
    let (addr, zone) = udp_server("127.0.0.1:0").await;
    let four_first = resolver(&addr.to_string(), None);
    let both = Ok(vec!["192.0.2.1".to_owned(), "2001:db8::1".to_owned()]);
    assert_eq!(lookup(&four_first, "both.test").await, both);
    let asked = zone.questions.load(Ordering::SeqCst);
    assert_eq!(asked, 2);
    assert_eq!(lookup(&four_first, "both.test").await, both);
    assert_eq!(zone.questions.load(Ordering::SeqCst), asked);
    assert_eq!(lookup(&four_first, "late.test").await, both);
    let one = |address: &str| Ok(vec![address.to_owned()]);
    assert_eq!(lookup(&four_first, "four.test").await, one("192.0.2.1"));
    assert_eq!(lookup(&four_first, "six.test").await, one("2001:db8::1"));
    let missing = lookup(&four_first, "no_such-host.test").await;
    assert_eq!(missing, Err(LookupError::NotFound));
    let broken = lookup(&four_first, "broken.test").await;
    assert!(matches!(broken, Err(LookupError::Failed(_))), "{broken:?}");

    let settings = DnsSettings {
        servers: vec![DnsServer::Plain(addr)],
        prefer: IpVersion::Ipv6,
        hosts: [
            ("four.test", vec!["10.0.0.1", "fd00::1", "10.0.0.2"]),
            ("none.test", vec![]),
        ]
        .into_iter()
        .map(|(name, addresses)| {
            let addresses = addresses.iter().map(|address| address.parse().unwrap());
            (name.parse().unwrap(), addresses.collect())
        })
        .collect(),
    };
    let six_first = Resolver::new(settings);
    let both = Ok(vec!["2001:db8::1".to_owned(), "192.0.2.1".to_owned()]);
    assert_eq!(lookup(&six_first, "both.test").await, both);
    let own = ["fd00::1", "10.0.0.1", "10.0.0.2"].map(str::to_owned);
    assert_eq!(lookup(&six_first, "four.test").await, Ok(own.to_vec()));
    let none = lookup(&six_first, "none.test").await;
    assert_eq!(none, Err(LookupError::NotFound));
}

/// A server that has no answer about one kind of address does not hold the other up.
#[tokio::test]
async fn does_not_wait_for_both_kinds() {
    let (addr, _zone) = udp_server("127.0.0.1:0").await;
    let resolver = resolver(&addr.to_string(), None);
    let began = Instant::now();
    let found = lookup(&resolver, "slow.test").await;
    assert_eq!(found, Ok(vec!["192.0.2.2".to_owned()]));
    assert!(
        began.elapsed() < Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
}

/// Servers are asked over TLS, by the name that their certificate is for.
#[tokio::test]
async fn asks_over_tls() {
    let (acceptor, client) = tls("localhost", &[]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let zone = Arc::new(Zone::default());
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, zone) = (acceptor.clone(), zone.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                while let Ok(len) = stream.read_u16().await {
                    let mut question = vec![0; len.into()];
                    stream.read_exact(&mut question).await.unwrap();
                    let answer = zone.answer(&question).unwrap();
                    stream.write_u16(answer.len() as u16).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                }
            });
        }
    });
    let trusting = resolver(&format!("tls://localhost:{port}"), Some(client));
    let four = Ok(vec!["192.0.2.1".to_owned()]);
    assert_eq!(lookup(&trusting, "four.test").await, four);

    // Another authority than the ones that the system trusts, and another name.
    let (_, stranger) = tls("localhost", &[]);
    for resolver in [
        resolver(&format!("tls://localhost:{port}"), Some(stranger)),
        resolver(&format!("tls://127.0.0.1:{port}"), None),
    ] {
        let refused = lookup(&resolver, "four.test").await;
        assert!(
            matches!(refused, Err(LookupError::Failed(_))),
            "{refused:?}"
        );
    }
}

/// Servers are asked over HTTPS, at their path.
#[tokio::test]
async fn asks_over_https() {
    let (acceptor, client) = tls("localhost", &[b"h2"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let zone = Arc::new(Zone::default());
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, zone) = (acceptor.clone(), zone.clone());
            tokio::spawn(async move {
                let stream = acceptor.accept(stream).await.unwrap();
                let mut connection = h2::server::handshake(stream).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let zone = zone.clone();
                    tokio::spawn(async move {
                        assert_eq!(request.uri().path(), "/ask");
                        let mut body = request.into_body();
                        let mut question = Vec::new();
                        while let Some(Ok(data)) = body.data().await {
                            let _ = body.flow_control().release_capacity(data.len());
                            question.extend_from_slice(&data);
                        }
                        let answer = zone.answer(&question).unwrap();
                        let response = http::Response::builder()
                            .header("content-type", "application/dns-message")
                            .header("content-length", answer.len())
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        stream.send_data(answer.into(), true).unwrap();
                    });
                }
            });
        }
    });
    let resolver = resolver(&format!("https://localhost:{port}/ask"), Some(client));
    let both = Ok(vec!["192.0.2.1".to_owned(), "2001:db8::1".to_owned()]);
    assert_eq!(lookup(&resolver, "both.test").await, both);
}

/// The system knows its own servers, which know nothing about names like these.
#[tokio::test]
async fn reads_the_servers_of_the_system() {
    let resolver = Resolver::new(DnsSettings::default());
    let hosts = lookup(&resolver, "localhost").await;
    // Machines that build may have no servers at all.
    match hosts {
        Ok(addresses) => assert!(
            addresses
                .iter()
                .any(|address| address == "127.0.0.1" || address == "::1"),
            "{addresses:?}"
        ),
        Err(error) => assert!(matches!(
            error,
            LookupError::Failed(_) | LookupError::NotFound
        )),
    }
}
