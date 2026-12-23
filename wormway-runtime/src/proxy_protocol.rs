//! The PROXY protocol, versions 1 and 2: the header with which a proxy in front starts a
//! connection to tell the address of its client. Listeners read it, and services that pass
//! connections on can write it.
//!
//! The specification is at <https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use wormway_core::config::ProxyProtocol;

/// How long a proxy may take to send the header.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest header taken, as in Nginx; version 2 may carry more than addresses.
const MAX_LEN: usize = 4096;
/// The longest header of version 1, line break included.
const MAX_LEN_V1: usize = 107;
/// Bytes looked at in one go: more than most headers have.
const CHUNK: usize = 256;
/// What headers of version 1 start with.
const START_V1: &[u8] = b"PROXY ";
/// What headers of version 2 start with.
const SIGNATURE_V2: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// Length of the fixed part of version 2: the signature, version and command, address family
/// and protocol, and the length of the rest.
const FIXED_LEN_V2: usize = 16;

/// Why a connection from a trusted proxy has no usable header.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HeaderError {
    /// The connection failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The connection ended inside the header.
    #[error("closed before the end of the PROXY protocol header")]
    Closed,
    /// The header did not arrive in time.
    #[error("no PROXY protocol header within {}s", TIMEOUT.as_secs())]
    Late,
    /// The connection starts with something else, or with a broken header.
    #[error("{0}")]
    Invalid(&'static str),
}

/// The part of the byte for family and protocol of version 2 that says TCP.
const STREAM: u8 = 1;
/// The part that says UDP.
const DATAGRAM: u8 = 2;

/// Returns the header of `version` that tells a server which TCP connection it gets: the one that
/// `client` opened to `server`.
pub fn proxy_header(version: ProxyProtocol, client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    match version {
        ProxyProtocol::V1 => {
            let (client_ip, server_ip) = same_family(client.ip(), server.ip());
            let family = if client_ip.is_ipv4() { "TCP4" } else { "TCP6" };
            let (from, to) = (client.port(), server.port());
            format!("PROXY {family} {client_ip} {server_ip} {from} {to}\r\n").into_bytes()
        }
        ProxyProtocol::V2 => header_v2(STREAM, client, server),
    }
}

/// Returns the header, of version 2, for the start of every datagram that `client` sent to
/// `server`.
pub fn datagram_header(client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    header_v2(DATAGRAM, client, server)
}

/// Writes a header of version 2 for `protocol`.
fn header_v2(protocol: u8, client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    let (family, mut addresses) = match same_family(client.ip(), server.ip()) {
        (IpAddr::V4(client), IpAddr::V4(server)) => {
            (0x10, [client.octets(), server.octets()].concat())
        }
        (client, server) => {
            let (client, server) = (mapped(client), mapped(server));
            (0x20, [client.octets(), server.octets()].concat())
        }
    };
    addresses.extend(client.port().to_be_bytes());
    addresses.extend(server.port().to_be_bytes());
    let mut header = SIGNATURE_V2.to_vec();
    header.extend([0x21, family | protocol]);
    // 12 or 36 bytes.
    header.extend((addresses.len() as u16).to_be_bytes());
    header.extend(addresses);
    header
}

/// Returns `client` and `server` as addresses of the same family: both IPv4, or both IPv6 with an
/// IPv4 address mapped.
fn same_family(client: IpAddr, server: IpAddr) -> (IpAddr, IpAddr) {
    match (client.to_canonical(), server.to_canonical()) {
        (client, server) if client.is_ipv4() == server.is_ipv4() => (client, server),
        (client, server) => (mapped(client).into(), mapped(server).into()),
    }
}

/// Returns `ip` as an IPv6 address.
fn mapped(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

/// Reads the header at the start of `stream`, and not one byte more. Returns the address of the
/// client, or `None` if the header tells none: the proxy then speaks for itself, as in its
/// health checks, or does not know.
pub(crate) async fn read(stream: &mut TcpStream) -> Result<Option<SocketAddr>, HeaderError> {
    match tokio::time::timeout(TIMEOUT, read_header(stream)).await {
        Ok(result) => result,
        Err(_) => Err(HeaderError::Late),
    }
}

/// Does what [`read`] says, without a time limit.
async fn read_header(stream: &mut TcpStream) -> Result<Option<SocketAddr>, HeaderError> {
    let mut header = Vec::new();
    loop {
        // Look at what is there before taking it: what follows the header, such as a TLS
        // handshake, has to stay in the socket.
        let taken = header.len();
        header.resize(taken + CHUNK, 0);
        let seen = stream.peek(&mut header[taken..]).await?;
        if seen == 0 {
            return Err(HeaderError::Closed);
        }
        header.truncate(taken + seen);
        match parse(&header).map_err(HeaderError::Invalid)? {
            Parsed::Complete { len, client } => {
                stream.read_exact(&mut header[taken..len]).await?;
                return Ok(client);
            }
            // The header does not end here, so all of this belongs to it.
            Parsed::Partial => {
                stream.read_exact(&mut header[taken..]).await?;
            }
        }
    }
}

/// What the start of a connection says.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// The header is complete.
    Complete {
        /// Its length.
        len: usize,
        /// The address of the client, if the header tells one.
        client: Option<SocketAddr>,
    },
    /// More of the header is to come.
    Partial,
}

/// Parses the header that `bytes` start with.
fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
    if starts_alike(bytes, SIGNATURE_V2) {
        parse_v2(bytes)
    } else if starts_alike(bytes, START_V1) {
        parse_v1(bytes)
    } else {
        Err("no PROXY protocol header")
    }
}

/// Whether `bytes` start with `start`, as far as they go.
fn starts_alike(bytes: &[u8], start: &[u8]) -> bool {
    let common = bytes.len().min(start.len());
    bytes[..common] == start[..common]
}

/// Parses a header of version 1, a line such as `PROXY TCP4 192.0.2.1 198.51.100.1 56324 443`.
fn parse_v1(bytes: &[u8]) -> Result<Parsed, &'static str> {
    const INVALID: &str = "invalid PROXY protocol header of version 1";
    let line = &bytes[..bytes.len().min(MAX_LEN_V1)];
    let Some(end) = line.windows(2).position(|pair| pair == b"\r\n") else {
        return if line.len() < MAX_LEN_V1 {
            Ok(Parsed::Partial)
        } else {
            Err(INVALID)
        };
    };
    let len = end + 2;
    let line = std::str::from_utf8(&line[..end]).map_err(|_| INVALID)?;
    let mut fields = line.split(' ').skip(1);
    let family = fields.next().ok_or(INVALID)?;
    if family == "UNKNOWN" {
        // Whatever follows is to be ignored.
        return Ok(Parsed::Complete { len, client: None });
    }
    let mut field = || fields.next().ok_or(INVALID);
    let (client, _destination) = (field()?, field()?);
    let (port, _destination_port) = (field()?, field()?);
    if fields.next().is_some() {
        return Err(INVALID);
    }
    let ip: IpAddr = client.parse().map_err(|_| INVALID)?;
    if !matches!(
        (family, ip),
        ("TCP4", IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_))
    ) {
        return Err(INVALID);
    }
    let port = port.parse().map_err(|_| INVALID)?;
    Ok(Parsed::Complete {
        len,
        client: Some(SocketAddr::new(ip, port)),
    })
}

/// Parses a header of version 2, which is binary.
fn parse_v2(bytes: &[u8]) -> Result<Parsed, &'static str> {
    const INVALID: &str = "invalid PROXY protocol header of version 2";
    let Some((fixed, rest)) = bytes.split_first_chunk::<FIXED_LEN_V2>() else {
        return Ok(Parsed::Partial);
    };
    let [.., command, family, high, low] = *fixed;
    let rest_len = usize::from(u16::from_be_bytes([high, low]));
    let len = FIXED_LEN_V2 + rest_len;
    if len > MAX_LEN {
        return Err("PROXY protocol header longer than 4096 bytes");
    }
    // The version, then LOCAL, for connections of the proxy itself, or PROXY.
    let local = match command {
        0x20 => true,
        0x21 => false,
        _ => return Err(INVALID),
    };
    let Some(rest) = rest.get(..rest_len) else {
        return Ok(Parsed::Partial);
    };
    // TCP over IPv4 and over IPv6; the client of anything else has no such address.
    let client = match family {
        _ if local => None,
        0x11 => {
            let addresses = rest.first_chunk::<12>().ok_or(INVALID)?;
            let [a, b, c, d, _, _, _, _, high, low, ..] = *addresses;
            let port = u16::from_be_bytes([high, low]);
            Some(SocketAddr::from((Ipv4Addr::new(a, b, c, d), port)))
        }
        0x21 => {
            let addresses = rest.first_chunk::<36>().ok_or(INVALID)?;
            let ip = addresses.first_chunk::<16>().ok_or(INVALID)?;
            let port = u16::from_be_bytes([addresses[32], addresses[33]]);
            Some(SocketAddr::from((Ipv6Addr::from(*ip), port)))
        }
        _ => None,
    };
    Ok(Parsed::Complete { len, client })
}

#[cfg(test)]
mod tests {
    use wormway_testing::garbled;

    use super::*;

    /// A complete header of `len` bytes that tells `client`.
    fn complete(len: usize, client: Option<&str>) -> Result<Parsed, &'static str> {
        Ok(Parsed::Complete {
            len,
            client: client.map(|client| client.parse().unwrap()),
        })
    }

    /// A header of version 2 with `command` and `family` in front of `rest`.
    fn v2(command: u8, family: u8, rest: &[u8]) -> Vec<u8> {
        let mut header = SIGNATURE_V2.to_vec();
        header.extend([command, family]);
        header.extend(u16::try_from(rest.len()).unwrap().to_be_bytes());
        header.extend(rest);
        header
    }

    /// Lines of version 1 tell the client, unless its address is unknown, and end where the
    /// connection goes on.
    #[test]
    fn parses_version_1() {
        let line = b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n";
        assert_eq!(parse(line), complete(line.len(), Some("192.0.2.1:56324")));
        let more = [line.as_slice(), b"GET / HTTP/1.1\r\n\r\n"].concat();
        assert_eq!(parse(&more), complete(line.len(), Some("192.0.2.1:56324")));
        let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\n";
        assert_eq!(
            parse(line),
            complete(line.len(), Some("[2001:db8::1]:4000"))
        );
        for line in ["PROXY UNKNOWN\r\n", "PROXY UNKNOWN ff:ff 1 2 3 4\r\n"] {
            assert_eq!(parse(line.as_bytes()), complete(line.len(), None), "{line}");
        }
        for end in 1..line.len() {
            assert_eq!(parse(&line[..end]), Ok(Parsed::Partial), "{end}");
        }
    }

    /// Lines that break the format are rejected, and so are those without an end.
    #[test]
    fn rejects_broken_version_1() {
        for line in [
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 56324 443 1\r\n",
            "PROXY TCP4 2001:db8::1 2001:db8::2 4000 443\r\n",
            "PROXY TCP6 192.0.2.1 198.51.100.1 56324 443\r\n",
            "PROXY TCP4 192.0.2.300 198.51.100.1 56324 443\r\n",
            "PROXY TCP4 192.0.2.1 198.51.100.1 70000 443\r\n",
            "PROXY UDP4 192.0.2.1 198.51.100.1 56324 443\r\n",
            "PROXY \r\n",
            &format!("PROXY UNKNOWN {}", "x".repeat(MAX_LEN_V1)),
        ] {
            assert!(parse(line.as_bytes()).is_err(), "{line}");
        }
        for text in ["GET / HTTP/1.1\r\n", "PROXIED", "\u{16}\u{3}\u{1}"] {
            assert_eq!(
                parse(text.as_bytes()),
                Err("no PROXY protocol header"),
                "{text}"
            );
        }
    }

    /// Version 2 tells the client of TCP connections, whatever else the header carries, and
    /// none for connections of the proxy itself or of other protocols.
    #[test]
    fn parses_version_2() {
        let v4 = [192, 0, 2, 1, 198, 51, 100, 1, 0xDC, 0x04, 0x01, 0xBB];
        let header = v2(0x21, 0x11, &v4);
        assert_eq!(parse(&header), complete(28, Some("192.0.2.1:56324")));
        for end in 1..header.len() {
            assert_eq!(parse(&header[..end]), Ok(Parsed::Partial), "{end}");
        }
        // Extra fields after the addresses, then the connection itself.
        let mut header = v2(0x21, 0x11, &[v4.as_slice(), &[0x02, 0, 1, b'a']].concat());
        header.extend(b"\x16\x03\x01");
        assert_eq!(parse(&header), complete(32, Some("192.0.2.1:56324")));

        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let v6 = [ip.octets().as_slice(), &[0; 16], &[0x0F, 0xA0, 0x01, 0xBB]].concat();
        assert_eq!(
            parse(&v2(0x21, 0x21, &v6)),
            complete(52, Some("[2001:db8::1]:4000"))
        );
        assert_eq!(parse(&v2(0x20, 0x11, &v4)), complete(28, None));
        assert_eq!(parse(&v2(0x20, 0x00, &[])), complete(16, None));
        assert_eq!(parse(&v2(0x21, 0x12, &v4)), complete(28, None));
        assert_eq!(parse(&v2(0x21, 0x31, &[0; 216])), complete(232, None));
    }

    /// Other versions and commands, addresses cut short and headers too long are rejected.
    #[test]
    fn rejects_broken_version_2() {
        assert!(parse(&v2(0x11, 0x11, &[0; 12])).is_err());
        assert!(parse(&v2(0x22, 0x11, &[0; 12])).is_err());
        assert!(parse(&v2(0x21, 0x11, &[0; 11])).is_err());
        assert!(parse(&v2(0x21, 0x21, &[0; 35])).is_err());
        assert!(parse(&v2(0x21, 0x11, &[0; MAX_LEN])).is_err());
        let longest = v2(0x21, 0x11, &[0; MAX_LEN - FIXED_LEN_V2]);
        assert_eq!(parse(&longest), complete(MAX_LEN, Some("0.0.0.0:0")));
    }

    /// Whatever comes is told apart as soon as it can be: no start of a header is complete or
    /// wrong before its end, and what is wrong stays so.
    #[test]
    fn puts_up_with_anything() {
        let v4 = [192, 0, 2, 1, 198, 51, 100, 1, 0xDC, 0x04, 0x01, 0xBB];
        let headers = [
            b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n".to_vec(),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 443\r\nGET /".to_vec(),
            b"PROXY UNKNOWN\r\n".to_vec(),
            v2(0x21, 0x11, &[v4.as_slice(), b"more"].concat()),
            v2(0x21, 0x21, &[7; 36]),
            v2(0x20, 0, b""),
        ];
        for bytes in garbled(&headers, 20_000) {
            let parsed = parse(&bytes);
            let first = (1..=bytes.len())
                .map(|end| (end, parse(&bytes[..end])))
                .find(|(_, parsed)| *parsed != Ok(Parsed::Partial));
            match (first, &parsed) {
                (Some((end, first)), _) => {
                    assert_eq!(first, parsed, "{bytes:?}");
                    if let Ok(Parsed::Complete { len, .. }) = first {
                        assert_eq!(len, end, "{bytes:?}");
                    }
                }
                (None, parsed) => assert_eq!(*parsed, Ok(Parsed::Partial), "{bytes:?}"),
            }
        }
    }

    /// Headers written come out as they are read, over IPv4 and IPv6, and with one of each.
    #[test]
    fn writes_headers() {
        let header = |version, client: &str, server: &str| {
            proxy_header(version, client.parse().unwrap(), server.parse().unwrap())
        };
        let (v1, v2) = (ProxyProtocol::V1, ProxyProtocol::V2);
        assert_eq!(
            header(v1, "192.0.2.1:56324", "198.51.100.1:443"),
            b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n"
        );
        assert_eq!(
            header(v1, "192.0.2.1:56324", "[2001:db8::2]:443"),
            b"PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 56324 443\r\n"
        );
        for version in [v1, v2] {
            for (client, server, told) in [
                ("192.0.2.1:1", "198.51.100.1:443", "192.0.2.1:1"),
                ("[::ffff:192.0.2.1]:1", "198.51.100.1:443", "192.0.2.1:1"),
                ("[2001:db8::1]:1", "[2001:db8::2]:443", "[2001:db8::1]:1"),
                ("192.0.2.1:1", "[2001:db8::2]:443", "[::ffff:192.0.2.1]:1"),
            ] {
                let header = header(version, client, server);
                assert_eq!(parse(&header), complete(header.len(), Some(told)));
            }
        }
        // Datagrams have the same header with another protocol.
        for (client, server, family) in [
            ("192.0.2.1:1", "198.51.100.1:53", 0x12),
            ("[2001:db8::1]:1", "[2001:db8::2]:53", 0x22),
        ] {
            let mut expected = header(v2, client, server);
            expected[13] = family;
            let (client, server) = (client.parse().unwrap(), server.parse().unwrap());
            assert_eq!(datagram_header(client, server), expected);
        }
    }

    /// The header is taken from the socket however it arrives, and what follows stays there.
    #[tokio::test]
    async fn leaves_the_connection_after_the_header() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let v4 = [192, 0, 2, 1, 198, 51, 100, 1, 0xDC, 0x04, 0x01, 0xBB];
        // Longer than one look at the socket.
        let padded = [v4.as_slice(), &[4, 1, 0x90], &[0; 0x190]].concat();
        for header in [
            b"PROXY TCP4 192.0.2.1 198.51.100.1 56324 443\r\n".to_vec(),
            v2(0x21, 0x11, &v4),
            v2(0x21, 0x11, &padded),
        ] {
            for pieces in [1, 2, 5] {
                let mut client = TcpStream::connect(addr).await.unwrap();
                client.set_nodelay(true).unwrap();
                let (mut server, _) = listener.accept().await.unwrap();
                let sent = [header.as_slice(), b"hello"].concat();
                let send = async {
                    for piece in sent.chunks(sent.len().div_ceil(pieces)) {
                        client.write_all(piece).await.unwrap();
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                let (read, ()) = tokio::join!(read(&mut server), send);
                assert_eq!(read.unwrap(), Some("192.0.2.1:56324".parse().unwrap()));
                let mut rest = [0; 5];
                server.read_exact(&mut rest).await.unwrap();
                assert_eq!(&rest, b"hello");
            }
        }
        // A client that leaves inside the header.
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_all(b"PROXY TCP4 192").await.unwrap();
        drop(client);
        assert!(matches!(read(&mut server).await, Err(HeaderError::Closed)));
    }
}
