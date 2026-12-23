//! The start of TLS connections that are passed on: reads the ClientHello, in which the client
//! names the host that it wants to reach, without taking part in the handshake.

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// How long a client may take to send its ClientHello, as for a handshake with Wormway itself.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Room for the first read: more than most clients send, also with post-quantum key exchange.
const FIRST_READ: usize = 4096;
/// The most bytes taken for a ClientHello, those of its records included.
const MAX_LEN: usize = 64 * 1024;
/// The most bytes of a record, apart from its header.
const MAX_RECORD_LEN: usize = 16 * 1024;
/// The type of records with handshake messages.
const HANDSHAKE: u8 = 22;
/// The type of the handshake message with which clients start.
const CLIENT_HELLO: u8 = 1;

/// Why a connection has no usable ClientHello.
#[derive(Debug)]
pub(crate) enum HelloError {
    /// The connection failed.
    Io(io::Error),
    /// The connection ended before the end of the ClientHello.
    Closed,
    /// The ClientHello did not arrive in time.
    Late,
    /// The connection starts with something else, or with a broken ClientHello.
    Invalid(&'static str),
}

impl fmt::Display for HelloError {
    /// Says why, for the log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Closed => f.write_str("closed before the end of the ClientHello"),
            Self::Late => write!(f, "no ClientHello within {}s", TIMEOUT.as_secs()),
            Self::Invalid(problem) => f.write_str(problem),
        }
    }
}

/// How a TLS connection starts.
#[derive(Debug)]
pub(crate) struct Hello {
    /// What the client has sent so far: its ClientHello, and whatever came along with it.
    pub(crate) bytes: Vec<u8>,
    /// The host name that it asks for (SNI), if it names one.
    pub(crate) host: Option<String>,
}

/// Reads the ClientHello at the start of `stream`, within a time limit.
pub(crate) async fn read<S>(stream: &mut S) -> Result<Hello, HelloError>
where
    S: AsyncRead + Unpin,
{
    match tokio::time::timeout(TIMEOUT, read_hello(stream)).await {
        Ok(result) => result,
        Err(_) => Err(HelloError::Late),
    }
}

/// Does what [`read`] says, without a time limit.
async fn read_hello<S>(stream: &mut S) -> Result<Hello, HelloError>
where
    S: AsyncRead + Unpin,
{
    let mut parser = Parser::default();
    let mut bytes = Vec::with_capacity(FIRST_READ);
    loop {
        if bytes.len() == bytes.capacity() {
            bytes.reserve(bytes.len());
        }
        if stream.read_buf(&mut bytes).await.map_err(HelloError::Io)? == 0 {
            return Err(HelloError::Closed);
        }
        match parser.go_on(&bytes).map_err(HelloError::Invalid)? {
            Parsed::Complete(host) => return Ok(Hello { bytes, host }),
            Parsed::Partial if bytes.len() < MAX_LEN => {}
            Parsed::Partial => return Err(HelloError::Invalid("ClientHello longer than 64 KiB")),
        }
    }
}

/// What the start of a connection says.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    /// The ClientHello is complete, and asks for this host name, if for any.
    Complete(Option<String>),
    /// More of it is to come.
    Partial,
}

/// Puts the ClientHello together, which may come in several records.
#[derive(Default)]
struct Parser {
    /// Where the next record starts.
    next: usize,
    /// The handshake message so far, without what the records add.
    message: Vec<u8>,
}

impl Parser {
    /// Goes on with `bytes`, all that the connection has brought so far.
    fn go_on(&mut self, bytes: &[u8]) -> Result<Parsed, &'static str> {
        loop {
            let rest = &bytes[self.next..];
            if rest.first().is_some_and(|kind| *kind != HANDSHAKE) {
                return Err("not a TLS handshake");
            }
            let Some((header, rest)) = rest.split_first_chunk::<5>() else {
                return Ok(Parsed::Partial);
            };
            let [_, major, _, high, low] = *header;
            if major != 3 {
                return Err("not a TLS handshake");
            }
            let len = usize::from(u16::from_be_bytes([high, low]));
            if len == 0 || len > MAX_RECORD_LEN {
                return Err("invalid TLS record");
            }
            let Some(fragment) = rest.get(..len) else {
                return Ok(Parsed::Partial);
            };
            self.message.extend_from_slice(fragment);
            self.next += header.len() + len;
            if let Some(hello) = self.client_hello()? {
                return host(hello).map(Parsed::Complete);
            }
        }
    }

    /// Returns the content of the ClientHello once all of it is there.
    fn client_hello(&self) -> Result<Option<&[u8]>, &'static str> {
        if self
            .message
            .first()
            .is_some_and(|kind| *kind != CLIENT_HELLO)
        {
            return Err("the TLS handshake does not start with a ClientHello");
        }
        let Some(([_, a, b, c], content)) = self.message.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
        if len > MAX_LEN {
            return Err("ClientHello longer than 64 KiB");
        }
        Ok(content.get(..len))
    }
}

/// Returns the host name that a ClientHello with this `content` asks for, if any.
fn host(content: &[u8]) -> Result<Option<String>, &'static str> {
    const BROKEN: &str = "invalid ClientHello";
    let mut rest = Fields(content);
    // The version and the random bytes, then the session ID, the cipher suites and the
    // compression methods.
    rest.take(2 + 32).ok_or(BROKEN)?;
    rest.short_block().ok_or(BROKEN)?;
    rest.block().ok_or(BROKEN)?;
    rest.short_block().ok_or(BROKEN)?;
    if rest.0.is_empty() {
        // Clients of old versions may have no extensions.
        return Ok(None);
    }
    let mut extensions = Fields(rest.block().ok_or(BROKEN)?);
    while !extensions.0.is_empty() {
        let kind = extensions.take(2).ok_or(BROKEN)?;
        let content = extensions.block().ok_or(BROKEN)?;
        if kind != [0, 0] {
            continue;
        }
        let mut names = Fields(Fields(content).block().ok_or(BROKEN)?);
        while !names.0.is_empty() {
            let kind = names.take(1).ok_or(BROKEN)?;
            let name = names.block().ok_or(BROKEN)?;
            if kind == [0] {
                return host_name(name);
            }
        }
    }
    Ok(None)
}

/// Returns `name`, as the ClientHello has it, without a dot at its end. Addresses, which some
/// clients send although they are no names, count as none.
fn host_name(name: &[u8]) -> Result<Option<String>, &'static str> {
    let name = std::str::from_utf8(name).unwrap_or_default();
    if name.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
    if name.is_empty() || name.len() > 255 || !name.bytes().all(valid) {
        return Err("invalid host name in the ClientHello");
    }
    Ok(Some(name.to_owned()))
}

/// The fields of a message that are still to be read.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    /// Takes the next `len` bytes.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    /// Takes a field that starts with its length in one byte.
    fn short_block(&mut self) -> Option<&'a [u8]> {
        let len = self.take(1)?[0];
        self.take(usize::from(len))
    }

    /// Takes a field that starts with its length in two bytes.
    fn block(&mut self) -> Option<&'a [u8]> {
        let len = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([len[0], len[1]])))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::ClientConnection;
    use rustls::pki_types::ServerName;
    use rustls::server::Acceptor;
    use tokio::io::AsyncWriteExt;
    use wormway_testing::garbled;
    use wormway_tls::{ClientSettings, client_config};

    use super::*;

    /// The first bytes of a client that asks for `host`, or names none if it is an address.
    fn client(host: &'static str) -> Vec<u8> {
        let config = client_config(&ClientSettings {
            unchecked: true,
            ..ClientSettings::default()
        });
        let name = ServerName::try_from(host).unwrap();
        let mut client = ClientConnection::new(Arc::clone(&config.unwrap()), name).unwrap();
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        bytes
    }

    /// The handshake message in `message` in records of up to `size` bytes.
    fn records(message: &[u8], size: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for fragment in message.chunks(size) {
            bytes.extend([HANDSHAKE, 3, 1]);
            bytes.extend(u16::try_from(fragment.len()).unwrap().to_be_bytes());
            bytes.extend(fragment);
        }
        bytes
    }

    /// A ClientHello with `extensions`, as a handshake message.
    fn hello(extensions: &[u8]) -> Vec<u8> {
        let mut content = vec![3, 3];
        content.extend([7; 32]);
        content.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        content.extend(extensions);
        message(CLIENT_HELLO, &content)
    }

    /// A handshake message of type `kind`.
    fn message(kind: u8, content: &[u8]) -> Vec<u8> {
        let len = u32::try_from(content.len()).unwrap().to_be_bytes();
        [&[kind, len[1], len[2], len[3]], content].concat()
    }

    /// The extensions of a client that asks for `name`.
    fn asks_for(name: &[u8]) -> Vec<u8> {
        let len = |more: usize| u16::try_from(name.len() + more).unwrap().to_be_bytes();
        let list = [&len(3)[..], &[0], &len(0), name].concat();
        // An extension of another kind comes first.
        [&len(13)[..], &[0, 23, 0, 0], &[0, 0], &len(5), &list].concat()
    }

    /// What `bytes` say when they arrive at once.
    fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
        Parser::default().go_on(bytes)
    }

    /// The host name comes out of what real clients send, however it is cut into records and
    /// however it arrives.
    #[test]
    fn finds_the_host_name() {
        let bytes = client("Site.test");
        let named = Parsed::Complete(Some("Site.test".to_owned()));
        assert_eq!(parse(&bytes), Ok(named));
        assert_eq!(parse(&client("192.0.2.1")), Ok(Parsed::Complete(None)));

        let message = hello(&asks_for(b"a.test."));
        for size in [1, 3, 50, MAX_RECORD_LEN] {
            let bytes = records(&message, size);
            let mut parser = Parser::default();
            for end in 0..bytes.len() {
                assert_eq!(parser.go_on(&bytes[..end]), Ok(Parsed::Partial), "{end}");
            }
            let named = Parsed::Complete(Some("a.test".to_owned()));
            assert_eq!(parser.go_on(&bytes), Ok(named), "{size}");
        }
    }

    /// What rustls makes of `bytes`: the host name that they ask for, if any, or nothing if they
    /// are no ClientHello that it takes.
    fn rustls_says(mut bytes: &[u8]) -> Option<Option<String>> {
        let mut acceptor = Acceptor::default();
        while !bytes.is_empty() {
            acceptor.read_tls(&mut bytes).ok()?;
            if let Some(accepted) = acceptor.accept().ok()? {
                return Some(accepted.client_hello().server_name().map(str::to_owned));
            }
        }
        None
    }

    /// Whatever comes, the answer is the same in one piece or in many, and a ClientHello that
    /// rustls takes asks for the same host here: whoever decrypts it must not see another one.
    #[test]
    fn reads_what_rustls_reads() {
        let hellos = [
            client("Site.test"),
            client("192.0.2.1"),
            records(&hello(&asks_for(b"a.test")), 50),
            records(&hello(&asks_for(b"b_c.a-b.test.")), 20),
            records(&hello(&[]), 100),
        ];
        let mut taken = 0;
        for (index, bytes) in garbled(&hellos, 20_000).enumerate() {
            let parsed = parse(&bytes);
            let mut parser = Parser::default();
            let mut ends = (1..bytes.len())
                .step_by(1 + index % 50)
                .chain([bytes.len()]);
            let first = ends.find_map(|end| match parser.go_on(&bytes[..end]) {
                Ok(Parsed::Partial) => None,
                known => Some(known),
            });
            assert_eq!(first.unwrap_or(Ok(Parsed::Partial)), parsed, "{bytes:?}");
            if let Some(host) = rustls_says(&bytes) {
                let Ok(Parsed::Complete(own)) = parsed else {
                    panic!("rustls takes {bytes:?} for {host:?}");
                };
                let plain = |host: Option<String>| {
                    host.map(|host| host.trim_end_matches('.').to_ascii_lowercase())
                };
                assert_eq!(plain(own), plain(host), "{bytes:?}");
                taken += 1;
            }
        }
        assert!(taken > 300, "{taken}");
    }

    /// Clients may name no host, in several ways.
    #[test]
    fn takes_clients_without_a_host_name() {
        let other_kind = [0, 9, 0, 0, 0, 5, 0, 3, 1, 0, 0].as_slice();
        for extensions in [&[], [0, 0].as_slice(), other_kind, &asks_for(b"192.0.2.1")] {
            let bytes = records(&hello(extensions), 100);
            assert_eq!(parse(&bytes), Ok(Parsed::Complete(None)), "{extensions:?}");
        }
    }

    /// Whatever is no ClientHello is refused as soon as that shows, and so is a broken one.
    #[test]
    fn refuses_anything_else() {
        let whole = |message: &[u8]| records(message, MAX_RECORD_LEN);
        let long = message(CLIENT_HELLO, &[0; MAX_LEN + 1]);
        // The list of names ends within the name.
        let mut short_list = asks_for(b"a.test");
        short_list[11] -= 1;
        for (bytes, problem) in [
            (b"G".to_vec(), "not a TLS handshake"),
            (b"\x80\x2e\x01\x00\x02".to_vec(), "not a TLS handshake"),
            (vec![HANDSHAKE, 2, 0, 0, 1], "not a TLS handshake"),
            (vec![HANDSHAKE, 3, 1, 0, 0], "invalid TLS record"),
            (vec![HANDSHAKE, 3, 1, 0x40, 1], "invalid TLS record"),
            (
                whole(&message(2, &[0; 40])),
                "the TLS handshake does not start with a ClientHello",
            ),
            (whole(&long[..100]), "ClientHello longer than 64 KiB"),
            (
                whole(&message(CLIENT_HELLO, &[3, 3])),
                "invalid ClientHello",
            ),
            (whole(&hello(&[0, 9, 0])), "invalid ClientHello"),
            (whole(&hello(&short_list)), "invalid ClientHello"),
            (
                whole(&hello(&asks_for(b"a b"))),
                "invalid host name in the ClientHello",
            ),
            (
                whole(&hello(&asks_for(b""))),
                "invalid host name in the ClientHello",
            ),
            (
                whole(&hello(&asks_for(b"a\xff"))),
                "invalid host name in the ClientHello",
            ),
        ] {
            assert_eq!(parse(&bytes), Err(problem), "{bytes:?}");
        }
    }

    /// Everything that was read comes back, also what follows the ClientHello; connections that
    /// end early, never end it or send nothing are told apart.
    #[tokio::test(start_paused = true)]
    async fn reads_from_connections() {
        let sent = [client("a.test").as_slice(), b"early data"].concat();
        for pieces in [1, 3, 40] {
            let (mut near, mut far) = tokio::io::duplex(64 * 1024);
            let send = async {
                for piece in sent.chunks(sent.len().div_ceil(pieces)) {
                    near.write_all(piece).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            };
            let (hello, ()) = tokio::join!(read(&mut far), send);
            let hello = hello.unwrap();
            assert_eq!(hello.host.as_deref(), Some("a.test"));
            assert!(sent.starts_with(&hello.bytes));
        }

        let (mut near, mut far) = tokio::io::duplex(1024);
        near.write_all(&sent[..100]).await.unwrap();
        near.shutdown().await.unwrap();
        assert!(matches!(read(&mut far).await, Err(HelloError::Closed)));

        let (_near, mut far) = tokio::io::duplex(1024);
        assert!(matches!(read(&mut far).await, Err(HelloError::Late)));

        // Records of one byte each: the message stays short while the bytes do not.
        let endless = records(&message(CLIENT_HELLO, &[0; MAX_LEN]), 1);
        let (mut near, mut far) = tokio::io::duplex(1024);
        let (hello, _) = tokio::join!(
            async move {
                let hello = read(&mut far).await;
                drop(far);
                hello
            },
            near.write_all(&endless)
        );
        assert!(matches!(hello, Err(HelloError::Invalid(_))), "{hello:?}");
    }
}
