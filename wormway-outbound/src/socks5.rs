//! Asks SOCKS5 proxies for connections, and for ports to send datagrams to, as RFC 1928 has it,
//! with the names and passwords of RFC 1929. Nothing is read beyond what the proxy says, so that
//! the connection is as good as one to the destination afterwards.

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wormway_core::net::is_public;
use wormway_protocols::address::{self, Written};
use wormway_protocols::{Destination, Host};
use wormway_runtime::Stream;

use crate::error::{ConnectError, Failure};
use crate::server::{Credentials, hung_up};

/// The version of the protocol.
const VERSION: u8 = 5;
/// The version of the messages with names and passwords.
const PASSWORD_VERSION: u8 = 1;
/// The method of clients that do not say who they are.
const NO_PASSWORD: u8 = 0;
/// The method of clients that show a name and a password.
const PASSWORD: u8 = 2;
/// The command that asks for a connection.
const CONNECT: u8 = 1;
/// The command that asks for a port to send datagrams to.
const ASSOCIATE: u8 = 3;
/// The reply of a proxy that has done what it was asked for.
const SUCCEEDED: u8 = 0;
/// The shortest reply: one with an empty name.
const SHORTEST_REPLY: usize = 7;
/// How much of a reply tells how long it is.
const REPLY_START: usize = 5;
/// The longest name and the longest password.
pub(crate) const MAX_CREDENTIAL: usize = 255;

/// Has the proxy at the other side of `stream` connect to `destination`, after signing in with
/// `credentials` if it wants to know who is there, all at once with `pipelining`.
pub(crate) async fn connect(
    stream: &mut Stream,
    credentials: Option<&Credentials>,
    pipelining: bool,
    destination: &Destination,
) -> Result<(), ConnectError> {
    let request = request(CONNECT, &address::write(destination));
    ask(stream, credentials, pipelining, &request)
        .await
        .map(drop)
}

/// Has the proxy at the other side of `stream`, which has the address `proxy`, open a port for
/// datagrams. Returns the connection, which has to stay open meanwhile, and the address of the
/// port.
pub(crate) async fn associate(
    mut stream: Stream,
    credentials: Option<&Credentials>,
    pipelining: bool,
    proxy: IpAddr,
) -> Result<(Stream, SocketAddr), ConnectError> {
    // Nobody knows yet where the datagrams will come from.
    let from = SocketAddr::from(([0; 4], 0));
    let request = request(ASSOCIATE, Written::from(from).as_bytes());
    let told = ask(&mut stream, credentials, pipelining, &request).await?;
    let relay = relay_address(&told, proxy);
    let relay = relay.ok_or_else(|| ConnectError::outbound("the proxy opened no port"))?;
    Ok((stream, relay))
}

/// Returns the address to send datagrams to when a proxy at `proxy` has `told` one. Some tell none
/// but the port, or one of their own network, which nobody else gets to: it is that of the
/// proxy itself then.
fn relay_address(told: &[u8], proxy: IpAddr) -> Option<SocketAddr> {
    let port = u16::from_be_bytes(*told.last_chunk()?);
    let ip = match address::read(told).map(|told| told.host) {
        Some(Host::Ip(ip)) if !ip.is_unspecified() && (is_public(ip) || !is_public(proxy)) => ip,
        _ => proxy,
    };
    (port > 0).then_some(SocketAddr::new(ip, port))
}

/// Returns the request for `command` with the address that is `written`.
fn request(command: u8, written: &[u8]) -> Vec<u8> {
    [&[VERSION, command, 0], written].concat()
}

/// Signs in with `credentials`, unless the proxy does not want to know who is there, and sends
/// `request`, all of it at once with `pipelining`. Returns the address that comes with the answer,
/// as it is written.
async fn ask(
    stream: &mut Stream,
    credentials: Option<&Credentials>,
    pipelining: bool,
    request: &[u8],
) -> Result<Vec<u8>, ConnectError> {
    let methods: &[u8] = match credentials {
        // What comes next has to be clear when it is sent at once.
        Some(_) if pipelining => &[VERSION, 1, PASSWORD],
        Some(_) => &[VERSION, 2, NO_PASSWORD, PASSWORD],
        None => &[VERSION, 1, NO_PASSWORD],
    };
    let sign_in = credentials.map(sign_in).unwrap_or_default();
    if pipelining {
        send(stream, &[methods, &sign_in, request].concat()).await?;
    } else {
        send(stream, methods).await?;
    }
    if read_method(stream, credentials.is_some()).await? == PASSWORD {
        if !pipelining {
            send(stream, &sign_in).await?;
        }
        let [_, status] = read(stream).await?;
        if status != 0 {
            let problem = "the proxy refused the name and the password";
            return Err(ConnectError::outbound(problem));
        }
    }
    if !pipelining {
        send(stream, request).await?;
    }
    read_answer(stream).await
}

/// Returns the message that signs in with `credentials`.
fn sign_in(credentials: &Credentials) -> Vec<u8> {
    let Credentials { username, password } = credentials;
    let length = |text: &str| u8::try_from(text.len()).unwrap_or(u8::MAX);
    let message = [
        &[PASSWORD_VERSION, length(username)],
        username.as_bytes(),
        &[length(password)],
        password.as_bytes(),
    ];
    message.concat()
}

/// Reads which method the proxy has chosen: whether it wants a name and a password, which is fine
/// if there `are_credentials`.
async fn read_method(stream: &mut Stream, are_credentials: bool) -> Result<u8, ConnectError> {
    let [version, method] = read(stream).await?;
    let problem = match method {
        _ if version != VERSION => "the proxy does not speak SOCKS5",
        NO_PASSWORD => return Ok(method),
        PASSWORD if are_credentials => return Ok(method),
        _ if are_credentials => "the proxy takes neither names with passwords nor strangers",
        _ => "the proxy wants a name and a password",
    };
    Err(ConnectError::outbound(problem))
}

/// Reads the answer to a request. Returns the address that comes with it, as it is written.
async fn read_answer(stream: &mut Stream) -> Result<Vec<u8>, ConnectError> {
    let mut reply = Vec::with_capacity(address::PREFIX.len() + address::MAX_LEN);
    let answered = read_reply(stream, &mut reply).await;
    // A proxy that says no may leave out the rest.
    match reply.as_slice() {
        [version, ..] if *version != VERSION => {
            Err(ConnectError::outbound("the proxy does not speak SOCKS5"))
        }
        [_, reply, ..] if *reply != SUCCEEDED => Err(refusal(*reply)),
        _ => match answered {
            Ok(()) => Ok(reply.split_off(address::PREFIX.len())),
            Err(error) => Err(hung_up(&error)),
        },
    }
}

/// Reads a reply into `reply`, and nothing that comes after it.
async fn read_reply(stream: &mut Stream, reply: &mut Vec<u8>) -> io::Result<()> {
    let mut wanted = SHORTEST_REPLY;
    while reply.len() < wanted {
        let missing = (wanted - reply.len()) as u64;
        if (&mut *stream).take(missing).read_buf(reply).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if reply.len() >= REPLY_START {
            let length = address::length(&reply[address::PREFIX.len()..]);
            let unknown = || io::Error::new(io::ErrorKind::InvalidData, "unknown kind of address");
            wanted = address::PREFIX.len() + length.ok_or_else(unknown)?;
        }
    }
    Ok(())
}

/// Returns why there is no connection when a proxy says so with `reply`.
fn refusal(reply: u8) -> ConnectError {
    let (failure, reason) = match reply {
        1 => (Failure::Other, "general failure"),
        2 => (Failure::NotAllowed, "not allowed"),
        3 => (Failure::NetworkUnreachable, "network unreachable"),
        4 => (Failure::HostUnreachable, "host unreachable"),
        5 => (Failure::Refused, "connection refused"),
        6 => (Failure::TimedOut, "TTL expired"),
        7 => (Failure::Outbound, "command not supported"),
        8 => (Failure::Outbound, "kind of address not supported"),
        _ => {
            let problem = format!("the proxy gave the unknown reply {reply}");
            return ConnectError::outbound(problem);
        }
    };
    ConnectError {
        failure,
        detail: format!("the proxy says: {reason}"),
    }
}

/// Sends `message`.
async fn send(stream: &mut Stream, message: &[u8]) -> Result<(), ConnectError> {
    let sent = async {
        stream.write_all(message).await?;
        stream.flush().await
    };
    sent.await.map_err(|error| hung_up(&error))
}

/// Reads the next `N` bytes.
async fn read<const N: usize>(stream: &mut Stream) -> Result<[u8; N], ConnectError> {
    let mut bytes = [0; N];
    let read = stream.read_exact(&mut bytes).await;
    read.map_err(|error| hung_up(&error))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::DuplexStream;
    use wormway_testing::garbled;

    use super::*;

    /// How long an exchange may take, so that a test that hangs fails instead.
    const LIMIT: Duration = Duration::from_secs(10);

    /// Plays a proxy at the other side of `stream`: takes each of the messages in `steps` and
    /// answers it, then hangs up.
    async fn play(mut stream: DuplexStream, steps: Vec<(&'static [u8], &'static [u8])>) {
        for (expected, answer) in steps {
            let mut message = vec![0; expected.len()];
            stream.read_exact(&mut message).await.unwrap();
            assert_eq!(message, expected);
            stream.write_all(answer).await.unwrap();
        }
    }

    /// Asks the proxy that `steps` describe for a connection to `host`, showing `credentials`, all
    /// at once with `pipelining`. Returns what becomes of it, with what is left to read.
    async fn try_connect(
        steps: Vec<(&'static [u8], &'static [u8])>,
        credentials: Option<&Credentials>,
        pipelining: bool,
        host: &str,
    ) -> Result<String, ConnectError> {
        let (near, far) = tokio::io::duplex(1024);
        let proxy = tokio::spawn(play(far, steps));
        let mut stream = Stream::boxed(near);
        let asking = async {
            connect(&mut stream, credentials, pipelining, &to(host)).await?;
            let mut rest = String::new();
            stream.read_to_string(&mut rest).await.unwrap();
            Ok(rest)
        };
        let asked = tokio::time::timeout(LIMIT, asking).await.expect("in time");
        proxy.await.unwrap();
        asked
    }

    /// The credentials of the tests.
    fn credentials() -> Credentials {
        Credentials {
            username: "me".to_owned(),
            password: "secret".to_owned(),
        }
    }

    /// The destination `host` at port 443.
    fn to(host: &str) -> Destination {
        Destination::new(Host::parse(host).unwrap(), 443).unwrap()
    }

    /// Whatever a proxy says, asking it comes to an end once it hangs up, and nothing is taken
    /// that comes after its answer.
    #[tokio::test]
    async fn puts_up_with_any_proxy() {
        let answers = [
            &b"\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x04\x38hello"[..],
            b"\x05\x02\x01\x00\x05\x00\x00\x03\x05proxy\x04\x38hello",
            b"\x05\x00\x05\x00\x00\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x02\x04\x38hello",
            b"\x05\x02\x01\x01",
            b"\x05\x00\x05\x05\x00\x01\0\0\0\0\0\0",
        ];
        let known = credentials();
        let mut connected = 0;
        for (index, answer) in garbled(&answers, 5000).enumerate() {
            let known = (index % 2 == 0).then_some(&known);
            let pipelining = index % 3 == 0;
            let pair = async || {
                let (near, mut far) = tokio::io::duplex(4096);
                far.write_all(&answer).await.unwrap();
                far.shutdown().await.unwrap();
                (Stream::boxed(near), far)
            };
            let asking = async {
                let (mut stream, _far) = pair().await;
                let asked = connect(&mut stream, known, pipelining, &to("a.test")).await;
                if asked.is_ok() {
                    let mut rest = Vec::new();
                    stream.read_to_end(&mut rest).await.unwrap();
                    assert!(answer.ends_with(&rest), "{answer:?}");
                    connected += 1;
                }
                let (stream, _far) = pair().await;
                let proxy = IpAddr::from([192, 0, 2, 1]);
                if let Ok((_, relay)) = associate(stream, known, pipelining, proxy).await {
                    assert!(relay.port() > 0, "{answer:?}");
                }
            };
            let asked = tokio::time::timeout(LIMIT, asking).await;
            asked.unwrap_or_else(|_| panic!("waits for more than {answer:?}"));
        }
        assert!(connected > 500, "{connected}");
    }

    /// Clients show who they are if the proxy wants to know, name the destination as they know
    /// it, and leave what comes after the reply alone, whatever address is in there.
    #[tokio::test]
    async fn asks_for_connections() {
        type Steps = Vec<(&'static [u8], &'static [u8])>;
        let cases: [(Option<Credentials>, &str, Steps); 4] = [
            (
                None,
                "192.0.2.1",
                vec![
                    (b"\x05\x01\x00", b"\x05\x00"),
                    (
                        b"\x05\x01\x00\x01\xc0\x00\x02\x01\x01\xbb",
                        b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00hello",
                    ),
                ],
            ),
            (
                Some(credentials()),
                "Site.Test",
                vec![
                    (b"\x05\x02\x00\x02", b"\x05\x02"),
                    (b"\x01\x02me\x06secret", b"\x01\x00"),
                    (
                        b"\x05\x01\x00\x03\x09site.test\x01\xbb",
                        b"\x05\x00\x00\x03\x00\x00\x00hello",
                    ),
                ],
            ),
            (
                Some(credentials()),
                "2001:db8::1",
                vec![
                    (b"\x05\x02\x00\x02", b"\x05\x00"),
                    (
                        b"\x05\x01\x00\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01\x01\xbb",
                        b"\x05\x00\x00\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x02\x04\x38hello",
                    ),
                ],
            ),
            (
                None,
                "site.test",
                vec![
                    (b"\x05\x01\x00", b"\x05\x00"),
                    (
                        b"\x05\x01\x00\x03\x09site.test\x01\xbb",
                        b"\x05\x00\x00\x03\x05proxy\x04\x38hello",
                    ),
                ],
            ),
        ];
        for (credentials, host, steps) in cases {
            let rest = try_connect(steps, credentials.as_ref(), false, host).await;
            assert_eq!(rest.unwrap(), "hello");
        }
    }

    /// Everything goes out at once if the settings say so, and the answers are read one by one.
    #[tokio::test]
    async fn sends_everything_at_once() {
        let answer = b"\x05\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00hello";
        let asked = b"\x05\x01\x00\x05\x01\x00\x03\x09site.test\x01\xbb";
        let rest = try_connect(vec![(asked, answer)], None, true, "site.test").await;
        assert_eq!(rest.unwrap(), "hello");

        let asked = b"\x05\x01\x02\x01\x02me\x06secret\x05\x01\x00\x03\x09site.test\x01\xbb";
        let me = credentials();
        for (answer, result) in [
            (
                &b"\x05\x02\x01\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00hello"[..],
                Ok("hello"),
            ),
            (
                b"\x05\x02\x01\x01",
                Err("the proxy refused the name and the password"),
            ),
            (
                b"\x05\xff",
                Err("the proxy takes neither names with passwords nor strangers"),
            ),
        ] {
            let steps: Vec<(&[u8], &[u8])> = vec![(asked, answer)];
            let rest = try_connect(steps, Some(&me), true, "site.test").await;
            let rest = rest.map_err(|error| error.detail);
            let rest = rest.as_ref().map(String::as_str).map_err(String::as_str);
            assert_eq!(rest, result);
        }
    }

    /// What goes wrong at the proxy is told apart from what is about the destination.
    #[tokio::test]
    async fn tells_refusals_apart() {
        let greeting = (&b"\x05\x02\x00\x02"[..], &b"\x05\x02"[..]);
        let signed_in = (&b"\x01\x02me\x06secret"[..], &b"\x01\x00"[..]);
        let request = &b"\x05\x01\x00\x03\x09site.test\x01\xbb"[..];
        let refused = |reply| vec![greeting, signed_in, (request, reply)];
        for (steps, failure, detail) in [
            (
                vec![(greeting.0, &b""[..])],
                Failure::Outbound,
                "the proxy hung up",
            ),
            (
                vec![(greeting.0, b"HT")],
                Failure::Outbound,
                "the proxy does not speak SOCKS5",
            ),
            (
                vec![(greeting.0, b"\x05\xff")],
                Failure::Outbound,
                "the proxy takes neither names with passwords nor strangers",
            ),
            (
                vec![greeting, (signed_in.0, b"\x01\x01")],
                Failure::Outbound,
                "the proxy refused the name and the password",
            ),
            // One that leaves out the rest.
            (
                refused(b"\x05\x05"),
                Failure::Refused,
                "the proxy says: connection refused",
            ),
            (
                refused(b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"),
                Failure::NotAllowed,
                "the proxy says: not allowed",
            ),
            (
                refused(b"\x05\x06\x00\x01\x00\x00\x00\x00\x00\x00"),
                Failure::TimedOut,
                "the proxy says: TTL expired",
            ),
            (
                refused(b"\x05\x63\x00\x01\x00\x00\x00\x00\x00\x00"),
                Failure::Outbound,
                "the proxy gave the unknown reply 99",
            ),
            (
                refused(b"\x05\x00\x00\x07\x00\x00\x00"),
                Failure::Outbound,
                "the connection to the proxy broke: unknown kind of address",
            ),
            (
                refused(b"\x05\x00\x00\x01\x00"),
                Failure::Outbound,
                "the proxy hung up",
            ),
        ] {
            let error = try_connect(steps, Some(&credentials()), false, "site.test").await;
            let error = error.unwrap_err();
            assert_eq!((error.failure, error.detail.as_str()), (failure, detail));
        }
        let steps: Vec<(&[u8], &[u8])> = vec![(b"\x05\x01\x00", b"\x05\xff")];
        let error = try_connect(steps, None, false, "site.test")
            .await
            .unwrap_err();
        assert_eq!(error.detail, "the proxy wants a name and a password");
    }

    /// Datagrams go to the port that the proxy tells, at its own address unless it tells one that
    /// can be reached.
    #[test]
    fn finds_the_port_for_datagrams() {
        for (told, proxy, relay) in [
            ("203.0.113.7:4000", "203.0.113.1", Some("203.0.113.7:4000")),
            ("0.0.0.0:4000", "203.0.113.1", Some("203.0.113.1:4000")),
            ("[::]:4000", "2001:db8::1", Some("[2001:db8::1]:4000")),
            // Behind address translation.
            ("10.0.0.5:4000", "8.8.8.8", Some("8.8.8.8:4000")),
            ("10.0.0.5:4000", "10.0.0.1", Some("10.0.0.5:4000")),
            ("1.1.1.1:4000", "10.0.0.1", Some("1.1.1.1:4000")),
            ("1.1.1.1:0", "8.8.8.8", None),
        ] {
            let told = Written::from(told.parse::<SocketAddr>().unwrap());
            let relay: Option<SocketAddr> = relay.map(|relay| relay.parse().unwrap());
            let proxy = proxy.parse().unwrap();
            assert_eq!(relay_address(told.as_bytes(), proxy), relay);
        }
        let proxy = "8.8.8.8".parse().unwrap();
        let named = relay_address(b"\x03\x05proxy\x04\x38", proxy);
        assert_eq!(named, Some("8.8.8.8:1080".parse().unwrap()));
    }
}
