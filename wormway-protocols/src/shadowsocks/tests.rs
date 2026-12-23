//! Tests with both sides of Shadowsocks.

use std::cell::Cell;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};
use wormway_testing::garbled;

use super::cipher::Sequence;
use super::*;
use crate::address;
use crate::destination::{Destination, Host};

/// How long any exchange of a test may take, so that one that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(10);
/// The address of the clients.
const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

/// Every method.
const METHODS: [Method; 5] = [
    Method::Blake3Aes128Gcm,
    Method::Blake3Aes256Gcm,
    Method::Aes128Gcm,
    Method::Aes256Gcm,
    Method::ChaCha20Poly1305,
];

thread_local! {
    /// How many seconds the clock of this thread is ahead.
    pub(super) static CLOCK: Cell<i64> = const { Cell::new(0) };
}

/// Calls `act` with a clock that is `seconds` ahead.
fn ahead<T>(seconds: i64, act: impl FnOnce() -> T) -> T {
    CLOCK.set(seconds);
    let done = act();
    CLOCK.set(0);
    done
}

/// Waits for `future`, but not forever.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future).await.expect("in time")
}

/// The keys of a server with `method` that three users have, and the password of the one at 1.
fn several(method: Method) -> (Keys, Password) {
    let user = |name: &str| Key::of_user(method, name);
    let server = method.is_2022().then(|| user("server"));
    let users = ["alice", "bob", "carol"].map(user);
    let password = Password {
        servers: server.iter().cloned().collect(),
        user: users[1].clone(),
    };
    (Keys::of_users(method, server, users).unwrap(), password)
}

/// The keys of a server with `method` that everyone has, and the password.
fn shared(method: Method) -> (Keys, Password) {
    let key = Key::of_user(method, "everyone");
    let password = Password {
        servers: Vec::new(),
        user: key.clone(),
    };
    (Keys::shared(key).unwrap(), password)
}

/// Where the clients want to go.
fn destination() -> Destination {
    Destination::new(Host::parse("site.test").unwrap(), 443).unwrap()
}

/// Bytes that tell where they are.
fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

/// Writes `bytes` to `stream`, which holds on to none of them.
async fn say(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
}

/// Returns what a client with `password` sends first, with `first` in it.
async fn request_of(password: &Password, first: &[u8]) -> Vec<u8> {
    let (near, mut far) = duplex(1 << 20);
    let mut client = connect(near, password.clone(), &destination()).unwrap();
    client.write_all(first).await.unwrap();
    client.shutdown().await.unwrap();
    let mut sent = Vec::new();
    soon(far.read_to_end(&mut sent)).await.unwrap();
    sent
}

/// Has a server with `keys` read a request that is `sent` at once.
async fn accept_all(sent: &[u8], keys: &Keys, replays: &Replays) -> Result<Accepted, Refused> {
    accept(&mut &*sent, keys, replays, CLIENT).await
}

/// Connects a client with `password` to a server with `keys` through `room` bytes, and returns
/// both ends, with what the server got to know.
async fn connected(
    keys: &Keys,
    password: Password,
    room: usize,
    first: &[u8],
) -> (Stream<DuplexStream>, Stream<DuplexStream>, Option<usize>) {
    let (near, mut far) = duplex(room);
    let mut client = connect(near, password, &destination()).unwrap();
    let replays = Replays::default();
    let ask = say(&mut client, first);
    let (accepted, ()) =
        soon(async { tokio::join!(accept(&mut far, keys, &replays, CLIENT), ask) }).await;
    let accepted = accepted.unwrap();
    assert_eq!(accepted.destination, destination());
    assert_eq!(accepted.first, first);
    (client, accepted.speech.over(far), accepted.user)
}

/// Whatever the method, clients get through to where they want to go, bytes come out both ways as
/// they went in, and each side notices when the other one has finished.
#[tokio::test]
async fn passes_bytes_on_both_ways() {
    for method in METHODS {
        for ((keys, password), user) in [(several(method), Some(1)), (shared(method), None)] {
            let (client, server, found) = connected(&keys, password, 4096, b"hello").await;
            assert_eq!(found, user);
            let bytes = pattern(300_000);
            let (mut near, mut towards) = tokio::io::split(client);
            let (mut far, mut back) = tokio::io::split(server);
            let send = async {
                towards.write_all(&bytes).await.unwrap();
                towards.shutdown().await.unwrap();
            };
            let echo = async {
                tokio::io::copy(&mut far, &mut back).await.unwrap();
                back.shutdown().await.unwrap();
            };
            let mut got = Vec::new();
            let receive = near.read_to_end(&mut got);
            let (_, _, received) = soon(async { tokio::join!(send, echo, receive) }).await;
            assert_eq!(received.unwrap(), bytes.len(), "{method}");
            assert!(got == bytes, "{method}");
        }
    }
}

/// Bytes come out right whatever room there is for them, and whatever pieces they were written in.
#[tokio::test]
async fn reads_into_any_room() {
    for method in [Method::Blake3Aes128Gcm, Method::ChaCha20Poly1305] {
        let (keys, password) = several(method);
        let (mut client, mut server, _) = connected(&keys, password, 1 << 20, b"").await;
        let bytes = pattern(50_000);
        for (piece, room) in [
            (50_000, 1),
            (50_000, 7_000),
            (1, 100),
            (700, 3),
            (17_000, 20_000),
        ] {
            let bytes = &bytes[..bytes.len().min(piece * 2_000)];
            for piece in bytes.chunks(piece) {
                say(&mut server, piece).await;
            }
            let (mut got, mut buffer) = (Vec::new(), vec![0; room]);
            while got.len() < bytes.len() {
                let count = soon(client.read(&mut buffer)).await.unwrap();
                assert!(count > 0);
                got.extend_from_slice(&buffer[..count]);
            }
            assert!(got == bytes, "{method} {piece} {room}");
        }
    }
}

/// A client may have nothing to say at first. The request looks like others then, with the
/// methods of 2022 because of a padding.
#[tokio::test]
async fn takes_requests_without_anything_in_them() {
    for method in METHODS {
        let (keys, password) = several(method);
        let (mut client, mut server, _) = connected(&keys, password.clone(), 4096, b"").await;
        say(&mut server, b"first").await;
        let mut got = [0; 5];
        soon(client.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"first");
        let lengths = [
            request_of(&password, b"").await.len(),
            request_of(&password, b"").await.len(),
            request_of(&password, b"").await.len(),
        ];
        let differ = lengths[0] != lengths[1] || lengths[1] != lengths[2];
        assert_eq!(differ, method.is_2022(), "{method}");
    }
}

/// Requests are taken once, only from those with a key, and with the methods of 2022 only while
/// they are fresh.
#[tokio::test]
async fn refuses_what_is_not_from_a_user() {
    for method in METHODS {
        let (keys, password) = several(method);
        let replays = Replays::default();
        let request = request_of(&password, b"hello").await;
        assert!(accept_all(&request, &keys, &replays).await.is_ok());
        let again = accept_all(&request, &keys, &replays).await.err().unwrap();
        assert_eq!((again.user, again.problem), (Some(1), Problem::Replayed));

        let mut stranger = password.clone();
        stranger.user = Key::of_user(method, "mallory");
        let request = request_of(&stranger, b"hello").await;
        let refused = accept_all(&request, &keys, &replays).await.err().unwrap();
        assert_eq!((refused.user, refused.problem), (None, Problem::Unknown));

        // An answer of another server, or to another client, is none.
        let (near, mut far) = duplex(4096);
        let mut client = connect(near, password.clone(), &destination()).unwrap();
        say(&mut client, b"hello").await;
        soon(accept(&mut far, &keys, &replays, CLIENT))
            .await
            .unwrap();
        say(&mut far, &pattern(200)).await;
        let error = soon(client.read(&mut [0; 10])).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{method}");
    }
}

/// What mihomo sends is understood, the way it was recorded, so that both sides here do not
/// agree on something that nobody else does.
#[tokio::test]
async fn understands_another_client() {
    let recorded = include_str!("../../testdata/shadowsocks.txt");
    let mut count = 0;
    for sample in recorded.split("\nmethod ").skip(1) {
        let mut lines = sample.lines();
        let mut next = |name| lines.next()?.strip_prefix(name);
        let method = METHODS
            .into_iter()
            .find(|known| sample.starts_with(known.as_str()));
        let method = method.expect("a method");
        assert_eq!(next(""), Some(method.as_str()));
        let password = Password::read(method, next("password ").unwrap()).unwrap();
        let keys = match password.servers.first().cloned() {
            None => Keys::shared(password.user),
            Some(server) => Keys::of_users(method, Some(server), [password.user]),
        };
        let keys = keys.unwrap();
        let mut recorded = |name| {
            let (time, bytes) = next(name).unwrap().split_once(' ').unwrap();
            let ahead = time.parse::<i64>().unwrap() - i64::try_from(unix_time()).unwrap();
            let byte = |at| u8::from_str_radix(&bytes[at..at + 2], 16).unwrap();
            (
                ahead,
                (0..bytes.len()).step_by(2).map(byte).collect::<Vec<_>>(),
            )
        };

        let (time, request) = recorded("request ");
        CLOCK.set(time);
        let mut sent = &*request;
        let accepted = accept(&mut sent, &keys, &Replays::default(), CLIENT).await;
        CLOCK.set(0);
        let accepted = accepted.unwrap();
        assert_eq!(accepted.destination.to_string(), "site.test:443");
        let mut got = accepted.first.to_vec();
        let mut rest = accepted.speech.over(sent);
        rest.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello", "{method}");

        let (time, mut datagram) = recorded("datagram ");
        let (.., to, payload) = ahead(time, || start(&keys, &mut datagram)).unwrap();
        assert_eq!((&*to, &*payload), ("192.0.2.9:443", &b"question"[..]));
        count += 1;
    }
    assert_eq!(count, 6);
}

/// With the methods of 2022, answers belong to a request, and come from a clock that is not off.
/// The others tell neither.
#[tokio::test]
async fn takes_answers_to_its_own_requests() {
    for method in METHODS {
        let (keys, password) = several(method);
        for (swapped, ahead) in [(false, 0), (true, 0), (false, 40), (false, -40)] {
            let (one, first) = duplex(4096);
            let (two, second) = duplex(4096);
            let mut client = connect(one, password.clone(), &destination()).unwrap();
            let mut other = connect(two, password.clone(), &destination()).unwrap();
            say(&mut client, b"hello").await;
            say(&mut other, b"hello").await;
            let replays = Replays::default();
            let (mut near, mut far) = (first, second);
            let own = soon(accept(&mut near, &keys, &replays, CLIENT))
                .await
                .unwrap();
            let others = soon(accept(&mut far, &keys, &replays, CLIENT))
                .await
                .unwrap();
            let speech = if swapped { others.speech } else { own.speech };
            CLOCK.set(ahead);
            say(&mut speech.over(near), b"answer").await;
            CLOCK.set(0);
            let mut answer = Vec::new();
            let read = soon(client.read_to_end(&mut answer)).await;
            let sound = !method.is_2022() || (!swapped && ahead == 0);
            assert_eq!(read.is_ok(), sound, "{method} {swapped} {ahead}");
            assert_eq!(answer, if sound { &b"answer"[..] } else { b"" });
        }
    }
}

/// With the methods of 2022, a request has a payload or a padding, and that is not too long.
#[tokio::test]
async fn refuses_requests_that_tell_too_much() {
    let method = Method::Blake3Aes128Gcm;
    let (keys, password) = shared(method);
    for (padding, payload, sound) in [
        (0, &b"hello"[..], true),
        (1, b"", true),
        (900, b"", true),
        (0, b"", false),
        (901, b"", false),
        (901, b"hello", false),
    ] {
        let mut request = vec![7; method.key_len()];
        let mut sequence = Sequence::new(password.user.session(&request).unwrap());
        let mut header = address::write(&destination());
        header.extend_from_slice(&u16::to_be_bytes(padding));
        header.resize(header.len() + usize::from(padding), 0);
        header.extend_from_slice(payload);
        let length = u16::try_from(header.len()).unwrap().to_be_bytes();
        let fixed = [&[FROM_CLIENT][..], &unix_time().to_be_bytes(), &length].concat();
        sequence.seal(&fixed, &mut request).unwrap();
        sequence.seal(&header, &mut request).unwrap();
        let accepted = accept_all(&request, &keys, &Replays::default()).await;
        assert_eq!(accepted.is_ok(), sound, "{padding} {payload:?}");
    }
}

/// Before 2022, chunks had no more than 0x3fff bytes, and other lengths were kept for later.
#[tokio::test]
async fn refuses_chunks_that_are_too_long() {
    for (method, most) in [
        (Method::Aes128Gcm, 0x3fff),
        (Method::Blake3Aes128Gcm, 0xffff),
    ] {
        let (keys, password) = shared(method);
        for length in [most, most + 1] {
            let Ok(written) = u16::try_from(length) else {
                continue;
            };
            let request = request_of(&password, b"hello").await;
            let mut sent = &*request;
            let replays = Replays::default();
            let accepted = accept(&mut sent, &keys, &replays, CLIENT).await.unwrap();
            // The request has taken two messages, and the client goes on with this one.
            let salt = &request[..method.key_len()];
            let mut sequence = Sequence::new(password.user.session(salt).unwrap());
            let mut more = Vec::new();
            for skipped in [&b""[..], b""] {
                sequence.seal(skipped, &mut more).unwrap();
            }
            more.clear();
            sequence.seal(&written.to_be_bytes(), &mut more).unwrap();
            sequence.seal(&pattern(length), &mut more).unwrap();
            let mut got = Vec::new();
            let read = accepted.speech.over(&*more).read_to_end(&mut got).await;
            assert_eq!(read.is_ok(), length == most, "{method} {length}");
            assert_eq!(got.len(), if length == most { length } else { 0 });
        }
    }
}

/// Clocks may be half a minute apart, and what is wrong with others is told.
#[tokio::test]
async fn compares_clocks() {
    let method = Method::Blake3Aes128Gcm;
    let (keys, password) = several(method);
    for (seconds, sound) in [
        (-29, true),
        (29, true),
        (-32, false),
        (32, false),
        (86_400, false),
    ] {
        CLOCK.set(seconds);
        let request = request_of(&password, b"hello").await;
        CLOCK.set(0);
        let accepted = accept_all(&request, &keys, &Replays::default()).await;
        match accepted {
            Ok(_) => assert!(sound, "{seconds}"),
            Err(refused) => {
                assert!(!sound, "{seconds}");
                assert_eq!(refused.user, Some(1));
                let Problem::Clock(found) = refused.problem else {
                    panic!("{seconds}: {refused}");
                };
                // The time goes on meanwhile.
                assert!(
                    (seconds - 2..=seconds).contains(&found),
                    "{seconds} {found}"
                );
            }
        }
    }
}

/// With the methods of 2022, the start of a request comes at once or not at all. With the others,
/// it may come in pieces.
#[tokio::test]
async fn reads_the_start_of_requests_at_once() {
    for method in METHODS {
        let (keys, password) = several(method);
        let request = request_of(&password, &pattern(5000)).await;
        let start = method.key_len() + 16 + 11 + 16;
        for (first, sound) in [
            (1, !method.is_2022()),
            (start - 1, !method.is_2022()),
            (start, true),
        ] {
            let (mut near, mut far) = duplex(1 << 16);
            near.write_all(&request[..first]).await.unwrap();
            let send_rest = async {
                tokio::task::yield_now().await;
                near.write_all(&request[first..]).await.unwrap();
            };
            let replays = Replays::default();
            let accept = accept(&mut far, &keys, &replays, CLIENT);
            let (accepted, ()) = soon(async { tokio::join!(accept, send_rest) }).await;
            assert_eq!(accepted.is_ok(), sound, "{method} {first}");
        }
        // The client is gone before it has said everything.
        let cut = accept_all(&request[..start + 20], &keys, &Replays::default()).await;
        assert_eq!(cut.err().unwrap().problem, Problem::Left);
    }
}

/// Connections that are cut are told apart from those that have ended.
#[tokio::test]
async fn notices_cut_connections() {
    for method in METHODS {
        let (keys, password) = several(method);
        let request = request_of(&password, &pattern(40_000)).await;
        for (length, sound) in [(request.len(), true), (request.len() - 1, false)] {
            let mut sent = &request[..length];
            let replays = Replays::default();
            let accepted = accept(&mut sent, &keys, &replays, CLIENT).await.unwrap();
            let mut got = accepted.first.to_vec();
            let mut stream = accepted.speech.over(sent);
            let read = stream.read_to_end(&mut got).await;
            assert_eq!(read.is_ok(), sound, "{method}");
            if sound {
                assert!(got == pattern(40_000));
            }
        }
    }
}

/// Whatever comes in, a server takes nothing for a request that was changed, and a stream nothing
/// for the bytes of the client that are not.
#[tokio::test]
async fn puts_up_with_anything() {
    for method in METHODS {
        let (keys, password) = several(method);
        let bytes = pattern(1000);
        let mut requests = Vec::new();
        for _ in 0..3 {
            requests.push(request_of(&password, &bytes).await);
        }
        let mut accepted = 0;
        for sent in garbled(&requests, 3000) {
            let mut sent = &*sent;
            let request = accept(&mut sent, &keys, &Replays::default(), CLIENT).await;
            let Ok(request) = request else { continue };
            accepted += 1;
            let mut got = request.first.to_vec();
            let _ = request.speech.over(sent).read_to_end(&mut got).await;
            assert!(bytes.starts_with(&got), "{method}");
        }
        assert!(accepted > 10, "{method} {accepted}");
    }
}

/// Seals a datagram of a client for `to`.
fn seal(client: &mut ClientSession, to: &str, payload: &[u8]) -> Vec<u8> {
    let destination = to.rsplit_once(':').unwrap();
    let host = Host::parse(destination.0).unwrap();
    let destination = Destination::new(host, destination.1.parse().unwrap()).unwrap();
    let mut out = b"what was there before".to_vec();
    client
        .seal(&address::write(&destination), payload, &mut out)
        .unwrap();
    out
}

/// Starts a session at a server with `keys`, and returns it with the user, the destination and the
/// payload.
fn start(
    keys: &Keys,
    datagram: &mut [u8],
) -> Result<(ServerSession, Option<usize>, String, Vec<u8>), Refused> {
    assert_eq!(keys.session_of(datagram).is_some(), keys.method().is_2022());
    let started = keys.start_session(datagram, CLIENT)?;
    let (written, payload) = started.parts.of(datagram);
    let destination = address::read(written).unwrap().to_string();
    Ok((started.session, started.user, destination, payload.to_vec()))
}

/// Datagrams come out as they went in, on both sides, whoever they are from.
#[test]
fn passes_datagrams_on_both_ways() {
    for method in METHODS {
        for ((keys, password), user) in [(several(method), Some(1)), (shared(method), None)] {
            let mut client = ClientSession::new(password).unwrap();
            let mut first = seal(&mut client, "site.test:443", b"one");
            let number = keys.session_of(&mut first.clone());
            let (mut server, found, destination, payload) = start(&keys, &mut first).unwrap();
            assert_eq!(
                (found, &*destination, &*payload),
                (user, "site.test:443", &b"one"[..])
            );

            for (to, payload) in [("192.0.2.9:53", &b"two"[..]), ("[2001:db8::1]:1", b"")] {
                let mut next = seal(&mut client, to, payload);
                assert_eq!(keys.session_of(&mut next), number);
                let parts = server.open(&mut next).unwrap();
                let (written, got) = parts.of(&next);
                assert_eq!(address::read(written).unwrap().to_string(), to);
                assert_eq!(got, payload);
            }
            let from = b"\x01\xc0\x00\x02\x09\x00\x35";
            for payload in [&b"answer"[..], &pattern(1400), b"", &pattern(60_000)] {
                let mut out = Vec::new();
                server.seal(from, payload, &mut out).unwrap();
                let parts = client.open(&mut out).unwrap();
                let (written, got) = parts.of(&out);
                assert!(written == from && got == payload, "{method}");
            }
        }
    }
}

/// Messages of DNS are padded with the methods of 2022, so that their length says little.
#[test]
fn pads_short_messages() {
    let (_, password) = several(Method::Blake3Aes128Gcm);
    let mut client = ClientSession::new(password).unwrap();
    let mut lengths = |to: &str, payload: &[u8]| {
        let all = [(); 20].map(|()| seal(&mut client, to, payload).len());
        (
            all.into_iter().min().unwrap(),
            all.into_iter().max().unwrap(),
        )
    };
    let (least, most) = lengths("192.0.2.9:53", b"question");
    assert!(least < most && most < 1000);
    let (least, most) = lengths("192.0.2.9:443", b"question");
    assert_eq!(least, most);
    let (least, most) = lengths("192.0.2.9:53", &pattern(1000));
    assert_eq!(least, most);
}

/// Datagrams of a session are taken once, in any order, and only while they are fresh.
#[test]
fn takes_datagrams_once() {
    for method in [Method::Blake3Aes128Gcm, Method::Blake3Aes256Gcm] {
        let (keys, password) = several(method);
        let mut client = ClientSession::new(password).unwrap();
        let to = "192.0.2.9:443";
        let mut sent: Vec<_> = (0..4).map(|_| seal(&mut client, to, b"one")).collect();
        let late = ahead(-31, || seal(&mut client, to, b"late"));
        for datagram in sent.iter_mut().chain([&mut late.clone()]) {
            keys.session_of(datagram).unwrap();
        }
        let (mut server, ..) = {
            let started = keys.start_session(&mut sent[2].clone(), CLIENT).unwrap();
            (started.session, ())
        };
        for (at, sound) in [
            (3, true),
            (0, true),
            (2, false),
            (0, false),
            (1, true),
            (3, false),
        ] {
            let opened = server.open(&mut sent[at].clone()).map(drop);
            let expected = if sound {
                Ok(())
            } else {
                Err(Problem::Replayed)
            };
            assert_eq!(opened, expected, "{at}");
        }
        let mut late = late;
        keys.session_of(&mut late).unwrap();
        let problem = server.open(&mut late.clone()).err().unwrap();
        assert!(matches!(problem, Problem::Clock(-32..=-30)), "{problem}");
        // One that was refused has not taken the place of a sound one.
        ahead(-31, || server.open(&mut late).map(drop)).unwrap();

        let mut answer = Vec::new();
        server
            .seal(b"\x01\xc0\x00\x02\x09\x01\xbb", b"answer", &mut answer)
            .unwrap();
        assert!(client.open(&mut answer.clone()).is_ok());
        assert_eq!(client.open(&mut answer).err(), Some(Problem::Replayed));
    }
}

/// Only users start sessions, and only the server of a session answers in it, also when it has
/// started anew.
#[test]
fn tells_datagrams_of_others_apart() {
    for method in METHODS {
        let (keys, password) = several(method);
        let mut stranger = password.clone();
        stranger.user = Key::of_user(method, "mallory");
        let mut mallory = ClientSession::new(stranger).unwrap();
        let refused = start(&keys, &mut seal(&mut mallory, "192.0.2.9:53", b"one"));
        assert_eq!(refused.err().unwrap().problem, Problem::Unknown);

        let mut client = ClientSession::new(password.clone()).unwrap();
        let mut other = ClientSession::new(password).unwrap();
        let mut question = seal(&mut client, "192.0.2.9:53", b"one");
        let (mut first, ..) = start(&keys, &mut question.clone()).unwrap();
        let (mut second, ..) = start(&keys, &mut question).unwrap();
        let answer = |server: &mut ServerSession| {
            let mut out = Vec::new();
            let from = b"\x01\xc0\x00\x02\x09\x00\x35";
            server.seal(from, b"answer", &mut out).unwrap();
            out
        };
        let (early, seen) = (answer(&mut first), answer(&mut first));
        assert!(client.open(&mut seen.clone()).is_ok());
        assert!(client.open(&mut answer(&mut second)).is_ok());
        assert_eq!(client.open(&mut seen.clone()).is_ok(), !method.is_2022());
        // One of the session before that was on its way for longer.
        assert!(client.open(&mut early.clone()).is_ok());
        assert_eq!(other.open(&mut early.clone()).is_ok(), !method.is_2022());
        assert_eq!(client.open(&mut early.clone()).is_ok(), !method.is_2022());
        assert!(client.open(&mut pattern(100)).is_err());
    }
}

/// Whatever a datagram holds, nothing is taken for one of a user that was changed.
#[test]
fn puts_up_with_any_datagram() {
    for method in METHODS {
        let (keys, password) = several(method);
        let mut client = ClientSession::new(password).unwrap();
        let mut question = || seal(&mut client, "site.test:443", b"question");
        let sent = [question(), question(), question()];
        let (mut server, ..) = start(&keys, &mut question()).unwrap();
        let mut answers = [Vec::new(), Vec::new(), Vec::new()];
        for answer in &mut answers {
            server
                .seal(b"\x01\xc0\x00\x02\x09\x01\xbb", b"answer", answer)
                .unwrap();
        }
        let mut taken = 0;
        for mut datagram in garbled(&sent, 5000) {
            let number = keys.session_of(&mut datagram);
            if let Ok(started) = keys.start_session(&mut datagram.clone(), CLIENT) {
                assert_eq!(datagram.len(), sent[0].len());
                assert_eq!(started.parts.payload.len(), b"question".len());
                taken += 1;
            }
            if number.is_some() || !method.is_2022() {
                let _ = server.open(&mut datagram);
            }
        }
        assert!(taken > 10, "{method} {taken}");
        for mut datagram in garbled(&answers, 5000) {
            if let Ok(parts) = client.open(&mut datagram) {
                assert_eq!(parts.of(&datagram).1, b"answer");
            }
        }
    }
}
