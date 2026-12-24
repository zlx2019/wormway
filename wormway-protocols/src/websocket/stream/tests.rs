//! Tests with both sides of WebSocket, or with one side and its bytes.

use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind, IoSlice};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http::Request;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use wormway_testing::garbled;

use super::super::Asked;
use super::super::frames::{Header, Kind, MAX_HEADER, mix};
use super::{Stream, Target};

/// How long any exchange of a test may take, so that one that hangs fails instead.
const LIMIT: Duration = Duration::from_secs(20);
/// The mask of the frames that tests make up.
const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
/// The beginning of an answer that does not agree.
const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

/// Waits for `future`, but not forever.
async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future).await.expect("in time")
}

/// Bytes that tell where they are.
fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at % 251) as u8).collect()
}

/// A frame with `bytes` that starts with `first`, as clients send it.
fn mixed(first: u8, bytes: &[u8]) -> Vec<u8> {
    let mut frame = plain(first, bytes);
    let start = frame.len() - bytes.len();
    mix(&mut frame[start..], MASK);
    frame[1] |= 0x80;
    frame.splice(start..start, MASK);
    frame
}

/// A frame with `bytes` that starts with `first`, as servers send it.
fn plain(first: u8, bytes: &[u8]) -> Vec<u8> {
    let mut room = [0; MAX_HEADER];
    let header = Header {
        kind: Kind::Data,
        length: bytes.len() as u64,
        mask: None,
    };
    let length = header.write(&mut room);
    room[0] = first;
    [&room[..length], bytes].concat()
}

/// The server at one end of a connection, whose client has sent its request.
fn server<S: AsyncRead + AsyncWrite + Unpin>(inner: S) -> Stream<S> {
    Stream::of_client(inner, Vec::new())
}

/// What asks for `/chat`, with up to `early_data` bytes in the request.
fn target(early_data: usize) -> Target {
    Target::new("site.test", "/chat", [], early_data)
}

/// Reads a request from `stream` and agrees to it.
async fn accept(mut stream: DuplexStream) -> Stream<DuplexStream> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    assert_eq!(lines.next(), Some("GET /chat HTTP/1.1"));
    let request = lines.fold(Request::get("/chat"), |request, line| {
        let (name, value) = line.split_once(": ").unwrap();
        request.header(name, value)
    });
    let (request, ()) = request.body(()).unwrap().into_parts();
    let asked = Asked::read(&request).unwrap();
    let mut answer = "HTTP/1.1 101 Switching Protocols\r\n".to_owned();
    for (name, value) in asked.answer() {
        answer.push_str(&format!("{name}: {}\r\n", value.to_str().unwrap()));
    }
    stream.write_all(answer.as_bytes()).await.unwrap();
    stream.write_all(b"\r\n").await.unwrap();
    asked.speak(stream, b"")
}

/// Both ends of a connection that has room for `room` bytes, the one of the client first.
async fn connected(room: usize) -> (Stream<DuplexStream>, Stream<DuplexStream>) {
    let (near, far) = duplex(room);
    let target = target(0);
    let (client, server) = soon(async {
        tokio::join!(Stream::connect(near, &target), accept(far)) //
    })
    .await;
    (client.unwrap(), server)
}

/// Writes `bytes` to `stream`, which holds on to none of them.
async fn say(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    stream.flush().await.unwrap();
}

/// Reads `length` bytes from `stream`.
async fn hear(stream: &mut (impl AsyncRead + Unpin), length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    soon(stream.read_exact(&mut bytes)).await.unwrap();
    bytes
}

/// Reads into `room` what there is to read from `stream`, and returns how much that is, or `None`
/// if there is nothing, not even the end.
async fn read_now(stream: &mut (impl AsyncRead + Unpin), room: &mut [u8]) -> Option<usize> {
    let mut buffer = ReadBuf::new(room);
    let reading = poll_fn(|cx| {
        Poll::Ready(match Pin::new(&mut *stream).poll_read(cx, &mut buffer) {
            Poll::Ready(read) => Some(read.map(|()| buffer.filled().len()).unwrap()),
            Poll::Pending => None,
        })
    });
    // Without this, it might only be the turn of somebody else.
    tokio::task::unconstrained(reading).await
}

/// Whether there is nothing to read from `stream`, neither bytes nor an end.
async fn is_silent(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    read_now(stream, &mut [0; 1000]).await.is_none()
}

/// Whatever one side writes, the other one reads, in both directions at once and however little
/// goes over the connection at a time.
#[tokio::test]
async fn carries_bytes_both_ways() {
    let sizes = [1, 7, 125, 126, 300, 0xffff, 0x1_0000, 0x1_0001];
    let bytes = pattern(sizes.iter().sum());
    for room in [1 << 20, 5000, 7, 1] {
        let bytes = if room < 100 { &bytes[..1000] } else { &bytes };
        let (client, server) = connected(room).await;
        let ends = [tokio::io::split(client), tokio::io::split(server)];
        let [(client_reads, client_writes), (server_reads, server_writes)] = ends;
        let send = |mut writer: tokio::io::WriteHalf<_>| async move {
            let mut left = bytes;
            for size in sizes {
                let (piece, rest) = left.split_at(size.min(left.len()));
                say(&mut writer, piece).await;
                left = rest;
            }
            assert!(left.is_empty() || room < 100);
            writer.write_all(left).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let receive = |mut reader: tokio::io::ReadHalf<_>| async move {
            let mut read = Vec::new();
            reader.read_to_end(&mut read).await.unwrap();
            assert!(read == bytes, "{room}: {}", read.len());
        };
        let up = async { tokio::join!(send(client_writes), receive(server_reads)) };
        let down = async { tokio::join!(send(server_writes), receive(client_reads)) };
        soon(async { tokio::join!(up, down) }).await;
    }
}

/// What the other side sends comes out the same, whatever the frames are like, wherever they are
/// cut, and however little room there is for it.
#[tokio::test]
async fn reads_with_any_room() {
    let long = pattern(300);
    let frames = |frame: fn(u8, &[u8]) -> Vec<u8>| {
        [
            // Text, in pieces, one of which is empty, with something about the connection between
            // them.
            frame(0x01, b"Hell"),
            frame(0x89, b"are you there?"),
            frame(0x00, b""),
            frame(0x80, b"o"),
            frame(0x8a, b"a pong that nobody wants"),
            frame(0x82, &long),
            frame(0x82, b"!"),
        ]
        .concat()
    };
    let expected = [b"Hello", &long[..], b"!"].concat();
    for (is_server, frames) in [(true, frames(mixed)), (false, frames(plain))] {
        for room in (1..=20).chain([100, 299, 1000]) {
            for at_once in [1, 3, 14, 1000] {
                let (near, mut far) = duplex(1 << 12);
                let mut stream = server(near);
                stream.reader.is_mixed = is_server;
                stream.writer.mixes = !is_server;
                let mut read = Vec::new();
                for piece in frames.chunks(at_once) {
                    say(&mut far, piece).await;
                    let mut bytes = vec![0; room];
                    while let Some(length) = read_now(&mut stream, &mut bytes).await {
                        assert!(length > 0);
                        read.extend_from_slice(&bytes[..length]);
                    }
                }
                assert!(read == expected, "{is_server} {room} {at_once}");
                // The ping has its answer.
                let answer = if is_server { 2 } else { 6 };
                let answer = hear(&mut far, answer + 14).await;
                assert_eq!(answer[0], 0x8a);
                assert!(!is_server || answer[2..] == *b"are you there?");
            }
        }
    }
}

/// What a client has sent behind its request comes first, and what it has sent in it before that.
#[tokio::test]
async fn reads_what_came_early() {
    let request = |early: &str| {
        let request = Request::get("/chat")
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("Sec-WebSocket-Protocol", early);
        request.body(()).unwrap().into_parts().0
    };
    for (early, expected) in [("aGVsbG8g", "hello world!"), ("", "world!")] {
        let (near, mut far) = duplex(100);
        let asked = Asked::read(&request(early)).unwrap();
        let first = mixed(0x82, b"world");
        let (start, rest) = first.split_at(5);
        let mut stream = asked.speak(near, start);
        say(&mut far, rest).await;
        say(&mut far, &mixed(0x82, b"!")).await;
        let read = hear(&mut stream, expected.len()).await;
        assert_eq!(read, expected.as_bytes());
        assert_eq!(stream.reader.received.len(), 0);
    }
}

/// Pings are answered with what they say, each side in its own way, in between two frames and not
/// within one.
#[tokio::test]
async fn answers_pings() {
    let (near, mut far) = duplex(100);
    let mut stream = server(near);
    for ping in [&b""[..], b"one", &pattern(60)] {
        say(&mut far, &mixed(0x89, ping)).await;
        assert!(is_silent(&mut stream).await);
        assert_eq!(hear(&mut far, 2 + ping.len()).await, plain(0x8a, ping));
    }
    // The last one of several is enough.
    let pings = [&b"one"[..], b"two", b"six"].map(|ping| mixed(0x89, ping));
    say(&mut far, &pings.concat()).await;
    assert!(is_silent(&mut stream).await);
    assert_eq!(hear(&mut far, 5).await, plain(0x8a, b"six"));
    assert!(is_silent(&mut far).await);

    // The other side has taken a part of a frame, and has room for more of it.
    let bytes = pattern(150);
    let written = stream.write(&bytes).await.unwrap();
    assert_eq!(written, 96);
    let mut heard = hear(&mut far, 50).await;
    say(&mut far, &mixed(0x89, b"now?")).await;
    assert!(is_silent(&mut stream).await);
    stream.flush().await.unwrap();
    // What does not belong to it any longer is for the next one.
    let rest = [&bytes[written..], b"more"].concat();
    let rest = async { say(&mut stream, &rest).await };
    let expected = [
        plain(0x82, &bytes),
        plain(0x8a, b"now?"),
        plain(0x82, b"more"),
    ]
    .concat();
    let left = expected.len() - heard.len();
    let (more, ()) = soon(async { tokio::join!(hear(&mut far, left), rest) }).await;
    heard.extend(more);
    assert_eq!(heard, expected);

    // Clients mix their answers.
    let (mut client, server) = connected(100).await;
    let mut far = server.inner;
    say(&mut far, &plain(0x89, b"you?")).await;
    assert!(is_silent(&mut client).await);
    let mut answer = hear(&mut far, 10).await;
    let mask = *answer[2..].first_chunk().unwrap();
    mix(&mut answer[6..], mask);
    assert_eq!(answer[..2], [0x8a, 0x84]);
    assert_eq!(&answer[6..], b"you?");
}

/// Answers do not pile up for a side that asks again and again, and takes none of them: besides the
/// one that is on its way, only the latest one waits.
#[tokio::test]
async fn piles_up_no_answers() {
    let (near, mut far) = duplex(20);
    let mut stream = server(near);
    for ping in 0..100 {
        say(&mut far, &mixed(0x89, &[ping])).await;
        assert!(is_silent(&mut stream).await);
        assert!(stream.writer.frames.len() <= 3, "{ping}");
    }
    let mut heard = hear(&mut far, 20).await;
    assert!(is_silent(&mut stream).await);
    heard.extend(hear(&mut far, 4).await);
    let expected: Vec<_> = (0..7)
        .chain([99])
        .map(|ping| plain(0x8a, &[ping]))
        .collect();
    assert_eq!(heard, expected.concat());
}

/// A side that says that nothing more comes still gets everything, and the other one says so once
/// it is done. Only servers hang up.
#[tokio::test]
async fn ends_one_way_at_a_time() {
    let (mut client, mut server) = connected(1000).await;
    say(&mut client, b"question").await;
    client.shutdown().await.unwrap();
    client.shutdown().await.unwrap();
    let error = client.write(b"more").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    let mut question = String::new();
    soon(server.read_to_string(&mut question)).await.unwrap();
    assert_eq!(question, "question");
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    // It has not hung up.
    assert!(is_silent(&mut server.inner).await);

    say(&mut server, b"answer").await;
    server.shutdown().await.unwrap();
    let mut answer = String::new();
    soon(client.read_to_string(&mut answer)).await.unwrap();
    assert_eq!(answer, "answer");
    assert_eq!(client.inner.read(&mut [0]).await.unwrap(), 0);
    // Now that both are done, the client hangs up as well.
    client.shutdown().await.unwrap();
    assert_eq!(server.inner.read(&mut [0]).await.unwrap(), 0);
}

/// The end is announced in the way of each side, behind everything else, and what comes after it is
/// for nobody.
#[tokio::test]
async fn announces_the_end() {
    let (near, mut far) = duplex(1000);
    let mut stream = server(near);
    stream.write_all(b"bye").await.unwrap();
    // A ping that nobody can answer in time.
    stream.writer.pinged = Some(b"?".to_vec());
    stream.shutdown().await.unwrap();
    let mut sent = Vec::new();
    soon(far.read_to_end(&mut sent)).await.unwrap();
    let expected = [plain(0x82, b"bye"), vec![0x88, 2, 0x03, 0xe8]].concat();
    assert_eq!(sent, expected);

    for end in [mixed(0x88, b""), mixed(0x88, &[0x03, 0xe8, b'x'])] {
        let (near, mut far) = duplex(1000);
        let mut stream = server(near);
        let bytes = [mixed(0x82, b"last"), end, mixed(0x82, b"nothing")];
        say(&mut far, &bytes.concat()).await;
        let mut read = Vec::new();
        soon(stream.read_to_end(&mut read)).await.unwrap();
        assert_eq!(read, b"last");
        assert_eq!(stream.read(&mut [0; 10]).await.unwrap(), 0);
    }
}

/// A connection that ends between two frames has ended, and one that ends within one is cut.
#[tokio::test]
async fn notices_what_is_missing() {
    let frames = [mixed(0x82, b"hello"), mixed(0x82, &pattern(200))].concat();
    let first = mixed(0x82, b"hello").len();
    let close = [mixed(0x82, b"hello"), mixed(0x88, &[0x03, 0xe8, b'x'])].concat();
    for length in first + 6..close.len() {
        let mut stream = server(io::Cursor::new(close[..length].to_vec()));
        let mut read = Vec::new();
        soon(stream.read_to_end(&mut read)).await.unwrap();
        assert_eq!(read, b"hello");
    }
    for length in 0..=frames.len() {
        let (near, mut far) = duplex(1000);
        say(&mut far, &frames[..length]).await;
        drop(far);
        let mut read = Vec::new();
        let end = soon(server(near).read_to_end(&mut read)).await;
        if [0, first, frames.len()].contains(&length) {
            end.unwrap();
        } else {
            let error = end.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "{length}");
        }
        assert!(length < first || read.starts_with(b"hello"));
    }
}

/// Frames that make no sense break the connection, and so do those that only the other side may
/// send.
#[tokio::test]
async fn breaks_at_nonsense() {
    for (frame, reason) in [
        (plain(0x82, b"hello"), "wrong side"),
        (mixed(0xc2, b"hello"), "unknown kind"),
        (mixed(0x83, b"hello"), "unknown kind"),
        (mixed(0x89, &pattern(126)), "too long"),
        (mixed(0x09, b"hello"), "in pieces"),
        (vec![0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4], {
            "impossible length"
        }),
    ] {
        let (near, mut far) = duplex(1000);
        say(&mut far, &[mixed(0x82, b"fine"), frame].concat()).await;
        let mut stream = server(near);
        let mut bytes = [0; 100];
        let mut buffer = ReadBuf::new(&mut bytes);
        let read = poll_fn(|cx| Pin::new(&mut stream).poll_read(cx, &mut buffer));
        let error = soon(read).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(error.to_string().contains(reason), "{error}");
        assert_eq!(buffer.filled(), b"");
    }
    let (mut client, server) = connected(1000).await;
    let mut far = server.inner;
    say(&mut far, &mixed(0x82, b"hello")).await;
    let error = soon(client.read(&mut [0; 10])).await.unwrap_err();
    assert!(error.to_string().contains("wrong side"), "{error}");
}

/// Whatever a client sends, reading it comes to an end, and gives nothing away that was not in the
/// frames.
#[tokio::test]
async fn puts_up_with_any_client() {
    let frames = [
        [mixed(0x82, b"hello"), mixed(0x82, &pattern(130))].concat(),
        [mixed(0x89, b"ping"), mixed(0x01, b"text"), mixed(0x80, b"")].concat(),
        [mixed(0x82, b"bye"), mixed(0x88, &[0x03, 0xe8])].concat(),
    ];
    let mut ended = 0;
    for bytes in garbled(&frames, 5000) {
        let (near, mut far) = duplex(4096);
        say(&mut far, &bytes).await;
        far.shutdown().await.unwrap();
        let mut stream = server(near);
        let mut read = Vec::new();
        ended += usize::from(soon(stream.read_to_end(&mut read)).await.is_ok());
        assert!(read.len() <= bytes.len());
    }
    assert!(ended > 500, "{ended}");
}

/// Keeps each piece that is written, of which it takes `most` bytes at once.
struct Pieces {
    /// The pieces.
    taken: Vec<Vec<u8>>,
    /// The most that it takes at once.
    most: usize,
}

impl AsyncRead for Pieces {
    /// Nothing ever comes.
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Pieces {
    /// Takes the piece.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(bytes)])
    }

    /// Takes all of them as one.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut piece = Vec::new();
        for bytes in bytes {
            piece.extend_from_slice(bytes);
        }
        piece.truncate(self.most);
        let length = piece.len();
        self.taken.push(piece);
        Poll::Ready(Ok(length))
    }

    /// There is nothing to wait for.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// There is nothing to wait for.
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// What is written at once leaves at once, in one frame and with its header, and is still in one
/// frame if the other side takes it bit by bit.
#[tokio::test]
async fn sends_frames_in_one_piece() {
    let bytes = pattern(300);
    let pieces = [&bytes[..100], &[], &bytes[100..101], &bytes[101..]].map(IoSlice::new);
    let expected = plain(0x82, &bytes);
    for most in (1..=8).chain([299, 303, 304, 1000]) {
        let taken = Vec::new();
        let mut stream = server(Pieces { taken, most });
        assert_eq!(
            stream.write_vectored(&[IoSlice::new(&[])]).await.unwrap(),
            0
        );
        assert!(stream.is_write_vectored());
        let written = stream.write_vectored(&pieces).await.unwrap();
        assert!(written > 0 && (most < 304 || written == 300), "{written}");
        stream.write_all(&bytes[written..]).await.unwrap();
        assert_eq!(stream.inner.taken.concat(), expected, "{most}");
        assert!(most < 304 || stream.inner.taken.len() == 1);
        // The next one starts anew.
        stream.write_all(b"!").await.unwrap();
        assert!(stream.inner.taken.concat().ends_with(&[0x82, 1, b'!']));
    }

    // More pieces than leave at once.
    let taken = Vec::new();
    let mut stream = server(Pieces { taken, most: 1000 });
    let many: Vec<_> = bytes.chunks(20).map(IoSlice::new).collect();
    assert_eq!(stream.write_vectored(&many).await.unwrap(), 140);
    assert_eq!(stream.write_vectored(&many[7..]).await.unwrap(), 140);
    stream.write_all(&bytes[280..]).await.unwrap();
    assert_eq!(stream.inner.taken.concat(), expected);
}

/// Clients send one frame at once as well, with another mask each time.
#[tokio::test]
async fn mixes_every_frame_anew() {
    let (mut client, server) = connected(200_000).await;
    let mut far = server.inner;
    let mut masks = std::collections::HashSet::new();
    let bytes = pattern(1000);
    for _ in 0..50 {
        let pieces = [&bytes[..1], &bytes[1..]].map(IoSlice::new);
        assert_eq!(client.write_vectored(&pieces).await.unwrap(), 1000);
        let mut frame = hear(&mut far, 1008).await;
        assert_eq!(frame[..4], [0x82, 0xfe, 0x03, 0xe8]);
        let mask = *frame[4..].first_chunk().unwrap();
        mix(&mut frame[8..], mask);
        assert!(frame[8..] == bytes);
        masks.insert(mask);
    }
    assert!(masks.len() > 45, "{}", masks.len());
    // As much as fits in the room of the thread.
    let written = client.write(&pattern(100_000)).await.unwrap();
    assert_eq!(written, 64 * 1024);
}

/// Bytes can go with the request, as many as the server takes. Until there are some, nobody is
/// asked anything, and what does not fit waits for the answer.
#[tokio::test]
async fn asks_with_the_first_bytes() {
    let (near, mut far) = duplex(10_000);
    let mut client = Stream::connect(near, &target(8)).await.unwrap();
    assert!(is_silent(&mut client).await);
    assert!(is_silent(&mut far).await);
    let first = [&b"first"[..], b" and more"].map(IoSlice::new);
    assert_eq!(client.write_vectored(&first).await.unwrap(), 8);
    let mut server = accept(far).await;
    assert_eq!(hear(&mut server, 8).await, b"first an");
    say(&mut server, b"welcome").await;
    // The answer is there, but the client has not looked yet.
    say(&mut client, b"d more").await;
    assert_eq!(hear(&mut server, 6).await, b"d more");
    assert_eq!(hear(&mut client, 7).await, b"welcome");

    // Whoever reads first gets to know when there is something to wait for.
    let (near, far) = duplex(10_000);
    let client = Stream::connect(near, &target(100)).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(client);
    let reading = tokio::spawn(async move { hear(&mut reader, 7).await });
    tokio::task::yield_now().await;
    writer.write_all(b"hello").await.unwrap();
    let mut server = soon(accept(far)).await;
    assert_eq!(hear(&mut server, 5).await, b"hello");
    say(&mut server, b"welcome").await;
    assert_eq!(soon(reading).await.unwrap(), b"welcome");

    // Whoever has nothing to say can ask nevertheless.
    let (near, far) = duplex(10_000);
    let mut client = Stream::connect(near, &target(100)).await.unwrap();
    client.flush().await.unwrap();
    let mut server = accept(far).await;
    say(&mut server, b"welcome").await;
    assert_eq!(hear(&mut client, 7).await, b"welcome");
}

/// A client that leaves before it has asked for anything just hangs up. One that has asked says
/// goodbye once it may.
#[tokio::test]
async fn leaves_early() {
    let (near, mut far) = duplex(10_000);
    let mut client = Stream::connect(near, &target(100)).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(far.read(&mut [0; 10]).await.unwrap(), 0);

    let (near, far) = duplex(10_000);
    let mut client = Stream::connect(near, &target(100)).await.unwrap();
    client.write_all(b"question").await.unwrap();
    let answering = async {
        let mut server = accept(far).await;
        let mut question = String::new();
        server.read_to_string(&mut question).await.unwrap();
        assert_eq!(question, "question");
        server
    };
    let (left, _server) = soon(async { tokio::join!(client.shutdown(), answering) }).await;
    left.unwrap();
}

/// A server that does not agree is told about when a client asks at once, and otherwise by whatever
/// comes next.
#[tokio::test]
async fn tells_refusals() {
    let endless = [&b"HTTP/1.1 101 OK\r\nX: "[..], &[b'y'; 20_000]].concat();
    let cases: [(&[u8], ErrorKind, &str); 5] = [
        (NOT_FOUND, ErrorKind::InvalidData, "404 Not Found"),
        (
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            ErrorKind::InvalidData,
            "not agreed",
        ),
        (b"SSH-2.0-x\r\n\r\n", ErrorKind::InvalidData, "HTTP/1.1"),
        (&endless, ErrorKind::InvalidData, "too long a header"),
        (b"HTTP/1.1 101", ErrorKind::UnexpectedEof, ""),
    ];
    for (answer, kind, reason) in cases {
        for early_data in [0, 100] {
            let (near, mut far) = duplex(100_000);
            say(&mut far, answer).await;
            far.shutdown().await.unwrap();
            let asking = async {
                let mut client = Stream::connect(near, &target(early_data)).await?;
                assert_eq!(client.write(b"hello").await?, 5);
                client.flush().await?;
                client.read(&mut [0; 10]).await
            };
            let error = soon(asking).await.unwrap_err();
            assert_eq!(error.kind(), kind, "{error}");
            assert!(error.to_string().contains(reason), "{error}");
        }
    }
}

/// The answer may come in any pieces, with frames right behind it.
#[tokio::test]
async fn reads_answers_in_pieces() {
    for at_once in [1, 2, 3, 50, 1000] {
        let (near, mut far) = duplex(1 << 16);
        let target = target(0);
        let asking = Stream::connect(near, &target);
        let answering = async {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(far.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let key = head.split("Sec-WebSocket-Key: ").nth(1).unwrap();
            let request = Request::get("/chat")
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", key.trim_end());
            let (request, ()) = request.body(()).unwrap().into_parts();
            let asked = Asked::read(&request).unwrap();
            let mut answer = b"HTTP/1.1 101 OK\r\n".to_vec();
            for (name, value) in asked.answer() {
                answer.extend_from_slice(name.as_bytes());
                answer.extend_from_slice(&[b": ", value.as_bytes(), b"\r\n"].concat());
            }
            answer.extend_from_slice(b"\r\n");
            answer.extend_from_slice(&plain(0x82, &pattern(2000)));
            for piece in answer.chunks(at_once) {
                say(&mut far, piece).await;
                tokio::task::yield_now().await;
            }
            far
        };
        let (client, _far) = soon(async { tokio::join!(asking, answering) }).await;
        assert!(hear(&mut client.unwrap(), 2000).await == pattern(2000));
    }
}

/// Connections without traffic hold no bytes.
#[tokio::test]
async fn holds_nothing_while_idle() {
    let (mut client, mut server) = connected(1000).await;
    let bytes = pattern(100_000);
    for _ in 0..2 {
        let sending = async { say(&mut client, &bytes).await };
        soon(async { tokio::join!(sending, hear(&mut server, bytes.len())) }).await;
        let sending = async { say(&mut server, &bytes).await };
        soon(async { tokio::join!(sending, hear(&mut client, bytes.len())) }).await;
    }
    say(&mut client.inner, &mixed(0x89, b"ping")).await;
    assert!(is_silent(&mut server).await);
    assert!(is_silent(&mut client).await);
    for (reader, writer) in [
        (&client.reader, &client.writer),
        (&server.reader, &server.writer),
    ] {
        assert!(reader.received.is_empty() && reader.pinged.is_none());
        assert_eq!((reader.ping.capacity(), writer.frames.capacity()), (0, 0));
        assert!(writer.pinged.is_none());
    }
    assert!(client.opening.is_none() && server.opening.is_none());
    assert!(size_of::<Stream<()>>() <= 256);
}
