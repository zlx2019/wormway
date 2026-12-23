//! Passes bytes on between two connections, both ways at once, until both sides are done.
//!
//! Every thread reads into one buffer of its own, and what comes in is written out right away.
//! Only what the other side does not take yet is kept with the connection, so that connections
//! without traffic hold no buffers, however many there are.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// The most bytes read at once.
const CHUNK: usize = 64 * 1024;
/// The most bytes read at once for a side that takes them slowly: that much is kept for it.
const SLOW_CHUNK: usize = 8 * 1024;
/// How long the rest of a connection may be silent once one side has finished.
const HALF_CLOSED: Duration = Duration::from_secs(60);

thread_local! {
    /// What the relays of this thread read into.
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; CHUNK].into());
}

/// Which way bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From the client to the upstream.
    Up,
    /// From the upstream to the client.
    Down,
}

/// What a [`Meter`] says after some bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    /// Go on.
    On,
    /// Go on in this direction after a pause.
    After(Duration),
    /// End the connection.
    Stop,
}

/// Counts the bytes of a relay, and may slow it down or end it.
pub trait Meter: Send + Sync {
    /// Takes note of `bytes` that came in to go `direction`. It is called for every piece, so it
    /// has to be quick.
    fn count(&self, direction: Direction, bytes: usize) -> Pass;

    /// Returns the most bytes to read at once for `direction`, fewer where connections are slowed
    /// down, so that they flow rather than come in bursts.
    fn piece(&self, direction: Direction) -> usize {
        let _ = direction;
        usize::MAX
    }
}

/// Counts the bytes that went each way.
#[derive(Debug, Default)]
pub struct Counted {
    /// Bytes from the client.
    up: AtomicU64,
    /// Bytes from the upstream.
    down: AtomicU64,
}

impl Counted {
    /// Returns the bytes from the client so far.
    pub fn up(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }

    /// Returns the bytes from the upstream so far.
    pub fn down(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }

    /// Adds `bytes` that went `direction`.
    pub fn add(&self, direction: Direction, bytes: usize) {
        match direction {
            Direction::Up => &self.up,
            Direction::Down => &self.down,
        }
        .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}

impl Meter for Counted {
    /// Counts and goes on.
    fn count(&self, direction: Direction, bytes: usize) -> Pass {
        self.add(direction, bytes);
        Pass::On
    }
}

/// How a relay ended.
#[derive(Debug)]
pub enum End {
    /// Both sides finished, or one that had finished is gone altogether.
    Finished,
    /// Nothing came from either side for too long.
    Idle,
    /// The meter ended it.
    Stopped,
    /// The connection of the client failed.
    Client(io::Error),
    /// The connection to the upstream failed.
    Upstream(io::Error),
}

/// Passes bytes on between `client` and `upstream` until both have finished, one of them fails,
/// neither sends anything for `idle`, or `meter`, which hears about every piece, ends it. Once
/// one side has finished, the other gets to know and may still send for as long as it is not
/// silent for a minute.
pub async fn relay<C, U>(
    client: &mut C,
    upstream: &mut U,
    idle: Duration,
    meter: &(impl Meter + ?Sized),
) -> End
where
    C: AsyncRead + AsyncWrite + Unpin + ?Sized,
    U: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut up = Pipe::new(Direction::Up);
    let mut down = Pipe::new(Direction::Down);
    let mut last = Instant::now();
    // One timer for the whole relay, which looks at the time of the last bytes when it fires,
    // rather than being moved with every piece.
    let timer = tokio::time::sleep(idle);
    tokio::pin!(timer);
    poll_fn(|cx| {
        let before = (up.passed, down.passed);
        let sent = up.poll(cx, client, upstream, meter);
        let got = down.poll(cx, upstream, client, meter);
        if before != (up.passed, down.passed) {
            last = Instant::now();
        }
        for (failure, pipe, other) in [(sent, &up, &down), (got, &down, &up)] {
            if let Some(failure) = failure {
                return Poll::Ready(failure.end(pipe, other));
            }
        }
        let finished = [&up, &down].into_iter().filter(|pipe| pipe.done()).count();
        if finished == 2 {
            return Poll::Ready(End::Finished);
        }
        let limit = if finished == 1 {
            idle.min(HALF_CLOSED)
        } else {
            idle
        };
        poll_idle(cx, timer.as_mut(), last + limit)
    })
    .await
}

/// Ends the relay once `deadline` has passed. Moves `timer` there if it fires before, or if the
/// deadline has come closer.
fn poll_idle(cx: &mut Context<'_>, mut timer: Pin<&mut Sleep>, deadline: Instant) -> Poll<End> {
    loop {
        if timer.deadline() > deadline {
            timer.as_mut().reset(deadline);
        }
        ready!(timer.as_mut().poll(cx));
        if timer.deadline() >= deadline {
            return Poll::Ready(End::Idle);
        }
        timer.as_mut().reset(deadline);
    }
}

/// Why one direction cannot go on.
enum Failure {
    /// The meter ended the relay.
    Stopped,
    /// Reading failed.
    Read(io::Error),
    /// Writing failed.
    Write(io::Error),
}

impl Failure {
    /// Returns how the relay ends when `pipe` fails like this, next to `other`, whose writer is
    /// the reader of `pipe` and whose reader is its writer. Many connections are closed for good
    /// once their side has all that it wants, which is no failure.
    fn end(self, pipe: &Pipe, other: &Pipe) -> End {
        match (self, pipe.direction) {
            (Self::Stopped, _) => End::Stopped,
            // It had finished, and does not take what still comes.
            (Self::Write(_), _) if other.state != State::Open => End::Finished,
            // The client has everything. An upstream that fails may have had more to send.
            (Self::Read(_), Direction::Up) if other.done() => End::Finished,
            (Self::Read(error), Direction::Up) | (Self::Write(error), Direction::Down) => {
                End::Client(error)
            }
            (Self::Read(error), Direction::Down) | (Self::Write(error), Direction::Up) => {
                End::Upstream(error)
            }
        }
    }
}

/// What a direction is doing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Passing bytes on.
    Open,
    /// The reader has finished, and the writer has yet to be told.
    Closing,
    /// Finished.
    Done,
}

/// One direction of a relay.
struct Pipe {
    /// Which way it goes.
    direction: Direction,
    /// What it is doing.
    state: State,
    /// Bytes that the writer did not take yet, from `written` on.
    rest: Vec<u8>,
    /// How much of `rest` is written.
    written: usize,
    /// How much to read at once.
    chunk: usize,
    /// Whether the writer may hold back bytes of a buffer of its own.
    unflushed: bool,
    /// When to go on, while the meter has it wait.
    pause: Option<Pin<Box<Sleep>>>,
    /// Bytes read so far.
    passed: u64,
}

impl Pipe {
    /// A direction that has passed nothing on yet.
    fn new(direction: Direction) -> Self {
        Self {
            direction,
            state: State::Open,
            rest: Vec::new(),
            written: 0,
            chunk: CHUNK,
            unflushed: false,
            pause: None,
            passed: 0,
        }
    }

    /// Whether the reader has finished and the writer knows.
    fn done(&self) -> bool {
        self.state == State::Done
    }

    /// Passes on what there is, until both sides have to be waited for. Returns why it cannot
    /// go on, if it cannot.
    fn poll<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        meter: &(impl Meter + ?Sized),
    ) -> Option<Failure>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        if self.done() {
            return None;
        }
        let polled = SCRATCH.with(|scratch| match scratch.try_borrow_mut() {
            Ok(mut scratch) => self.poll_with(cx, reader, writer, meter, &mut scratch),
            // Not expected: only a relay within a relay would find the buffer taken.
            Err(_) => self.poll_with(cx, reader, writer, meter, &mut [0; 1024]),
        });
        match polled {
            Poll::Pending | Poll::Ready(Ok(())) => None,
            Poll::Ready(Err(failure)) => Some(failure),
        }
    }

    /// Does the work of [`Pipe::poll`], reading into `scratch`.
    fn poll_with<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        meter: &(impl Meter + ?Sized),
        scratch: &mut [u8],
    ) -> Poll<Result<(), Failure>>
    where
        R: AsyncRead + Unpin + ?Sized,
        W: AsyncWrite + Unpin + ?Sized,
    {
        loop {
            while self.written < self.rest.len() {
                let rest = &self.rest[self.written..];
                self.written += ready!(write(cx, writer, rest)).map_err(Failure::Write)?;
            }
            if !self.rest.is_empty() {
                // Given back rather than kept for the next time.
                self.rest = Vec::new();
                self.written = 0;
            }
            if self.state == State::Closing {
                ready!(Pin::new(&mut *writer).poll_shutdown(cx)).map_err(Failure::Write)?;
                self.state = State::Done;
                return Poll::Ready(Ok(()));
            }
            if let Some(pause) = &mut self.pause {
                if pause.as_mut().poll(cx).is_pending() {
                    return self.flush(cx, writer);
                }
                self.pause = None;
            }
            let most = self
                .chunk
                .min(meter.piece(self.direction))
                .clamp(1, scratch.len());
            let mut buffer = ReadBuf::new(&mut scratch[..most]);
            match Pin::new(&mut *reader).poll_read(cx, &mut buffer) {
                Poll::Pending => return self.flush(cx, writer),
                Poll::Ready(Ok(())) => {}
                // TLS that ends without saying so. Many do that, and it is the end all the same.
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(Failure::Read(error))),
            }
            let read = buffer.filled();
            if read.is_empty() {
                self.state = State::Closing;
                continue;
            }
            self.passed += read.len() as u64;
            self.unflushed = true;
            match meter.count(self.direction, read.len()) {
                Pass::On => {}
                Pass::After(wait) => self.pause = Some(Box::pin(tokio::time::sleep(wait))),
                Pass::Stop => return Poll::Ready(Err(Failure::Stopped)),
            }
            let full = read.len() == most;
            let mut sent = 0;
            while sent < read.len() {
                match write(cx, writer, &read[sent..]) {
                    Poll::Ready(count) => sent += count.map_err(Failure::Write)?,
                    Poll::Pending => {
                        self.rest = read[sent..].to_vec();
                        // Read less at once for a side that is slow to take it.
                        self.chunk = (self.chunk / 2).max(SLOW_CHUNK);
                        return Poll::Pending;
                    }
                }
            }
            if full {
                self.chunk = (self.chunk * 2).min(CHUNK);
            }
        }
    }

    /// Has the writer send what it holds back, as TLS does, before the relay waits.
    fn flush<W>(&mut self, cx: &mut Context<'_>, writer: &mut W) -> Poll<Result<(), Failure>>
    where
        W: AsyncWrite + Unpin + ?Sized,
    {
        if self.unflushed {
            ready!(Pin::new(writer).poll_flush(cx)).map_err(Failure::Write)?;
            self.unflushed = false;
        }
        Poll::Pending
    }
}

/// Writes some of `bytes`. A writer that takes nothing is an error.
fn write<W>(cx: &mut Context<'_>, writer: &mut W, bytes: &[u8]) -> Poll<io::Result<usize>>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    match ready!(Pin::new(writer).poll_write(cx, bytes)) {
        Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
        result => Poll::Ready(result),
    }
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::task::JoinHandle;

    use super::*;

    /// How long any test may take, so that one that hangs fails instead.
    const LIMIT: Duration = Duration::from_secs(10);

    /// Starts a relay between two connections whose buffers hold `size` bytes, and returns the
    /// far ends of the client and of the upstream.
    fn start<M: Meter + 'static>(
        size: usize,
        idle: Duration,
        meter: std::sync::Arc<M>,
    ) -> (DuplexStream, DuplexStream, JoinHandle<End>) {
        let (client, mut near) = duplex(size);
        let (upstream, mut far) = duplex(size);
        let task = tokio::spawn(async move { relay(&mut near, &mut far, idle, &*meter).await });
        (client, upstream, task)
    }

    /// A meter that only counts.
    fn counted() -> std::sync::Arc<Counted> {
        std::sync::Arc::default()
    }

    /// Bytes that tell where they are.
    fn pattern(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i % 251) as u8).collect()
    }

    /// Both ways pass more than the buffers hold at the same time, whole and in order, and are
    /// counted; the relay ends when both sides have finished.
    #[tokio::test]
    async fn passes_bytes_both_ways() {
        let counted = counted();
        let (client, upstream, task) = start(1000, LIMIT, counted.clone());
        let exchange = |stream: DuplexStream, sent: Vec<u8>, expected: Vec<u8>| async move {
            let (mut reader, mut writer) = tokio::io::split(stream);
            let write = async {
                writer.write_all(&sent).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let mut got = Vec::new();
            let (_, read) = tokio::join!(write, reader.read_to_end(&mut got));
            read.unwrap();
            assert!(got == expected, "{} of {} bytes", got.len(), expected.len());
        };
        let (up, down) = (pattern(300_000), pattern(200_001));
        let both = async {
            tokio::join!(
                exchange(client, up.clone(), down.clone()),
                exchange(upstream, down.clone(), up.clone())
            );
            task.await.unwrap()
        };
        let end = tokio::time::timeout(LIMIT, both).await.unwrap();
        assert!(matches!(end, End::Finished), "{end:?}");
        assert_eq!((counted.up(), counted.down()), (300_000, 200_001));
    }

    /// A side that has finished sending still gets what the other one sends.
    #[tokio::test]
    async fn goes_on_after_one_side_finished() {
        let (mut client, mut upstream, task) = start(64, LIMIT, counted());
        client.write_all(b"question").await.unwrap();
        client.shutdown().await.unwrap();
        let mut question = Vec::new();
        upstream.read_to_end(&mut question).await.unwrap();
        assert_eq!(question, b"question");
        upstream.write_all(b"answer").await.unwrap();
        drop(upstream);
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert_eq!(answer, b"answer");
        assert!(matches!(task.await.unwrap(), End::Finished));
    }

    /// Silence of both sides ends the relay, bytes from either one put that off, and once one
    /// side has finished, a minute of it is enough.
    #[tokio::test(start_paused = true)]
    async fn ends_when_nothing_comes() {
        let idle = Duration::from_secs(600);
        let start_of_test = Instant::now();
        let (mut client, _upstream, task) = start(64, idle, counted());
        tokio::time::sleep(Duration::from_secs(500)).await;
        client.write_all(b"x").await.unwrap();
        assert!(matches!(task.await.unwrap(), End::Idle));
        assert_eq!(start_of_test.elapsed().as_secs(), 1100);

        let half = Instant::now();
        let (mut client, _upstream, task) = start(64, idle, counted());
        client.shutdown().await.unwrap();
        assert!(matches!(task.await.unwrap(), End::Idle));
        assert_eq!(half.elapsed().as_secs(), 60);
    }

    /// A meter that lets a number of bytes pass, with a pause after every piece.
    struct Strict {
        /// What is left.
        left: AtomicU64,
        /// How long to wait after each piece.
        pause: Duration,
    }

    impl Meter for Strict {
        /// Counts down, and stops once nothing is left.
        fn count(&self, _: Direction, bytes: usize) -> Pass {
            let bytes = bytes as u64;
            let left = self.left.load(Ordering::Relaxed);
            self.left
                .store(left.saturating_sub(bytes), Ordering::Relaxed);
            if left <= bytes {
                Pass::Stop
            } else {
                Pass::After(self.pause)
            }
        }

        /// Ten bytes at once.
        fn piece(&self, _: Direction) -> usize {
            10
        }
    }

    /// A meter slows a relay down and ends it.
    #[tokio::test(start_paused = true)]
    async fn follows_the_meter() {
        let meter = std::sync::Arc::new(Strict {
            left: AtomicU64::new(41),
            pause: Duration::from_secs(1),
        });
        let started = Instant::now();
        let (mut client, mut upstream, task) = start(1000, LIMIT, meter);
        client.write_all(&[1; 100]).await.unwrap();
        let mut got = Vec::new();
        upstream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), 40);
        assert_eq!(started.elapsed().as_secs(), 4);
        assert!(matches!(task.await.unwrap(), End::Stopped));
    }

    /// A connection that takes everything, and is reset once it knows that nothing more comes.
    #[derive(Default)]
    struct Reset {
        /// Whether it knows.
        told: bool,
        /// Who waits for something to read.
        reader: Option<Waker>,
        /// Whether it only ends without saying so instead, as TLS may.
        only_ends: bool,
    }

    impl AsyncRead for Reset {
        /// Fails as soon as the other side has finished.
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.told {
                let error = if self.only_ends {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::ConnectionReset
                };
                return Poll::Ready(Err(error.into()));
            }
            self.reader = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for Reset {
        /// Takes everything.
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        /// Has nothing to flush.
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        /// Takes note.
        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.told = true;
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
            Poll::Ready(Ok(()))
        }
    }

    /// A connection that breaks is told apart by its side.
    #[tokio::test]
    async fn tells_which_side_failed() {
        let broken = || Reset {
            told: true,
            ..Reset::default()
        };
        let counted = Counted::default();
        let (mut open, _far) = duplex(16);
        let end = relay(&mut broken(), &mut open, LIMIT, &counted).await;
        assert!(matches!(end, End::Client(_)), "{end:?}");
        let end = relay(&mut open, &mut broken(), LIMIT, &counted).await;
        assert!(matches!(end, End::Upstream(_)), "{end:?}");
        // The answer to a client that has finished may be cut short.
        let mut finished = duplex(16).0;
        let end = relay(&mut finished, &mut Reset::default(), LIMIT, &counted).await;
        assert!(matches!(end, End::Upstream(_)), "{end:?}");
    }

    /// A connection that is gone after it had finished, or a client that is once it has
    /// everything, has not failed.
    #[tokio::test]
    async fn takes_it_when_sides_are_gone_that_were_done() {
        let counted = Counted::default();
        let mut finished = duplex(16).0;
        let end = relay(&mut Reset::default(), &mut finished, LIMIT, &counted).await;
        assert!(matches!(end, End::Finished), "{end:?}");
        let (mut near, mut far) = duplex(16);
        let mut ending = Reset {
            told: true,
            only_ends: true,
            ..Reset::default()
        };
        let answer = async {
            // Only after the client has ended.
            tokio::task::yield_now().await;
            far.write_all(b"the answer").await.unwrap();
            far.shutdown().await.unwrap();
        };
        let relaying = relay(&mut ending, &mut near, LIMIT, &counted);
        let (end, ()) = tokio::join!(relaying, answer);
        assert!(matches!(end, End::Finished), "{end:?}");
        assert_eq!(counted.down(), 10);

        for client_leaves in [true, false] {
            let (client, upstream, task) = start(16, LIMIT, self::counted());
            let (gone, mut stays) = if client_leaves {
                (client, upstream)
            } else {
                (upstream, client)
            };
            drop(gone);
            // There is nobody who would take it.
            let _ = stays.write_all(&[0; 1000]).await;
            let end = tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
            assert!(matches!(end, End::Finished), "{end:?}");
        }
    }

    /// A relay without traffic holds no buffer, and one whose reader is slow keeps little.
    #[tokio::test]
    async fn keeps_little_for_slow_sides() {
        let mut pipe = Pipe::new(Direction::Up);
        let (mut near, mut reader) = duplex(1024 * 1024);
        let (mut writer, _slow) = duplex(16);
        near.write_all(&vec![7; 512 * 1024]).await.unwrap();
        let counted = Counted::default();
        for _ in 0..4 {
            poll_fn(|cx| {
                assert!(
                    pipe.poll(cx, &mut reader, &mut writer, &counted).is_none(),
                    "the pipe failed"
                );
                Poll::Ready(())
            })
            .await;
        }
        assert!(pipe.rest.len() < CHUNK);
        assert_eq!(pipe.chunk, CHUNK / 2);
        assert_eq!(Pipe::new(Direction::Down).rest.capacity(), 0);
    }
}
