//! A connection that speaks WebSocket, as the bytes that go over it.
//!
//! What comes in is received right into the room of whoever reads, and taken out of its frames
//! there. Servers send what is written as it is, with a header in front, and clients mix it in
//! room that their thread has for that. So a stream holds on to bytes only where the other side
//! does not take them yet, and connections without traffic hold nothing.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::mem;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::frames::{Header, Kind, MAX_HEADER, Mask, Problem, mix};
use super::handshake::{Expected, Target};
use crate::random;
use crate::wire::{broken, cut, send};

/// The most bytes that a client puts into one frame.
const MAX_MIXED: usize = 64 * 1024;
/// The most pieces that are sent at once, the header of the frame included.
const MAX_PIECES: usize = 8;
/// What a side says that has sent everything: that all went well.
const GOODBYE: [u8; 2] = 1000_u16.to_be_bytes();
/// The longest header of an answer.
const MAX_HEAD: usize = 16 * 1024;
/// How much of an answer is received at once. Most fit.
const LOOK: usize = 1024;

thread_local! {
    /// What the clients of this thread mix.
    static MIXED: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// A connection over `S` that speaks WebSocket: what is written goes out in frames, and what is
/// read came in some.
pub struct Stream<S> {
    /// The connection.
    inner: S,
    /// What a client has to do before it can speak.
    opening: Option<Box<Opening>>,
    /// Takes what comes in out of its frames.
    reader: Reader,
    /// Puts what goes out into some.
    writer: Writer,
}

impl<S> Stream<S> {
    /// Speaks as the server over `inner`, from which `received` came already.
    pub(super) fn of_client(inner: S, received: Vec<u8>) -> Self {
        Self {
            inner,
            opening: None,
            reader: Reader::new(true, received.into()),
            writer: Writer::new(false),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Stream<S> {
    /// Asks the server at the other side of `inner` for `target`, and returns once both of them
    /// speak WebSocket. If some bytes may go with the request, that waits for them, and this
    /// returns at once: whether the server agrees shows when something is to be read, or when more
    /// is written.
    pub async fn connect(inner: S, target: &Target) -> io::Result<Self> {
        let mut stream = Self {
            inner,
            opening: Some(Box::new(Opening::new(target.clone()))),
            reader: Reader::new(false, Bytes::new()),
            writer: Writer::new(true),
        };
        if target.early_data == 0 {
            poll_fn(|cx| {
                if let Some(opening) = &mut stream.opening {
                    opening.ask(&[]);
                }
                stream.poll_open(cx)
            })
            .await?;
        }
        Ok(stream)
    }

    /// Goes on with what a client has to do until it can speak, once it has asked.
    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(opening) = &mut self.opening {
            ready!(opening.poll_send(cx, &mut self.inner))?;
            self.reader.received = ready!(opening.poll_answer(cx, &mut self.inner))?;
            self.opening = None;
        }
        Poll::Ready(Ok(()))
    }

    /// Writes some of `bytes`, and returns how many.
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let length = bytes.iter().map(|bytes| bytes.len()).sum();
        if length == 0 {
            return Poll::Ready(Ok(0));
        }
        if let Some(opening) = &mut self.opening {
            let taken = opening.ask(bytes);
            // What does not leave right away does so later on.
            if let Poll::Ready(sent) = opening.poll_send(cx, &mut self.inner) {
                sent?;
            }
            if taken > 0 {
                return Poll::Ready(Ok(taken));
            }
        }
        ready!(self.poll_open(cx))?;
        self.writer.poll_write(cx, &mut self.inner, bytes, length)
    }
}

/// What a client does before it can speak.
struct Opening {
    /// What it asks for.
    target: Target,
    /// Its request, if it has asked.
    request: Vec<u8>,
    /// How much of that has left.
    sent: usize,
    /// Whether all of it has, for good.
    flushed: bool,
    /// What the answer has to show, if it has asked.
    expected: Option<Expected>,
    /// The answer so far.
    answer: Vec<u8>,
    /// Whoever wants to read, although nobody has asked for anything.
    waiting: Option<Waker>,
}

impl Opening {
    /// A client that is going to ask for `target`.
    fn new(target: Target) -> Self {
        Self {
            target,
            request: Vec::new(),
            sent: 0,
            flushed: false,
            expected: None,
            answer: Vec::new(),
            waiting: None,
        }
    }

    /// Makes the request, unless there is one, with the first of `bytes`. Returns how many of them
    /// go with it.
    fn ask(&mut self, bytes: &[IoSlice<'_>]) -> usize {
        if self.expected.is_some() {
            return 0;
        }
        let mut early = Vec::new();
        for bytes in bytes {
            let room = self.target.early_data - early.len();
            early.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
        let (request, expected) = self.target.ask(&early);
        self.request = request;
        self.expected = Some(expected);
        if let Some(reader) = self.waiting.take() {
            reader.wake();
        }
        early.len()
    }

    /// Sends the request over `inner`.
    fn poll_send<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.sent < self.request.len() {
            self.sent += ready!(send(cx, inner, &self.request[self.sent..]))?;
        }
        if !self.flushed {
            ready!(Pin::new(inner).poll_flush(cx))?;
            self.flushed = true;
        }
        Poll::Ready(Ok(()))
    }

    /// Receives the answer from `inner`, and returns what came behind it if the server agrees.
    fn poll_answer<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<Bytes>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            let mut room = [0; LOOK];
            let mut more = ReadBuf::new(&mut room);
            ready!(Pin::new(&mut *inner).poll_read(cx, &mut more))?;
            if more.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            // The end of the header may be cut in two.
            let start = self.answer.len().saturating_sub(3);
            self.answer.extend_from_slice(more.filled());
            let mut ends = self.answer[start..].windows(4);
            if let Some(end) = ends.position(|end| end == b"\r\n\r\n") {
                let (head, rest) = self.answer.split_at(start + end + 4);
                let problem = match &self.expected {
                    Some(expected) => expected.problem(&head[..start + end]),
                    None => None,
                };
                let rest = Bytes::copy_from_slice(rest);
                return Poll::Ready(problem.map_or(Ok(rest), |problem| Err(broken(problem))));
            }
            if self.answer.len() > MAX_HEAD {
                let problem = "the server answered with too long a header";
                return Poll::Ready(Err(broken(problem)));
            }
        }
    }
}

/// Takes what the other side sends out of its frames.
struct Reader {
    /// Whether it has to be mixed with a mask, as what clients send has to be.
    is_mixed: bool,
    /// What came before anybody could read it.
    received: Bytes,
    /// The start of a header.
    header: [u8; MAX_HEADER],
    /// How much of it there is.
    known: usize,
    /// What the frame is for that is being read.
    kind: Kind,
    /// How much of it is still to come.
    left: u64,
    /// What that is mixed with.
    mask: Mask,
    /// What a ping has said so far.
    ping: Vec<u8>,
    /// The last ping that wants an answer.
    pinged: Option<Vec<u8>>,
    /// Whether the other side has said that nothing more comes.
    closed: bool,
}

impl Reader {
    /// Reads from a side that sends what `is_mixed`, or not, of which `received` came already.
    fn new(is_mixed: bool, received: Bytes) -> Self {
        Self {
            is_mixed,
            received,
            header: [0; MAX_HEADER],
            known: 0,
            kind: Kind::Data,
            left: 0,
            mask: [0; 4],
            ping: Vec::new(),
            pinged: None,
            closed: false,
        }
    }

    /// Receives frames from `inner` into `buffer` until there is something in them for whoever
    /// reads, which is all that is left there then.
    fn poll_read<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>
    where
        S: AsyncRead + Unpin,
    {
        let before = buffer.filled().len();
        while !self.closed && buffer.remaining() > 0 {
            if self.received.is_empty() {
                ready!(Pin::new(&mut *inner).poll_read(cx, buffer))?;
            } else {
                let length = self.received.len().min(buffer.remaining());
                buffer.put_slice(&self.received[..length]);
                self.received.advance(length);
            }
            let frames = &mut buffer.filled_mut()[before..];
            if frames.is_empty() {
                let says_so = self.left > 0 && self.kind == Kind::Close;
                let is_whole = self.known == 0 && self.left == 0;
                return Poll::Ready((is_whole || says_so).then_some(()).ok_or_else(cut));
            }
            let taken = self.unpack(frames);
            buffer.set_filled(before + taken.unwrap_or_default());
            if taken.map_err(broken)? > 0 {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Takes everything out of its frames that is in `bytes`, which go on where the last ones have
    /// ended, and moves it to the front. Returns how much that is.
    fn unpack(&mut self, bytes: &mut [u8]) -> Result<usize, Problem> {
        let (mut from, mut to) = (0, 0);
        while from < bytes.len() && !self.closed {
            if self.left == 0 {
                from += self.start(&bytes[from..])?;
                continue;
            }
            let left = usize::try_from(self.left).unwrap_or(usize::MAX);
            let end = bytes.len().min(from.saturating_add(left));
            let piece = &mut bytes[from..end];
            self.left -= piece.len() as u64;
            if self.is_mixed {
                self.mask = mix(piece, self.mask);
            }
            match self.kind {
                Kind::Data => {
                    if from != to {
                        bytes.copy_within(from..end, to);
                    }
                    to += end - from;
                }
                Kind::Ping => self.ping.extend_from_slice(piece),
                // Why it ends is nothing that anybody could do something about.
                Kind::Pong | Kind::Close => {}
            }
            from = end;
            self.finish();
        }
        Ok(to)
    }

    /// Does what a frame about the connection asks for, once all of it is there.
    fn finish(&mut self) {
        if self.left > 0 {
            return;
        }
        match self.kind {
            Kind::Ping => self.pinged = Some(mem::take(&mut self.ping)),
            Kind::Close => self.closed = true,
            Kind::Data | Kind::Pong => {}
        }
    }

    /// Adds the first of `bytes` to the header of the next frame, which starts once it is whole.
    /// Returns how many that were.
    fn start(&mut self, bytes: &[u8]) -> Result<usize, Problem> {
        let mut taken = 0;
        // How long it is shows after the first two bytes.
        while self.known < Header::wants(&self.header[..self.known]) {
            let Some(byte) = bytes.get(taken) else {
                return Ok(taken);
            };
            self.header[self.known] = *byte;
            self.known += 1;
            taken += 1;
        }
        let header = Header::read(&self.header[..self.known])?;
        if header.mask.is_some() != self.is_mixed {
            return Err(Problem::Mask);
        }
        self.known = 0;
        self.kind = header.kind;
        self.left = header.length;
        self.mask = header.mask.unwrap_or_default();
        self.finish();
        Ok(taken)
    }
}

/// Puts what goes to the other side into frames.
struct Writer {
    /// Whether that is mixed with masks, as what clients send has to be.
    mixes: bool,
    /// The header of the frame that is on its way, if what it holds goes as it is.
    header: [u8; MAX_HEADER],
    /// Where the part of it starts that has not left, and where it ends.
    unsent: (usize, usize),
    /// How much of what the frame holds is still to be written.
    left: usize,
    /// Whole frames that the other side has not taken yet, from `sent` on.
    frames: Vec<u8>,
    /// How much of those is gone.
    sent: usize,
    /// A ping to answer as soon as no frame is on its way.
    pinged: Option<Vec<u8>>,
    /// Whether an answer to one may still be somewhere on its way out.
    answers: bool,
    /// Whether it has said that nothing more comes.
    closed: bool,
}

impl Writer {
    /// Sends what it `mixes`, or not.
    fn new(mixes: bool) -> Self {
        Self {
            mixes,
            header: [0; MAX_HEADER],
            unsent: (0, 0),
            left: 0,
            frames: Vec::new(),
            sent: 0,
            pinged: None,
            answers: false,
            closed: false,
        }
    }

    /// Sends the frames that wait over `inner`, and the answer to a ping behind them. No frame may
    /// be on its way.
    fn poll_frames<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        loop {
            while self.sent < self.frames.len() {
                self.sent += ready!(send(cx, inner, &self.frames[self.sent..]))?;
            }
            if self.sent > 0 {
                self.frames = Vec::new();
                self.sent = 0;
            }
            // Only once the others are gone: answers would pile up for a side that takes none.
            let Some(ping) = self.pinged.take() else {
                return Poll::Ready(Ok(()));
            };
            self.add(Kind::Pong, &ping);
        }
    }

    /// Adds a frame with `bytes` to those that wait.
    fn add(&mut self, kind: Kind, bytes: &[u8]) {
        pack(kind, &[IoSlice::new(bytes)], self.mixes, &mut self.frames);
    }

    /// Has everything leave over `inner` that can. The rest of a frame that is on its way comes
    /// from whoever writes.
    fn poll_flush<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        if self.left == 0 {
            ready!(self.poll_frames(cx, inner))?;
        }
        Pin::new(inner).poll_flush(cx)
    }

    /// Answers a ping over `inner`, `pinged` if there is a new one, unless something is in the way.
    /// If that does not work, whoever writes gets to know.
    fn answer<S>(&mut self, cx: &mut Context<'_>, inner: &mut S, pinged: Option<Vec<u8>>)
    where
        S: AsyncWrite + Unpin,
    {
        if self.closed {
            return;
        }
        if pinged.is_some() {
            self.pinged = pinged;
            self.answers = true;
        }
        if self.answers && self.left == 0 {
            self.answers = self.poll_flush(cx, inner).is_pending();
        }
    }

    /// Has a frame go out behind the others that says that nothing more comes, unless the other
    /// side waits for the rest of one.
    fn close(&mut self) {
        if !self.closed && self.left == 0 {
            self.closed = true;
            self.pinged = None;
            self.add(Kind::Close, &GOODBYE);
        }
    }

    /// Sends some of `bytes` over `inner`, which are `length` altogether, and returns how many.
    fn poll_write<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        bytes: &[IoSlice<'_>],
        length: usize,
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin,
    {
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.left == 0 {
            ready!(self.poll_frames(cx, inner))?;
        }
        if self.mixes {
            return Poll::Ready(MIXED.with(|room| match room.try_borrow_mut() {
                Ok(mut room) => self.mix_and_send(cx, inner, bytes, &mut room),
                // One of these within another one.
                Err(_) => self.mix_and_send(cx, inner, bytes, &mut Vec::new()),
            }));
        }
        if self.left == 0 {
            let header = Header {
                kind: Kind::Data,
                length: length as u64,
                mask: None,
            };
            self.unsent = (0, header.write(&mut self.header));
            self.left = length;
        }
        self.poll_plain(cx, inner, bytes)
    }

    /// Sends some of `bytes` over `inner`, mixed in `room`, and returns how many. What the other
    /// side does not take is left for the next time.
    fn mix_and_send<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        bytes: &[IoSlice<'_>],
        room: &mut Vec<u8>,
    ) -> io::Result<usize>
    where
        S: AsyncWrite + Unpin,
    {
        room.clear();
        let length = pack(Kind::Data, bytes, true, room);
        let mut sent = 0;
        while sent < room.len() {
            match send(cx, inner, &room[sent..]) {
                Poll::Ready(count) => sent += count?,
                Poll::Pending => {
                    self.frames = room[sent..].to_vec();
                    break;
                }
            }
        }
        Ok(length)
    }

    /// Sends some of `bytes` over `inner` as they are, behind what is left of the header of their
    /// frame, and returns how many.
    fn poll_plain<S>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncWrite + Unpin,
    {
        loop {
            let (start, end) = self.unsent;
            let mut pieces = [IoSlice::new(&[]); MAX_PIECES];
            pieces[0] = IoSlice::new(&self.header[start..end]);
            // Somebody may have come with more than what the frame is for.
            let mut room = self.left;
            for (piece, bytes) in pieces[1..].iter_mut().zip(bytes) {
                *piece = IoSlice::new(&bytes[..bytes.len().min(room)]);
                room -= piece.len();
            }
            let first = usize::from(start == end);
            let sending = Pin::new(&mut *inner).poll_write_vectored(cx, &pieces[first..]);
            let sent = ready!(sending)?;
            if sent == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            let of_header = sent.min(end - start);
            self.unsent.0 += of_header;
            if sent > of_header {
                self.left -= sent - of_header;
                return Poll::Ready(Ok(sent - of_header));
            }
        }
    }
}

/// Adds a frame to `frames` with as much of `bytes` as one may hold, mixed if it `mixes`, and
/// returns how much that is.
fn pack(kind: Kind, bytes: &[IoSlice<'_>], mixes: bool, frames: &mut Vec<u8>) -> usize {
    let length = bytes.iter().map(|bytes| bytes.len()).sum();
    let length = MAX_MIXED.min(length);
    let mask = mixes.then(|| {
        let mut mask = [0; 4];
        // It hides nothing. It only keeps websites from choosing what others see.
        let _ = random::fill(&mut mask);
        mask
    });
    let header = Header {
        kind,
        length: length as u64,
        mask,
    };
    let mut room = [0; MAX_HEADER];
    let end = header.write(&mut room);
    frames.extend_from_slice(&room[..end]);
    let start = frames.len();
    for bytes in bytes {
        let left = length - (frames.len() - start);
        frames.extend_from_slice(&bytes[..bytes.len().min(left)]);
    }
    if let Some(mask) = mask {
        mix(&mut frames[start..], mask);
    }
    length
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Stream<S> {
    /// Reads what the other side has sent. It ends when that side says so, or hangs up.
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(opening) = &mut this.opening
            && opening.expected.is_none()
        {
            // Nothing comes before somebody has written something to go with the request.
            opening.waiting = Some(cx.waker().clone());
            return Poll::Pending;
        }
        ready!(this.poll_open(cx))?;
        let read = this.reader.poll_read(cx, &mut this.inner, buffer);
        let pinged = this.reader.pinged.take();
        this.writer.answer(cx, &mut this.inner, pinged);
        read
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Stream<S> {
    /// Sends `bytes` in a frame.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send(cx, &[IoSlice::new(bytes)])
    }

    /// Sends several pieces in one frame.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_send(cx, bytes)
    }

    /// They cost less that way than one after another.
    fn is_write_vectored(&self) -> bool {
        true
    }

    /// Has everything leave that was written, the request of a client included.
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(opening) = &mut this.opening {
            opening.ask(&[]);
            return opening.poll_send(cx, &mut this.inner);
        }
        this.writer.poll_flush(cx, &mut this.inner)
    }

    /// Says that nothing more comes. The other side may still send, and a client that hung up would
    /// not hear it: servers hang up first.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let opening = this.opening.as_ref();
        if opening.is_none_or(|opening| opening.expected.is_some()) {
            ready!(this.poll_open(cx))?;
            this.writer.close();
            ready!(this.writer.poll_flush(cx, &mut this.inner))?;
            if this.writer.mixes && !this.reader.closed {
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
