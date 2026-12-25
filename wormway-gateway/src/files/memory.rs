//! What of the files is in the memory of the system, so that a thread that serves connections can
//! have it without waiting for the disk. Only Linux tells, and not for every file system: network
//! file systems do not, for one.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};

pub(super) use self::system::{at_hand, open, read};

/// Nobody has asked yet.
const UNKNOWN: u8 = 0;
/// It does.
const TELLS: u8 = 1;
/// It does not, for one file at least.
const SILENT: u8 = 2;

/// Whether the system tells what of the files under a root is in memory. It is found out with the
/// first of them, on the blocking pool: opening one on a network file system may take long.
pub(super) struct Knowledge(AtomicU8);

impl Knowledge {
    /// Nothing is known.
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(UNKNOWN))
    }

    /// Whether to ask for what is in memory first.
    pub(super) fn tells(&self) -> bool {
        self.0.load(Ordering::Relaxed) == TELLS
    }

    /// Asks about `file`, which was opened at `path` just now, unless that is known.
    pub(super) fn learn(&self, path: &Path, file: &File) {
        if self.0.load(Ordering::Relaxed) == UNKNOWN
            && let Some(tells) = system::tells(path, file)
        {
            self.settle(if tells { TELLS } else { SILENT });
        }
    }

    /// Takes note of `error`, which asking for what is in memory has led to: if the system does not
    /// tell about one file, nobody asks about any of them again.
    pub(super) fn note(&self, error: &io::Error) {
        if error.kind() == io::ErrorKind::Unsupported {
            self.settle(SILENT);
        }
    }

    /// Takes note of `state`. Silence is for good.
    fn settle(&self, state: u8) {
        self.0.fetch_max(state, Ordering::Relaxed);
    }
}

/// Linux: lookups that only go through the names in memory, and reads that do not wait.
#[cfg(target_os = "linux")]
mod system {
    use std::io::{ErrorKind, IoSliceMut};

    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    use rustix::io::{Errno, ReadWriteFlags, preadv2};

    use super::*;

    /// How much the system reads ahead at least, unless told otherwise: what is between two bytes in
    /// memory that are this far apart most likely is there as well.
    const WINDOW: u64 = 128 * 1024;

    /// Opens the file or directory at `path` if every name of it is in memory, and fails otherwise.
    /// Does not wait for the other end of a FIFO either.
    pub(in super::super) fn open(path: &Path) -> io::Result<File> {
        let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        Ok(openat2(CWD, path, flags, Mode::empty(), ResolveFlags::CACHED)?.into())
    }

    /// Reads bytes of `file` from byte `first` on into `buffer`, as many as are in memory, and
    /// returns how many. Fails if that are none, and returns 0 at the end of the file.
    fn read_some(file: &File, buffer: &mut [u8], first: u64) -> Result<usize, Errno> {
        loop {
            let buffers = &mut [IoSliceMut::new(buffer)];
            match preadv2(file, buffers, first, ReadWriteFlags::NOWAIT) {
                Err(Errno::INTR) => {}
                read => return read,
            }
        }
    }

    /// Fills `buffer` with the bytes of `file` from byte `first` on if they are in memory, and fails
    /// otherwise.
    pub(in super::super) fn read(
        file: &File,
        mut first: u64,
        mut buffer: &mut [u8],
    ) -> io::Result<()> {
        while !buffer.is_empty() {
            let read = read_some(file, buffer, first)?;
            if read == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            first += read as u64;
            buffer = &mut buffer[read..];
        }
        Ok(())
    }

    /// Returns how many of the `most` bytes of `file` from byte `first` on are in memory, as far as a
    /// look at some of them tells.
    pub(in super::super) fn at_hand(file: &File, first: u64, most: u64) -> u64 {
        let there = |at| matches!(read_some(file, &mut [0], at), Ok(1));
        let end = first.saturating_add(most);
        let mut known = first;
        if most == 0 || !there(first) {
            return 0;
        }
        while known < end {
            let next = (known - known % WINDOW).saturating_add(WINDOW).min(end);
            // The last byte of a window comes last when the system reads ahead.
            if !there(next - 1) {
                break;
            }
            known = next;
        }
        known - first
    }

    /// Whether the system tells what of `file` is in memory, which was opened at `path` just now, or
    /// `None` if that remains to be seen.
    pub(super) fn tells(path: &Path, file: &File) -> Option<bool> {
        let opened = open(path).map(drop);
        let read = read_some(file, &mut [0], 0).map(drop);
        match (opened, read) {
            (Ok(()), Ok(()) | Err(Errno::AGAIN)) => Some(true),
            (Err(error), _) if error.kind() == ErrorKind::WouldBlock => None,
            _ => Some(false),
        }
    }
}

/// Other systems do not tell: files are looked up and read on the blocking pool. Those that go out
/// without passing through the memory of Wormway are not looked at before, as with Nginx.
#[cfg(not(target_os = "linux"))]
mod system {
    use super::*;

    /// Fails: nobody tells whether that has to wait.
    pub(in super::super) fn open(_: &Path) -> io::Result<File> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Fails: nobody tells whether that has to wait.
    pub(in super::super) fn read(_: &File, _: u64, _: &mut [u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Takes all `most` bytes for being in memory.
    pub(in super::super) fn at_hand(_: &File, _: u64, most: u64) -> u64 {
        most
    }

    /// The system does not tell.
    pub(super) fn tells(_: &Path, _: &File) -> Option<bool> {
        Some(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// It takes an answer to ask for what is in memory, and one file without an answer to stop that
    /// for good.
    #[test]
    fn stops_asking_for_good() {
        let knowledge = Knowledge::new();
        assert!(!knowledge.tells());
        knowledge.settle(TELLS);
        assert!(knowledge.tells());
        knowledge.note(&io::ErrorKind::WouldBlock.into());
        knowledge.note(&io::ErrorKind::NotFound.into());
        assert!(knowledge.tells());
        knowledge.note(&io::ErrorKind::Unsupported.into());
        assert!(!knowledge.tells());
        knowledge.settle(TELLS);
        assert!(!knowledge.tells());
    }

    /// What was just written is in memory, and what was dropped from there is not, but for file
    /// systems that do not tell.
    #[cfg(target_os = "linux")]
    #[test]
    fn tells_what_is_in_memory() {
        use rustix::fs::{Advice, fadvise};

        const LENGTH: u64 = 1024 * 1024 + 7;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let content: Vec<u8> = (0..LENGTH).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();
        let file = File::open(&path).unwrap();
        let knowledge = Knowledge::new();
        knowledge.learn(&path, &file);
        if !knowledge.tells() {
            eprintln!("skipped: the file system does not tell");
            return;
        }

        let opened = open(&path).unwrap();
        assert_eq!(opened.metadata().unwrap().len(), LENGTH);
        assert!(open(dir.path()).unwrap().metadata().unwrap().is_dir());
        let missing = open(&dir.path().join("missing")).expect_err("there is none");
        assert!(matches!(
            missing.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
        ));

        let mut read_back = vec![0; 100_000];
        read(&file, 3, &mut read_back).unwrap();
        assert!(read_back == content[3..100_003]);
        let error = read(&file, LENGTH - 5, &mut read_back).expect_err("there is less");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(at_hand(&file, 0, LENGTH), LENGTH);
        assert_eq!(at_hand(&file, 100, 5000), 5000);
        assert_eq!(at_hand(&file, LENGTH - 1, 1), 1);
        assert_eq!(at_hand(&file, 0, LENGTH + 1), 1024 * 1024);
        assert_eq!(at_hand(&file, LENGTH, 10), 0);

        file.sync_all().unwrap();
        fadvise(&file, 0, None, Advice::DontNeed).unwrap();
        if at_hand(&file, 0, LENGTH) > 0 {
            eprintln!("skipped: the system keeps the file in memory");
            return;
        }
        let error = read(&file, 0, &mut read_back).expect_err("it is not there");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}
