//! Random bytes for salts and the numbers of sessions.

use std::cell::RefCell;

use aws_lc_rs::error::Unspecified;

/// How many bytes are made at once. Making a few takes as long as making many.
const POOL: usize = 1024;

/// Random bytes that nobody has taken yet.
struct Pool {
    /// The bytes.
    bytes: [u8; POOL],
    /// How many are left, at the end.
    left: usize,
}

thread_local! {
    /// The random bytes of this thread.
    static RANDOM: RefCell<Pool> = const {
        RefCell::new(Pool {
            bytes: [0; POOL],
            left: 0,
        })
    };
}

/// Fills `bytes`, which are not many, with random ones.
pub(crate) fn fill(bytes: &mut [u8]) -> Result<(), Unspecified> {
    RANDOM.with_borrow_mut(|pool| {
        if pool.left < bytes.len() {
            aws_lc_rs::rand::fill(&mut pool.bytes)?;
            pool.left = POOL;
        }
        let rest = &mut pool.bytes[POOL - pool.left..];
        let taken = rest.get_mut(..bytes.len()).ok_or(Unspecified)?;
        bytes.copy_from_slice(taken);
        // Nothing is given away twice, not even to someone who reads the memory.
        taken.fill(0);
        pool.left -= bytes.len();
        Ok(())
    })
}

/// Returns a number from 1 to `most`, or 0 if that is 0.
pub(crate) fn up_to(most: usize) -> usize {
    let mut random = [0; 4];
    // Without random numbers there are no keys either, which is noticed elsewhere.
    let _ = fill(&mut random);
    match most {
        0 => 0,
        most => 1 + u32::from_ne_bytes(random) as usize % most,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// No two pieces are the same, across the times that more are made as well.
    #[test]
    fn makes_different_bytes() {
        let mut seen = HashSet::new();
        for length in [16, 32, 8].into_iter().cycle().take(1000) {
            let mut bytes = [0; 32];
            fill(&mut bytes[..length]).unwrap();
            assert!(seen.insert(bytes));
        }
        assert!(fill(&mut [0; POOL + 1]).is_err());
        fill(&mut [0; POOL]).unwrap();
    }

    /// Numbers are in their range, and reach both ends of it.
    #[test]
    fn makes_numbers_in_a_range() {
        let numbers: HashSet<_> = (0..1000).map(|_| up_to(5)).collect();
        assert_eq!(numbers, (1..=5).collect());
        assert_eq!((up_to(0), up_to(1)), (0, 1));
    }
}
