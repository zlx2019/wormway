//! QR codes (ISO/IEC 18004), for a phone to read a link from a screen. Only what that takes: bytes,
//! with the lowest error correction, since nothing covers a part of a screen and larger modules
//! are easier to read.

use wormway_runtime::QrCode;

/// How many light modules readers need around a code.
const QUIET: usize = 4;
/// How many versions of codes there are, each 4 modules larger than the one before.
const VERSIONS: usize = 40;
/// How many codewords correct errors in each block of a version.
const CORRECTION: [usize; VERSIONS] = [
    7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30,
    26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
];
/// How many blocks the codewords of a version are in.
const BLOCKS: [usize; VERSIONS] = [
    1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14,
    15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
];
/// The mode for bytes, in 4 bits.
const BYTES: usize = 0b0100;
/// What fills the codewords that the text leaves.
const PADDING: [u8; 2] = [0xEC, 0x11];
/// The lowest error correction, as the format of a code tells it.
const LOW: usize = 0b01;

/// Draws `text` as the smallest code that holds it, or returns `None` if it has more than 2953
/// bytes.
pub fn draw(text: &str) -> Option<QrCode> {
    let version = (1..=VERSIONS).find(|version| text.len() <= capacity(*version))?;
    let codewords = correct(&encode(text.as_bytes(), version), version);
    let blank = Grid::new(version);
    let masked = (0..8).map(|mask| {
        let mut grid = blank.clone();
        grid.fill(&codewords, mask);
        grid
    });
    let grid = masked.min_by_key(Grid::penalty)?;
    Some(QrCode {
        size: grid.size + 2 * QUIET,
        path: grid.path(),
    })
}

/// Returns how many codewords a code of `version` has.
fn codewords(version: usize) -> usize {
    let mut modules = (16 * version + 128) * version + 64;
    if version >= 2 {
        let aligned = version / 7 + 2;
        modules -= (25 * aligned - 10) * aligned - 55;
    }
    if version >= 7 {
        modules -= 36;
    }
    modules / 8
}

/// Returns how many of them hold data.
fn data_codewords(version: usize) -> usize {
    codewords(version) - CORRECTION[version - 1] * BLOCKS[version - 1]
}

/// Returns how many bits tell the length of the text.
fn length_bits(version: usize) -> usize {
    if version < 10 { 8 } else { 16 }
}

/// Returns how many bytes of text a code of `version` holds.
fn capacity(version: usize) -> usize {
    (data_codewords(version) * 8 - 4 - length_bits(version)) / 8
}

/// Returns the data of a code of `version` that holds `text`: the mode, the length, the text, and
/// padding.
fn encode(text: &[u8], version: usize) -> Vec<u8> {
    let mut bits = Vec::new();
    let mut push = |value: usize, count: usize| {
        bits.extend((0..count).rev().map(|i| value >> i & 1 == 1));
    };
    push(BYTES, 4);
    push(text.len(), length_bits(version));
    for byte in text {
        push(usize::from(*byte), 8);
    }
    // The four bits that end the text also fill its last byte: the others take whole ones.
    push(0, 4);
    let bytes = bits.chunks(8).map(|bits| {
        let byte = |byte, bit: &bool| byte << 1 | u8::from(*bit);
        bits.iter().fold(0, byte)
    });
    bytes
        .chain(PADDING.into_iter().cycle())
        .take(data_codewords(version))
        .collect()
}

/// Splits `data` into the blocks of `version`, adds what corrects errors in each, and returns all
/// codewords in the order they are drawn: the first of every block, the second of every block, and
/// so on.
fn correct(data: &[u8], version: usize) -> Vec<u8> {
    let (blocks, correction) = (BLOCKS[version - 1], CORRECTION[version - 1]);
    let generator = generator(correction);
    let short = data.len() / blocks;
    let short_blocks = blocks - data.len() % blocks;
    let mut rest = data;
    let mut parts = Vec::with_capacity(blocks);
    for i in 0..blocks {
        let (block, others) = rest.split_at(short + usize::from(i >= short_blocks));
        parts.push((block, remainder(block, &generator)));
        rest = others;
    }
    let data = (0..=short).flat_map(|i| parts.iter().filter_map(move |(block, _)| block.get(i)));
    let extra = (0..correction).flat_map(|i| parts.iter().map(move |(_, extra)| &extra[i]));
    data.chain(extra).copied().collect()
}

/// Multiplies in the field with 256 elements that the codewords are from.
fn multiply(x: u8, y: u8) -> u8 {
    (0..8).rev().fold(0, |product: u8, i| {
        let doubled = (product << 1) ^ ((product >> 7) * 0x1D);
        doubled ^ ((y >> i & 1) * x)
    })
}

/// Returns the polynomial that `degree` codewords for the correction are made with, without the
/// leading 1.
fn generator(degree: usize) -> Vec<u8> {
    let mut polynomial = vec![0; degree];
    polynomial[degree - 1] = 1;
    let mut root = 1;
    for _ in 0..degree {
        for i in 0..degree {
            let next = polynomial.get(i + 1).copied().unwrap_or(0);
            polynomial[i] = multiply(polynomial[i], root) ^ next;
        }
        root = multiply(root, 2);
    }
    polynomial
}

/// Returns what is left of `data` when it is divided by `generator`: the codewords that correct
/// errors in it.
fn remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut left = vec![0; generator.len()];
    for byte in data {
        let factor = byte ^ left[0];
        left.rotate_left(1);
        if let Some(last) = left.last_mut() {
            *last = 0;
        }
        for (left, coefficient) in left.iter_mut().zip(generator) {
            *left ^= multiply(*coefficient, factor);
        }
    }
    left
}

/// The modules of a code.
#[derive(Clone)]
struct Grid {
    /// How many there are in a row, and rows.
    size: usize,
    /// Which are dark, row by row.
    dark: Vec<bool>,
    /// Which belong to the patterns that every code has.
    fixed: Vec<bool>,
}

impl Grid {
    /// Draws the patterns that every code of `version` has.
    fn new(version: usize) -> Self {
        let size = 4 * version + 17;
        let mut grid = Self {
            size,
            dark: vec![false; size * size],
            fixed: vec![false; size * size],
        };
        for i in 0..size {
            grid.fix(6, i, i % 2 == 0);
            grid.fix(i, 6, i % 2 == 0);
        }
        for (x, y) in [(3, 3), (size - 4, 3), (3, size - 4)] {
            grid.fix_square((x, y), 4, |ring| ring != 2 && ring != 4);
        }
        let places = alignment(version, size);
        for (i, x) in places.iter().enumerate() {
            for (j, y) in places.iter().enumerate() {
                let last = places.len() - 1;
                // The other corners have larger ones already.
                if ![(0, 0), (0, last), (last, 0)].contains(&(i, j)) {
                    grid.fix_square((*x, *y), 2, |ring| ring != 1);
                }
            }
        }
        if version >= 7 {
            let bits = version << 12 | checksum(version, 12, 0x1F25);
            for i in 0..18 {
                let (long, short) = (size - 11 + i % 3, i / 3);
                grid.fix(long, short, bits >> i & 1 == 1);
                grid.fix(short, long, bits >> i & 1 == 1);
            }
        }
        // Keeps the place: the mask is not known yet.
        grid.fix_format(0);
        grid
    }

    /// Sets the module at `x` and `y`, which belongs to a pattern.
    fn fix(&mut self, x: usize, y: usize, dark: bool) {
        let at = y * self.size + x;
        self.dark[at] = dark;
        self.fixed[at] = true;
    }

    /// Draws a square around `center` that is `radius` modules away from it at most: `dark` tells
    /// the color of each ring by how far it is.
    fn fix_square(&mut self, center: (usize, usize), radius: usize, dark: fn(usize) -> bool) {
        let span =
            |center: usize| center.saturating_sub(radius)..(center + radius + 1).min(self.size);
        let (columns, rows) = (span(center.0), span(center.1));
        for y in rows {
            for x in columns.clone() {
                let ring = x.abs_diff(center.0).max(y.abs_diff(center.1));
                self.fix(x, y, dark(ring));
            }
        }
    }

    /// Draws the format, which tells the error correction and the `mask`, twice.
    fn fix_format(&mut self, mask: usize) {
        let format = LOW << 3 | mask;
        let bits = (format << 10 | checksum(format, 10, 0x537)) ^ 0x5412;
        let bit = |i: usize| bits >> i & 1 == 1;
        let size = self.size;
        for i in 0..6 {
            self.fix(8, i, bit(i));
        }
        self.fix(8, 7, bit(6));
        self.fix(8, 8, bit(7));
        self.fix(7, 8, bit(8));
        for i in 9..15 {
            self.fix(14 - i, 8, bit(i));
        }
        for i in 0..8 {
            self.fix(size - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.fix(8, size - 15 + i, bit(i));
        }
        self.fix(8, size - 8, true);
    }

    /// Draws `codewords` where no pattern is, in pairs of columns from the right to the left, up
    /// and down in turn, and turns those modules around that `mask` picks.
    fn fill(&mut self, codewords: &[u8], mask: usize) {
        self.fix_format(mask);
        let size = self.size;
        let mut bits = codewords
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |i| byte >> i & 1 == 1));
        // The column of the pattern that counts the rows has no part in it.
        let right = (0..size / 2).map(|pair| size - 1 - 2 * pair);
        let right = right.map(|x| if x <= 6 { x - 1 } else { x });
        for (pair, right) in right.enumerate() {
            for step in 0..size {
                let y = if pair % 2 == 0 { size - 1 - step } else { step };
                for x in [right, right - 1] {
                    let at = y * size + x;
                    if !self.fixed[at] {
                        // A few modules are left over in some versions.
                        self.dark[at] = bits.next().unwrap_or(false) ^ is_masked(mask, x, y);
                    }
                }
            }
        }
    }

    /// Returns how hard the code is to read, by the rules of the standard: readers can lose their
    /// way in areas of one color and in what looks like the patterns in the corners.
    fn penalty(&self) -> usize {
        let size = self.size;
        let is_dark = |x: usize, y: usize| self.dark[y * size + x];
        let mut penalty = 0;
        for i in 0..size {
            penalty += line_penalty((0..size).map(|x| is_dark(x, i)));
            penalty += line_penalty((0..size).map(|y| is_dark(i, y)));
        }
        for y in 1..size {
            for x in 1..size {
                let dark = is_dark(x, y);
                let others = [(x - 1, y), (x, y - 1), (x - 1, y - 1)];
                if others.into_iter().all(|(x, y)| is_dark(x, y) == dark) {
                    penalty += 3;
                }
            }
        }
        let dark = self.dark.iter().filter(|dark| **dark).count();
        let (dark, all) = (dark * 20, self.dark.len() * 10);
        penalty + dark.abs_diff(all) / self.dark.len() * 10
    }

    /// Returns the dark modules as the path of an SVG image, with room around them.
    fn path(&self) -> String {
        let mut path = String::new();
        for (y, row) in self.dark.chunks(self.size).enumerate() {
            let mut x = 0;
            for run in row.chunk_by(|a, b| a == b) {
                if run[0] {
                    let (left, top, width) = (x + QUIET, y + QUIET, run.len());
                    path.push_str(&format!("M{left} {top}h{width}v1h-{width}z"));
                }
                x += run.len();
            }
        }
        path
    }
}

/// Returns where the centers of the small squares are in a code of `version` with `size`, both
/// ways.
fn alignment(version: usize, size: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let count = version / 7 + 2;
    let step = (8 * version + 3 * count + 5) / (4 * count - 4) * 2;
    let mut places: Vec<_> = (0..count - 1).map(|i| size - 7 - i * step).collect();
    places.push(6);
    places.reverse();
    places
}

/// Returns the `count` bits that protect `value` in the patterns, made with `polynomial`.
fn checksum(value: usize, count: usize, polynomial: usize) -> usize {
    (0..count).fold(value, |rest, _| {
        (rest << 1) ^ ((rest >> (count - 1) & 1) * polynomial)
    }) & ((1 << count) - 1)
}

/// Whether `mask` turns the module at `x` and `y` around.
fn is_masked(mask: usize, x: usize, y: usize) -> bool {
    let odds = x * y % 2 + x * y % 3;
    0 == match mask {
        0 => (x + y) % 2,
        1 => y % 2,
        2 => x % 3,
        3 => (x + y) % 3,
        4 => (x / 3 + y / 2) % 2,
        5 => odds,
        6 => odds % 2,
        _ => ((x + y) % 2 + x * y % 3) % 2,
    }
}

/// Returns the part of the penalty for a row or a column: for five modules or more of one color,
/// and for what looks like the middle of a corner.
fn line_penalty(line: impl Iterator<Item = bool>) -> usize {
    const CORNER: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    let line: Vec<_> = line.collect();
    let runs = line.chunk_by(|a, b| a == b).map(<[bool]>::len);
    let runs: usize = runs.filter(|run| *run >= 5).map(|run| run - 2).sum();
    let corners = line.windows(CORNER.len()).filter(|window| {
        let backwards = window.iter().rev();
        **window == CORNER || backwards.eq(CORNER.iter())
    });
    runs + corners.count() * 40
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    /// How many bytes the versions hold, as the standard lists it.
    const CAPACITIES: [usize; VERSIONS] = [
        17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321, 367, 425, 458, 520, 586, 644, 718, 792,
        858, 929, 1003, 1091, 1171, 1273, 1367, 1465, 1528, 1628, 1732, 1840, 1952, 2068, 2188,
        2303, 2431, 2563, 2699, 2809, 2953,
    ];

    /// Every version holds as much as the standard says, and the smallest one is taken.
    #[test]
    fn takes_the_smallest_that_fits() {
        for (i, bytes) in CAPACITIES.into_iter().enumerate() {
            assert_eq!(capacity(i + 1), bytes, "version {}", i + 1);
            let size = |length: usize| draw(&"a".repeat(length)).map(|code| code.size);
            let modules = |version: usize| 4 * version + 17 + 2 * QUIET;
            if i < 10 {
                assert_eq!(size(bytes), Some(modules(i + 1)));
                assert_eq!(size(bytes + 1), Some(modules(i + 2)));
            }
        }
        assert!(draw(&"a".repeat(2954)).is_none());
    }

    /// Codes are those that others draw, down to the last module.
    #[test]
    fn draws_what_others_do() {
        // What CIQRCodeGenerator of macOS makes of the same text.
        let expected = [
            "#######..##...#######",
            "#.....#..#..#.#.....#",
            "#.###.#..#.#..#.###.#",
            "#.###.#.#.##..#.###.#",
            "#.###.#.#.#...#.###.#",
            "#.....#...#.#.#.....#",
            "#######.#.#.#.#######",
            ".........##.#........",
            "##...###.#.##...##...",
            "...#....####.#...###.",
            "....#.#.##.#####..##.",
            ".###.#.#..##.#.####..",
            "#.....####.##......#.",
            "........#.##.#..###.#",
            "#######.########..##.",
            "#.....#.#..##.#..##.#",
            "#.###.#..#.##.####...",
            "#.###.#...#..####.##.",
            "#.###.#..#..##.######",
            "#.....#.#.#.##.####..",
            "#######.#..#####.#.#.",
        ];
        let mut path = String::new();
        for (y, row) in expected.iter().enumerate() {
            let mut x = 0;
            for run in row.as_bytes().chunk_by(|a, b| a == b) {
                if run[0] == b'#' {
                    let width = run.len();
                    path.push_str(&format!("M{} {}h{width}v1h-{width}z", x + QUIET, y + QUIET));
                }
                x += run.len();
            }
        }
        let code = draw("https://w.test/1").unwrap();
        assert_eq!((code.size, code.path), (21 + 2 * QUIET, path));
    }

    /// The codes of all versions stay as they are, which the readers of macOS have been able to
    /// read.
    #[test]
    fn draws_every_version() {
        let text = "https://w.test/Az09-_~%#?&=".repeat(110);
        let mut hash = Sha256::new();
        for version in 1..=VERSIONS {
            let code = draw(&text[..capacity(version)]).unwrap();
            assert_eq!(code.size, 4 * version + 17 + 2 * QUIET);
            hash.update(code.path);
        }
        let hash: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hash,
            "6ba5b79adce39c19fb836b8ae344b804c9bc18104c907922d57cb8abc36783b9"
        );
    }
}
