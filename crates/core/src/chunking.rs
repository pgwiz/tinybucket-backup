//! Content-defined chunking (Phase 4): gear rolling hash.
//!
//! A gear hash (`h = (h << 1) + GEAR[byte]`) is rolled over the input;
//! a boundary is cut once the current chunk is at least `min` bytes and
//! `(h & mask) == 0`, or unconditionally at `max` bytes. `mask` is
//! derived from `avg` (next power of two minus one), so the expected
//! chunk size is roughly `min + avg` for random data, bounded by `max`.
//! Because boundaries depend on content, inserting bytes near the start
//! of a file only disturbs nearby chunks — the rest keep their hashes
//! and deduplicate against earlier snapshots.
//!
//! Chunk index format (v1, also embedded in snapshot manifests):
//! one chunk per line, tab separated:
//! `chunk\t<offset>\t<plain_len>\t<sha256-hex>\t<stored_len>\t<codec>`
//! where codec is `none` or `deflate`. Lines belong to the `file` line
//! they follow in a manifest.

use crate::{sha256_hex, Error, Result};

/// Deterministic gear table (splitmix64 of the index). Entries must
/// NOT be forced odd: the rolling hash would always be odd and the
/// `(hash & mask) == 0` boundary test could never fire.
/// Generated at compile time so every build/platform chunks identically.
const GEAR: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut z = (i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        table[i] = z;
        i += 1;
    }
    table
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkerConfig {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl Default for ChunkerConfig {
    /// 64 KiB min / 256 KiB avg / 1 MiB max.
    fn default() -> Self {
        ChunkerConfig { min: 64 * 1024, avg: 256 * 1024, max: 1024 * 1024 }
    }
}

impl ChunkerConfig {
    pub fn new(min: usize, avg: usize, max: usize) -> Result<Self> {
        let cfg = ChunkerConfig { min, avg, max };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.min < 64 {
            return Err(Error::InvalidConfig("chunk_min_bytes must be at least 64".into()));
        }
        if self.avg < self.min {
            return Err(Error::InvalidConfig(
                "chunk_avg_bytes must be >= chunk_min_bytes".into(),
            ));
        }
        if self.max < self.avg {
            return Err(Error::InvalidConfig(
                "chunk_max_bytes must be >= chunk_avg_bytes".into(),
            ));
        }
        if self.max > 64 * 1024 * 1024 {
            return Err(Error::InvalidConfig(
                "chunk_max_bytes must be at most 64 MiB".into(),
            ));
        }
        Ok(())
    }

    /// Boundary mask: `avg` rounded up to a power of two, minus one.
    pub fn mask(&self) -> u64 {
        let bits = usize::BITS - (self.avg.saturating_sub(1)).leading_zeros();
        (1u64 << bits) - 1
    }
}

/// One chunk of a file: where it sits, its plain length, the SHA-256 of
/// its plain bytes (its content address), and how it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRef {
    pub offset: u64,
    pub length: u64,
    /// Bare lowercase hex SHA-256 of the plain chunk bytes.
    pub hash: String,
    /// Bytes occupied in the chunk store (blob incl. header).
    /// Finalised by the store on backup; a fresh scan estimates it.
    pub stored_length: u64,
    /// `none` or `deflate`.
    pub codec: String,
}

impl ChunkRef {
    /// Serialise as one chunk-index line (without trailing newline).
    pub fn to_index_line(&self) -> String {
        format!(
            "chunk\t{}\t{}\t{}\t{}\t{}",
            self.offset, self.length, self.hash, self.stored_length, self.codec
        )
    }

    pub fn from_index_line(line: &str) -> Result<Self> {
        let rest = line
            .strip_prefix("chunk\t")
            .ok_or_else(|| Error::InvalidConfig(format!("bad chunk index line: {line}")))?;
        let parts: Vec<&str> = rest.split('\t').collect();
        if parts.len() != 5 {
            return Err(Error::InvalidConfig(format!(
                "chunk index line needs 5 fields, got {}: {line}",
                parts.len()
            )));
        }
        let num = |s: &str, field: &str| {
            s.parse::<u64>()
                .map_err(|_| Error::InvalidConfig(format!("chunk {field} not a number: '{s}'")))
        };
        let hash = parts[2].to_string();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        {
            return Err(Error::InvalidConfig(format!(
                "chunk hash must be 64 lowercase hex chars: '{hash}'"
            )));
        }
        Ok(ChunkRef {
            offset: num(parts[0], "offset")?,
            length: num(parts[1], "length")?,
            hash,
            stored_length: num(parts[3], "stored_length")?,
            codec: parts[4].to_string(),
        })
    }
}

/// Cut `data` into `(offset, length)` ranges. Empty input yields no
/// chunks (an empty file is represented by zero chunks + size 0).
pub fn chunk_ranges(data: &[u8], cfg: &ChunkerConfig) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mask = cfg.mask();
    let mut start = 0usize;
    let mut hash: u64 = 0;
    for (i, &byte) in data.iter().enumerate() {
        hash = (hash << 1).wrapping_add(GEAR[byte as usize]);
        let len = i + 1 - start;
        if len >= cfg.max || (len >= cfg.min && (hash & mask) == 0) {
            ranges.push((start, len));
            start = i + 1;
            hash = 0;
        }
    }
    if start < data.len() {
        ranges.push((start, data.len() - start));
    }
    ranges
}

/// Chunk `data` and address each chunk by SHA-256. `codec` is recorded
/// as the intended storage codec; the store finalises `stored_length`.
pub fn chunk_data(data: &[u8], cfg: &ChunkerConfig, codec: &str) -> Vec<ChunkRef> {
    chunk_ranges(data, cfg)
        .into_iter()
        .map(|(offset, length)| ChunkRef {
            offset: offset as u64,
            length: length as u64,
            hash: sha256_hex(&data[offset..offset + length]),
            stored_length: length as u64,
            codec: codec.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    #[test]
    fn config_validation() {
        assert!(ChunkerConfig::new(1024, 4096, 16384).is_ok());
        assert!(ChunkerConfig::new(10, 4096, 16384).is_err());
        assert!(ChunkerConfig::new(8192, 4096, 16384).is_err());
        assert!(ChunkerConfig::new(1024, 4096, 2048).is_err());
        assert_eq!(ChunkerConfig::default().mask(), 256 * 1024 - 1);
    }

    #[test]
    fn ranges_cover_input_within_bounds() {
        let cfg = ChunkerConfig::new(1024, 4096, 16384).unwrap();
        let data = pseudo_random(300_000, 42);
        let ranges = chunk_ranges(&data, &cfg);
        assert!(ranges.len() > 10, "expected many chunks, got {}", ranges.len());
        let mut pos = 0;
        for (i, (off, len)) in ranges.iter().enumerate() {
            assert_eq!(*off, pos);
            assert!(*len <= cfg.max, "chunk {i} over max");
            if i + 1 < ranges.len() {
                assert!(*len >= cfg.min, "chunk {i} under min");
            }
            pos += len;
        }
        assert_eq!(pos, data.len());
        // Average should be in a sane band around min+avg.
        let avg = data.len() / ranges.len();
        assert!((2048..=16384).contains(&avg), "avg chunk {avg}");
    }

    #[test]
    fn empty_and_tiny_inputs() {
        let cfg = ChunkerConfig::default();
        assert!(chunk_ranges(b"", &cfg).is_empty());
        assert_eq!(chunk_ranges(b"hello", &cfg), vec![(0, 5)]);
    }

    #[test]
    fn insertion_only_disturbs_nearby_chunks() {
        let cfg = ChunkerConfig::new(1024, 4096, 16384).unwrap();
        let data = pseudo_random(200_000, 7);
        let before: Vec<String> = chunk_data(&data, &cfg, "none").iter().map(|c| c.hash.clone()).collect();
        let mut edited = data[..100].to_vec();
        edited.extend_from_slice(&pseudo_random(37, 99));
        edited.extend_from_slice(&data[100..]);
        let after: Vec<String> = chunk_data(&edited, &cfg, "none").iter().map(|c| c.hash.clone()).collect();
        let shared = after.iter().filter(|h| before.contains(h)).count();
        assert!(
            shared >= after.len() - 3,
            "insertion disturbed too many chunks: {shared}/{} shared",
            after.len()
        );
    }

    #[test]
    fn index_line_roundtrip() {
        let c = ChunkRef {
            offset: 4096,
            length: 1234,
            hash: sha256_hex(b"chunk"),
            stored_length: 1000,
            codec: "deflate".into(),
        };
        assert_eq!(ChunkRef::from_index_line(&c.to_index_line()).unwrap(), c);
        assert!(ChunkRef::from_index_line("chunk\t1\t2\txyz\t3\tnone").is_err());
        assert!(ChunkRef::from_index_line("nonsense").is_err());
    }
}
