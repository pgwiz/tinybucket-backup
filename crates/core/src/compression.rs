//! Chunk compression (Phase 7) and the stored chunk blob format.
//!
//! Codec is DEFLATE (via `flate2`, zlib wrapper) with a configured
//! level 0-9; level 0 disables compression. A chunk whose compressed
//! form is not smaller than the plain bytes is stored uncompressed, so
//! incompressible data never grows beyond the blob header.
//!
//! Stored blob layout (local `chunks/<sha256>` files and remote
//! `chunks/<sha256>` objects are identical bytes):
//! `TBC1` magic | codec byte (0=none, 1=deflate) | plain_len u64 LE |
//! sha256(plain) 32 raw bytes | payload.
//! The blob is self-describing and self-verifying: decoding checks the
//! plain length and SHA-256, so a corrupt or swapped chunk is detected
//! on every read. NOTE: compression is NOT encryption — see the
//! warning in docs/STORE.md. Encryption lands in Phases 21-30.

use crate::{sha256_bytes, sha256_hex, Error, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression as FlateLevel;
use std::io::{Read, Write};

pub const CODEC_NONE: &str = "none";
pub const CODEC_DEFLATE: &str = "deflate";
const MAGIC: &[u8; 4] = b"TBC1";
/// magic + codec + plain_len + sha256
pub const BLOB_HEADER_LEN: usize = 4 + 1 + 8 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    None,
    Deflate,
}

impl Codec {
    pub fn as_str(&self) -> &'static str {
        match self {
            Codec::None => CODEC_NONE,
            Codec::Deflate => CODEC_DEFLATE,
        }
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            CODEC_NONE => Ok(Codec::None),
            CODEC_DEFLATE => Ok(Codec::Deflate),
            other => Err(Error::InvalidConfig(format!("unknown chunk codec '{other}'"))),
        }
    }
}

/// Compress at `level` (0-9). Returns the codec actually used: `None`
/// when level is 0 or compression would not shrink the data.
pub fn compress(data: &[u8], level: u32) -> Result<(Codec, Vec<u8>)> {
    if level == 0 || data.is_empty() {
        return Ok((Codec::None, data.to_vec()));
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), FlateLevel::new(level.min(9)));
    encoder.write_all(data)?;
    let compressed = encoder.finish().map_err(Error::Io)?;
    if compressed.len() >= data.len() {
        Ok((Codec::None, data.to_vec()))
    } else {
        Ok((Codec::Deflate, compressed))
    }
}

pub fn decompress(codec: Codec, payload: &[u8], plain_len: usize) -> Result<Vec<u8>> {
    let out = match codec {
        Codec::None => payload.to_vec(),
        Codec::Deflate => {
            let mut decoder = ZlibDecoder::new(payload);
            let mut buf = Vec::with_capacity(plain_len);
            decoder
                .read_to_end(&mut buf)
                .map_err(|e| Error::Integrity(format!("deflate chunk decode failed: {e}")))?;
            buf
        }
    };
    if out.len() != plain_len {
        return Err(Error::Integrity(format!(
            "chunk plain length mismatch: header says {plain_len}, decoded {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Encode plain chunk bytes into a stored blob. Returns
/// `(sha256_hex, codec_used, blob)`.
pub fn encode_chunk_blob(plain: &[u8], level: u32) -> Result<(String, Codec, Vec<u8>)> {
    let digest = sha256_bytes(plain);
    let (codec, payload) = compress(plain, level)?;
    let mut blob = Vec::with_capacity(BLOB_HEADER_LEN + payload.len());
    blob.extend_from_slice(MAGIC);
    blob.push(match codec {
        Codec::None => 0,
        Codec::Deflate => 1,
    });
    blob.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    blob.extend_from_slice(&digest);
    blob.extend_from_slice(&payload);
    Ok((hex(&digest), codec, blob))
}

/// Header facts about a stored blob without decoding the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobHeader {
    pub codec: Codec,
    pub plain_len: u64,
    pub hash: String,
}

pub fn blob_header(blob: &[u8]) -> Result<BlobHeader> {
    if blob.len() < BLOB_HEADER_LEN || &blob[0..4] != MAGIC {
        return Err(Error::Integrity(
            "chunk blob missing TBC1 header (corrupt or legacy data)".into(),
        ));
    }
    let codec = match blob[4] {
        0 => Codec::None,
        1 => Codec::Deflate,
        other => return Err(Error::Integrity(format!("unknown chunk codec byte {other}"))),
    };
    let plain_len = u64::from_le_bytes(blob[5..13].try_into().unwrap());
    Ok(BlobHeader { codec, plain_len, hash: hex(&blob[13..45]) })
}

/// Decode and fully verify a stored blob. When `expected_hash` is
/// given (the content address it was fetched by), it must match both
/// the header hash and the decoded bytes.
pub fn decode_chunk_blob(blob: &[u8], expected_hash: Option<&str>) -> Result<Vec<u8>> {
    let header = blob_header(blob)?;
    if let Some(expected) = expected_hash {
        if header.hash != expected {
            return Err(Error::Integrity(format!(
                "chunk header hash {} != content address {expected}",
                header.hash
            )));
        }
    }
    let plain = decompress(header.codec, &blob[BLOB_HEADER_LEN..], header.plain_len as usize)?;
    let actual = sha256_hex(&plain);
    if actual != header.hash {
        return Err(Error::Integrity(format!(
            "chunk content hash {actual} != header hash {} (corrupt chunk)",
            header.hash
        )));
    }
    Ok(plain)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// plain/stored ratio; >1 means space saved. 0 stored -> 0.
pub fn compression_ratio(plain_bytes: u64, stored_bytes: u64) -> f64 {
    if stored_bytes == 0 {
        0.0
    } else {
        plain_bytes as f64 / stored_bytes as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressible_data_shrinks_and_roundtrips() {
        let data = vec![b'a'; 100_000];
        let (hash, codec, blob) = encode_chunk_blob(&data, 6).unwrap();
        assert_eq!(codec, Codec::Deflate);
        assert!(blob.len() < data.len() / 10, "blob {} vs plain {}", blob.len(), data.len());
        assert_eq!(hash, sha256_hex(&data));
        assert_eq!(decode_chunk_blob(&blob, Some(&hash)).unwrap(), data);
        assert!(compression_ratio(100_000, blob.len() as u64) > 10.0);
    }

    #[test]
    fn level_zero_and_incompressible_store_raw() {
        let data = b"hello world".to_vec();
        let (_, codec, blob) = encode_chunk_blob(&data, 0).unwrap();
        assert_eq!(codec, Codec::None);
        assert_eq!(decode_chunk_blob(&blob, None).unwrap(), data);

        // Pseudo-random data should not grow beyond the header.
        let mut state = 12345u64;
        let random: Vec<u8> = (0..8192)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect();
        let (_, codec, blob) = encode_chunk_blob(&random, 9).unwrap();
        assert_eq!(codec, Codec::None);
        assert_eq!(blob.len(), random.len() + BLOB_HEADER_LEN);
        assert_eq!(decode_chunk_blob(&blob, None).unwrap(), random);
    }

    #[test]
    fn corruption_is_detected() {
        let data = vec![b'x'; 5000];
        let (hash, _, mut blob) = encode_chunk_blob(&data, 6).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        assert!(decode_chunk_blob(&blob, Some(&hash)).is_err());
        // Wrong content address is rejected even for a valid blob.
        let (_, _, blob) = encode_chunk_blob(&data, 6).unwrap();
        assert!(decode_chunk_blob(&blob, Some(&sha256_hex(b"other"))).is_err());
        assert!(decode_chunk_blob(b"not a blob", None).is_err());
    }
}
