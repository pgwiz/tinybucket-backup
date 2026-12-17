//! Phase 4 chunking benchmark (no criterion dependency):
//! `cargo run --release -p tinybucket-backup-core --example chunk_bench`
use std::time::Instant;
use tinybucket_backup_core::{chunk_data, ChunkerConfig};

fn main() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let data: Vec<u8> = (0..16 * 1024 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect();
    for cfg in [
        ChunkerConfig::default(),
        ChunkerConfig::new(1024, 4096, 16384).unwrap(),
        ChunkerConfig::new(256 * 1024, 1024 * 1024, 4 * 1024 * 1024).unwrap(),
    ] {
        let start = Instant::now();
        let chunks = chunk_data(&data, &cfg, "deflate");
        let elapsed = start.elapsed();
        let mib_s = data.len() as f64 / 1_048_576.0 / elapsed.as_secs_f64();
        println!(
            "min={} avg={} max={}: {} chunks, avg chunk {} B, {:.1} MiB/s (chunk+sha256)",
            cfg.min,
            cfg.avg,
            cfg.max,
            chunks.len(),
            data.len() / chunks.len().max(1),
            mib_s
        );
    }
}
