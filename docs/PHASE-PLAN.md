# TinyBucket Backup — 60-phase plan

Scope locked 2026-12-17 by Peter: Rust core + CLI first, all platforms;
servers + personal devices equally; hybrid keys (passphrase + recovery key,
optional server escrow); public repo + releases.

Every phase ships real code, tests and documentation. No phase is
documentation-only. Phases are sequential unless a milestone note says
otherwise; each phase ends with `cargo test --workspace` green and a
changelog entry.

Status: Phases 1-20 done (v0.4.0, 2026-12-19 night shift added
18-20 + 31 scrub + 34 status JSON; 33 logging partial): scaffold + local store; config v2 +
doctor; device identity/registry; gear CDC + chunk index; SHA-256
content addressing + verify; dedup chunk store + refcount/GC;
DEFLATE compression; parent-linked manifests + incremental scan
cache; exclude/include rules (.tbignore, opt-in presets); restore
v2 (selective, overwrite safety, point-in-time); TinyBucket S3
SigV4 client + health, push with resume/dedup-skip, remote
list/pull/restore; multipart upload with part retry; bandwidth
limits + concurrency + progress; remote dedup check (push plan);
retention keep-last/daily/weekly/monthly with dry-run prune
(local + remote, optional chunk GC); server pre/post hooks +
database dumps into labelled multi-root snapshots; personal
known-folder presets (XDG/OneDrive/Movies aware); schedule
generators (systemd/launchd/Task Scheduler); integrity scrub;
structured backup log + status JSON. See docs/OPERATIONS.md. Phase 7 uses DEFLATE
(`flate2`) rather than zstd for a pure-Rust dependency tree; codec
is recorded per chunk so zstd can be added later without breaking
stored data. Next: reliability track 32/35-40 (self-update, notifications,
watch mode, crash recovery). Encryption Phases 21-30 done
(2026-12-17 overnight): Argon2id + XChaCha20-Poly1305 vault/slots,
recovery key, escrow model (local enrolment; live server upload
pending endpoint), rotation, encrypted manifests, threat model,
restore drill — see docs/ENCRYPTION.md. Not externally audited yet.
Android shell (45/46) partial-early: v0.3.2 APK current.

## Foundation (1-10)

1. Workspace scaffold: core+CLI crates, profiles, hybrid key model, local snapshot store, tests, CI
2. Config file v2: validation, env overrides, per-profile defaults, config doctor command
3. Device identity: device ID generation/storage, device registry types, rename/revoke model
4. Content-defined chunking prototype with benchmarks and chunk index format
5. SHA-256 content addressing replacing placeholder hash; integrity verify command
6. Deduplication: chunk store, reference counting, GC dry-run
7. Compression: zstd chunk compression with level config and ratio reporting
8. Snapshot format v2: versioned manifest, parent snapshot links, incremental scan cache
9. Exclude/include rules: glob patterns, .tbignore, per-profile presets
10. Restore v2: selective restore, point-in-time listing, overwrite safety prompts

## TinyBucket remote store (11-20)

11. TinyBucket S3 client: SigV4 signing, endpoint/bucket config, health check
12. Remote snapshot upload: manifest + chunks, resume on failure
13. Remote list/restore: download chunks, verify hashes, selective restore
14. Multipart upload for large chunks with part retry
15. Bandwidth limits, concurrency controls, progress reporting
16. Remote dedup check: skip chunks already present server-side
17. Retention policies: keep-last/keep-daily/weekly/monthly, prune with dry-run
18. Server profile: pre/post backup hooks, database dump integration points
19. Personal profile: known-folder presets (Documents/Pictures/Desktop per OS)
20. Scheduled backups: systemd timer / Task Scheduler / launchd generators

## Encryption & keys (21-30)

21. Argon2id passphrase KDF with parameter tuning and test vectors
22. AEAD chunk encryption (XChaCha20-Poly1305) with nonce management
23. Recovery key file generation, import, and restore-from-recovery flow
24. Key wrapping: per-device keys wrapped by passphrase/recovery/escrow keys
25. Optional server escrow: escrow enrolment, retrieval, audit events
26. Key rotation: re-wrap without re-uploading chunks
27. Passphrase change and recovery-key regeneration flows
28. Encrypted manifest option and metadata leakage review
29. Threat model document and external crypto design review checklist
30. Restore drill command: verify a snapshot end-to-end without writing files

## Reliability & operations (31-40)

31. Integrity scrubber: scheduled chunk verification, corruption reporting
32. Self-update: signed release check and update command
33. Structured logging, log rotation, verbose/quiet modes
34. Metrics/status JSON output for monitoring integration
35. Notifications: webhook on success/failure, email via TinyBucket relay
36. Watch mode: filesystem-change triggered incremental backup
37. Open-file handling: VSS on Windows, snapshot hooks on Linux
38. Large-file streaming and memory-bounded operation tests
39. Crash recovery: journal, incomplete snapshot cleanup, lock files
40. Performance suite: throughput/memory benchmarks in CI

## Cross-platform shells (41-50)

41. Release pipeline: cross-compile matrix, GitHub Releases, checksums/signing
42. Installers: Linux packages, Windows MSI/zip, macOS pkg, one-line install
43. Desktop GUI shell (Tauri): status, snapshots, restore browser over core
44. Desktop tray/background service integration
45. Android shell: core via JNI/UniFFI, photo/document backup, WorkManager scheduling
46. Android restore and share-sheet export
47. iOS shell: core integration, Files/photos backup within platform limits
48. iOS restore flow and background-task handling
49. Localisation framework and first translations
50. Accessibility and UX polish pass across shells

## Ecosystem & hardening (51-60)

51. External tiers: replicate encrypted chunks to Google Drive/Dropbox/Telegram via TinyBucket
52. Multi-device dashboard integration with TinyBucket web UI
53. Shared/team backup sets with per-member keys
54. Policy engine: admin-set retention/escrow/schedule per device group
55. Audit log export and compliance reporting
56. Backup verification certificates: signed restore-drill reports
57. Plugin API for custom sources (databases, VMs, containers)
58. Container/VM image backup source plugin
59. Disaster-recovery runbook generator per profile
60. v1.0 hardening: security audit fixes, docs, migration guarantees, LTS policy
