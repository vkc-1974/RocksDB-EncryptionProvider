# Project Backlog

This document tracks deferred project work that requires a separate design or
refactoring phase.

## 1.1: Independent database-open metadata

Prefix and authentication mismatch protection is deferred technical debt, not a
current correctness blocker.

Database-open metadata must live independently of RocksDB because the RocksDB
encrypted environment may validate or assert file-prefix assumptions while
opening a database before provider-side validation can return a useful error.
In particular, reopening with a larger prefix length can trigger RocksDB's
`file_size >= prefixLength` Debug assertion in `env_encryption.cc`.

Scope:

- Store a small, versioned metadata record outside RocksDB in the database
  directory or another storage location owned by the queue/provider.
- Validate key ID, prefix length, authentication mode, payload format and
  encryption mode before `rocksdb::DB::Open()` is called.
- Make metadata writes atomic and reject missing, malformed or mismatched
  metadata without trusting RocksDB file discovery first.
- Keep the encrypted-file header HMAC as defense in depth for individual files.

## 4.9: Data authentication

AES-CTR protects confidentiality but does not authenticate ciphertext. The
current header HMAC detects modifications to the encryption header, including
the plain file IV, but it does not detect modifications to encrypted data.

Scope:

- Add an authenticated data mode for RocksDB block payloads.
- Prefer a well-defined AEAD format such as AES-GCM where appropriate, or
  evaluate a per-record MAC plus AES-CTR design.
- Authenticate stable associated data that is available without relying on
  temporary RocksDB file names.
- Introduce a format/version decision and a migration path for existing v2
  databases.

Acceptance criterion: tampered ciphertext and wrong-key data errors must be
rejected as corruption rather than silently producing modified plaintext.

## 4.10: Master-key rotation

The encryption header stores a key ID, but the project has no operational
workflow for re-encrypting existing RocksDB files under a new master key.

Scope:

- Add an offline or online key-rotation API/tool.
- Open the database with the previous master key, rewrite SST/WAL-related data
  with per-file keys derived or wrapped by the new master key, and publish the
  new key ID atomically.
- Define rollback and interrupted-rotation behavior.
- Preserve the ability to recover or roll back if a process fails between
  rewriting files and updating metadata.

Acceptance criterion: a database opened after rotation works with the new key
and fails safely with the old key unless a documented compatibility window is
implemented.

## 4.11: Thread-safe queue wrapper

`PersistentQueue` is intentionally single-threaded: `HEAD`/`TAIL` are kept in
memory and read-modify-write sequences have no internal synchronization.

Scope:

- Add a separate wrapper or adapter for multi-threaded producer/consumer use.
- Keep the core `PersistentQueue` API unchanged and single-threaded.
- Serialize queue operations with a mutex or expose a lock-aware type if
  higher throughput is required.
- Optionally add blocking `waitAndPop()` behavior using a condition variable.

Acceptance criterion: producer/consumer tests are TSan-clean, while existing
single-threaded behavior remains unchanged.
