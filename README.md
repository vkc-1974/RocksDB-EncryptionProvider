# RocksDB-EncryptionProvider

AES-CTR Encryption Provider for [RocksDB](https://github.com/facebook/rocksdb) with a persistent
FIFO queue on top of RocksDB.

The project was created from code snippets of the `BlindSpotAgent` project (source:
`ScnSoft/E7/blindspotagent/agent/core`).

## Overview

- `AESBlockCipher` - block cipher (AES) with OpenSSL EVP API.
- `AES_CTR_CipherStream` - AES-CTR cipher stream with random access at block level.
- `AES_CTR_EncryptionProvider` - RocksDB encryption provider (CTR) with file encryption header.
- `PersistentQueue` - persistent FIFO queue on top of RocksDB (backed by AES-CTR encryption provider).

## Requirements

- C++23
- CMake >= 3.24
- vcpkg (RocksDB, spdlog, OpenSSL, Boost)
- OpenSSL, Boost (serialization, test, program_options), spdlog

## Setup `vcpkg`

- `VCPKG_ROOT` should point to the vcpkg installation directory (e.g. `/home/vkc/Development/vcpkg`).
- Dependencies are declared in `vcpkg.json` (manifest mode, versions pinned by
  `builtin-baseline`). They are installed automatically when CMake is configured.
- The RocksDB port is requested with `default-features: false` and the `zlib`,
  `lz4` and `zstd` compression features enabled (compression libraries come from
  vcpkg, not the system).
- Optional manual install: `vcpkg install --triplet x64-linux`
- Versions currently used by the baseline: RocksDB 11.14.0, spdlog 1.17.0,
  OpenSSL 3.5.10, Boost 1.92.0 (serialization, test, program_options).

## Build notes

- Configure: `cmake --preset linux` (GNU Make generator)
- Build: `cmake --build --preset linux --parallel "$(nproc)"`
- Binaries:
  - Unit tests: `build/bin/UnitTest_001`
  - Queue writer: `build/bin/QueueWriter`
  - Queue reader: `build/bin/QueueReader`

> Note: the `linux` preset uses the `Unix Makefiles` generator. If the build
> directory was created by an older preset with another generator (e.g. Ninja),
> remove `build/linux` before configuring.

### Sanitizers

The `linux-asan` preset builds with AddressSanitizer and UndefinedBehaviorSanitizer:

- `cmake --preset linux-asan`
- `cmake --build --preset linux-asan --parallel "$(nproc)"`
- `ctest --preset linux-asan`

If the default GCC installation lacks the sanitizer runtime (`cannot find
.../libasan.so.8.0.0`), select clang for this build directory:

- `rm -rf build/linux-asan`
- `CC=clang CXX=clang++ cmake --preset linux-asan`
- `cmake --build --preset linux-asan --parallel "$(nproc)"`

The project also links the C++ runtime without AddressSanitizer
(`libubsan.so` only) if only UBSan is required: configure with
`-DCMAKE_CXX_FLAGS="-fsanitize=undefined -fno-omit-frame-pointer -g"`.

## Documentation

API documentation is generated with [Doxygen](https://www.doxygen.nl/) and is
disabled by default:

- Configure with docs enabled: `cmake --preset linux -DROCKSDB_EP_BUILD_DOCS=ON`
- Build the docs: `cmake --build build/linux --target docs`
- Open: `build/linux/docs/html/index.html`

The Doxyfile template lives in `docs/Doxyfile.in`; documentation warnings are
treated as errors.

## Run Unit Tests

- `ctest --test-dir build/linux -C Release`
- Every Boost.Test suite is registered as a separate CTest test
  (`ctest --test-dir build/linux -N` lists them).
- One suite can be run directly, e.g.
  `./build/bin/UnitTest_001 --run_test=Encryption_Header_Validation_test_suite`.

## Encryption header

- Format version 2 (1024-byte file prefix) contains: magic, version, flags,
  master key id (SHA-256 of the master key), a random per-file key-wrap IV, the
  wrapped per-file key, the per-file IV and an HMAC-SHA256 over the whole header.
- The per-file key is wrapped with a random IV (no CTR keystream reuse), and any
  header modification is detected as `Status::Corruption`.
- The header is not bound to the file name: RocksDB creates files under a
  temporary name and renames them, so the name is not stable associated data.
- Version 1 headers (unversioned, unauthenticated) are no longer accepted;
  databases created by older versions must be recreated or migrated.
- Every file must be created from scratch: the provider generates a random
  per-file key and IV only in `CreateNewPrefix()`, so files must never be
  recycled in place. `PersistentQueue::create()` explicitly sets
  `recycle_log_file_num = 0`; callers using the provider with RocksDB directly
  must keep that option at `0` as well.
- Ciphertext data is still plain AES-CTR: data tampering is not detected, only
  header tampering is.

## Queue persistence format

- FIFO counters (`meta:HEAD`, `meta:TAIL`) are stored as 8-byte big-endian
  values.
- `enqueue()` writes the value and both counters in a single synchronous
  `rocksdb::WriteBatch`; `pop()` deletes the value and updates `HEAD` in a single
  batch, so the queue state is crash-consistent.
- Databases created before this change (native-endian counters) are not
  compatible.
- `PersistentQueue::create()` accepts `PersistentQueueOptions`. Compression is
  selected independently of encryption via `PersistentQueueCompression`
  (`None`, `Zlib`, `Lz4`, `Zstd`; default `Zlib`). RocksDB compresses SST
  blocks before they reach the encryption environment, so compression works on
  encrypted and plain queues alike; WAL and MANIFEST files are not compressed.
  If the linked RocksDB library lacks the selected algorithm, `create()` fails
  with the RocksDB error status rather than silently falling back.

## Reader / Writer

- `QueueWriter` enqueues messages into the persistent queue.
- `QueueReader` reads messages from the persistent queue.

### Persistence queue file name

- `<root>/<blob_version>/<queue_name>.db`

- `<root>` - root directory (CLI option `--root`).
- `<queue_name>` - queue name (CLI option `--queue-name`).
- `<blob_version>` - binary payload format version (hardcoded for now, will be made configurable).

## Payload

- Binary payload format is built via Boost.Serialization (`binary_oarchive`).
- Payload version is used as a sub-directory name of the persistence queue file.

## Status

- AES-CTR Encryption Provider is validated with unit tests, including NIST
  SP 800-38A known-answer vectors for AES-128/192/256-CTR.
- Reader / Writer applications are under development / validated end to end.
- `PersistentQueue::create()` returns `std::expected<PersistentQueue, std::string>`,
  so opening/creating a queue never throws on key, database or counter errors;
  applications report the error message and exit cleanly.
- `PersistentQueue::fetch()` distinguishes an empty queue (`Empty`) from a
  failed read/deserialization (`Error`); `QueueReader` exits with code `2` on
  such an error instead of looping.
- The queue is crash-consistent (atomic batches, big-endian counters) and
  covered by reopen/atomicity tests.
- Compression (`Zlib`, `Lz4`, `Zstd`) is covered by plain/encrypted round-trip
  and SST-size tests; the header/file-lifecycle invariant is covered by an
  encrypted reopen+append test that checks fresh per-file IVs.
- Not yet implemented: data authentication (AEAD), multi-threaded queue access,
  queue database directory auto-creation in the CLI apps, and key rotation.
