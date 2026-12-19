# RocksDB-EncryptionProvider

AES-CTR Encryption Provider for [RocksDB](https://github.com/facebook/rocksdb) with a persistent
FIFO queue on top of RocksDB. It implements Envelope Encryption using an arbitrary Data Encryption
Key (DEK), which in turn is encrypted with a master key (Key Encryption Key, or KEK).


## Overview

- `AESBlockCipher` - final public block-cipher implementation (AES) built on the OpenSSL EVP API.
- `AES_CTR_CipherStream` - AES-CTR cipher stream with random access at block level.
- `AES_CTR_EncryptionProvider` - RocksDB encryption provider (AES-CTR) with per-file encryption
  headers, configurable via `AES_EncryptionProviderOptions` and created through a non-throwing
  `AES_CTR_EncryptionProvider::Create()` factory.
- `PersistentQueue` - persistent FIFO queue on top of RocksDB (backed by the AES-CTR encryption
  provider when a master key is supplied).

## Requirements

- C++23
- CMake >= 3.24
- vcpkg (RocksDB, spdlog, OpenSSL, Boost.Asio, Boost.Serialization, Boost.ProgramOptions,
  Boost.Test)
- OpenSSL, Boost (serialization, test, program_options, asio), spdlog

## Setup `vcpkg`

- `VCPKG_ROOT` should point to the vcpkg installation directory (e.g. `/home/vkc/Development/vcpkg`).
- Dependencies are declared in `vcpkg.json` (manifest mode, versions pinned by
  `builtin-baseline`). They are installed automatically when CMake is configured.
- The RocksDB port is requested with `default-features: false` and the `zlib`,
  `lz4` and `zstd` compression features enabled (compression libraries come from
  vcpkg, not the system).
- Optional manual install: `vcpkg install --triplet x64-linux`
- Versions currently used by the baseline: RocksDB 11.14.0, spdlog 1.17.0,
  OpenSSL 3.5.10, Boost 1.92.0 (serialization, test, program_options, asio).
  `boost-asio` is requested with `default-features: false` to avoid unnecessary
  Boost.Date_Time and Boost.Context dependencies.

## Build notes

- Configure: `cmake --preset linux` (GNU Make generator)
- Build: `cmake --build --preset linux --parallel "$(nproc)"`
- The project builds with `-Wall -Wextra` and no warnings in its own targets.
- Binaries:
  - Test binary: `build/linux/bin/TestMain`
  - Queue writer: `build/linux/bin/QueueWriter`
  - Queue reader: `build/linux/bin/QueueReader`
  - Boost.Asio demo: `build/linux/bin/QueueAsioDemo`
  - Boost.Asio coroutine demo: `build/linux/bin/QueueAsioCoroutineDemo`

> Note: the `linux` preset uses the `Unix Makefiles` generator. If the build
> directory was created by an older preset with another generator (e.g. Ninja),
> remove `build/linux` before configuring.

### Sanitizers

The `linux-asan` preset builds with AddressSanitizer and UndefinedBehaviorSanitizer:

- `cmake --preset linux-asan`
- `cmake --build --preset linux-asan --parallel "$(nproc)"`
- `ctest --preset linux-asan`

On Linux, LeakSanitizer also checks OpenSSL thread-local allocations on RocksDB's
long-lived `Env::Default()` worker threads. These two external frames are suppressed in
`tests/lsan.supp` (applied automatically by the ASan test configuration); all other leaks are
still reported.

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

- `ctest --test-dir build/linux -C Release -j "$(nproc)"`
- Every Boost.Test suite is registered as a separate CTest test
  (`ctest --test-dir build/linux -N` lists 39 unit/E2E tests).
- Tests are split into thematic translation units, with `TestMain.cpp` as the
  Boost.Test runner and `TestSupport.hpp` containing shared test helpers.
- Queue and suite databases use isolated CTest working directories. Set
  `ROCKSDB_EP_TEST_TMPDIR` during CMake configuration to override the base
  test directory; `TMPDIR` is honored by default.
- One suite can be run directly, e.g.
  `./build/linux/bin/TestMain --run_test=Encryption_Header_Validation_test_suite`.

## Encryption header

The default file prefix (header) length is **4096 bytes**. It is configurable through
`AES_EncryptionProviderOptions::prefixLength`; the minimum is `50 + keyLength` bytes
(plus `32` bytes when header authentication is enabled). Custom prefix lengths are allowed, but
RocksDB direct I/O (`use_direct_reads` / `use_direct_io_for_flush_and_compaction`) requires file
offsets passed to the underlying file to be aligned to the logical block size (4096 bytes on
typical systems), and the encrypted file environment adds the prefix to every file offset. The
4096-byte default therefore keeps offsets aligned for direct I/O; a non-default prefix should be
used only when direct I/O is disabled or configured with matching alignment.

Header format version 2:

- magic (`"Encrypted"`), format version (`2`) and flags (bit 0: header is authenticated);
- master key id (4 bytes, big-endian): first four bytes of `SHA-256(master key)` unless an
  explicit `AES_EncryptionProviderOptions::keyId` is configured;
- random per-file key-wrap IV (16 bytes), wrapped per-file key (16/24/32 bytes, matching the
  master key length) and plain per-file IV (16 bytes);
- zero padding up to the HMAC or prefix end;
- when authentication is enabled (default `true`), an HMAC-SHA256 tag at
  `prefixLength - 32` covering header bytes `[0, prefixLength - 32)`.

When `AES_EncryptionProviderOptions::authenticate` is `true`, every new header carries the
authenticated flag and is verified before any field is parsed; unauthenticated headers are
rejected (downgrade protection). When it is `false`, headers have no authenticated flag and no
HMAC tag, and authenticated headers are rejected. Prefix length, authentication mode, cipher and
key id (derived or explicit) must match when reopening an encrypted database.

The per-file key is wrapped with the master key using AES-CTR and a random per-file key-wrap IV,
so a keystream is never reused for different keys. Every file has its own random key and IV.
The header is not bound to the file name: RocksDB creates files under a temporary name and
renames them, so the name is not stable associated data. Version 1 headers (unversioned,
unauthenticated) are no longer accepted; databases created by older versions must be recreated
or migrated.

Every file must be created from scratch: the provider generates a random per-file key and IV only
in `CreateNewPrefix()`, so files must never be recycled in place. `PersistentQueue::create()`
explicitly sets `recycle_log_file_num = 0`; callers using the provider with RocksDB directly must
keep that option at `0` as well.

The provider supports only `AES_EncryptionCipher::AES_CTR`; any other `cipher` value is rejected
by `AES_CTR_EncryptionProvider::Create()` and `PersistentQueue::create()`. The cipher is validated
in both encrypted and plaintext modes; in plaintext mode (empty key) the remaining encryption
options are ignored and a warning is logged if they differ from their defaults.

Ciphertext data is still plain AES-CTR: data tampering is not detected, only header tampering is.
Exceptions never propagate out of the overridden RocksDB encryption-provider methods; all errors
are returned as `rocksdb::Status`.

## Encryption architecture and key handling

- A master key (16/24/32 bytes) wraps per-file keys; each file gets a fresh random key, key-wrap
  IV and file IV in its header.
- `AES_CTR_EncryptionProvider::Create()` validates the key, cipher and prefix length without
  throwing and returns `std::expected<std::shared_ptr<AES_CTR_EncryptionProvider>, std::string>`.
- `PersistentQueue::create()` owns the encrypted RocksDB environment and releases the database
  handle before the environment (and its provider) on `close()` or destruction. `close()` returns
  `bool` (`false` if the final flush/WAL sync failed; the handle is still released) and is
  idempotent; the destructor ignores its result.
- The CLI apps derive a 32-byte AES-256 key from a passphrase with PBKDF2-HMAC-SHA256
  (100000 iterations, fixed application salt `RocksDB-EncryptionProvider/PersistentQueue/v1`).
  There is no default key.

## Queue persistence format

- FIFO counters (`meta:HEAD`, `meta:TAIL`) are stored as 8-byte big-endian values. Counter values
  must be non-zero and satisfy `HEAD <= TAIL`; zero counters or `HEAD > TAIL` are rejected as
  corruption on open. Counters are monotonic and never reset, so a database accepts at most
  `2^64 - 2` elements over its lifetime; `enqueue()` refuses to wrap `TAIL`.
- `meta:PAYLOAD_VERSION` stores the serialized payload format version as a 4-byte big-endian
  value. It is mandatory: a fresh database is initialized with the version and both counters in
  one synchronous batch, and databases with a missing, zero, malformed or mismatched
  `meta:PAYLOAD_VERSION` are rejected as corrupted/incomplete metadata (there is no legacy
  unversioned mode).
- `enqueue()` writes the value and both counters in a single synchronous `rocksdb::WriteBatch`;
  `pop()` deletes the value and updates `HEAD` in a single batch, so the queue state is
  crash-consistent.
- Databases created before this change (native-endian counters or missing payload version) are
  not compatible and must be recreated or migrated.
- `PersistentQueue::create()` accepts `PersistentQueueOptions`, including compression and
  `ROCKSDB_NAMESPACE::AES_EncryptionProviderOptions encryption`. Compression is independent of
  encryption (`None`, `Zlib`, `Lz4`, `Zstd`; default `Zlib`). RocksDB compresses SST blocks
  before they reach the encryption environment, so compression works on encrypted and plain
  queues alike; WAL and MANIFEST files are not compressed. If the linked RocksDB library lacks
  the selected algorithm, `create()` fails with the RocksDB error status rather than silently
  falling back.

## Thread safety

`PersistentQueue` is intentionally **single-threaded**: it keeps `HEAD`/`TAIL` in memory and
performs read-modify-write sequences without internal synchronization. All queue methods must be
called from one thread; use an external mutex wrapper if multi-threaded access is required.
`AES_CTR_EncryptionProvider` methods are safe to call as required by RocksDB, and
`AES_CTR_CipherStream` creates a fresh OpenSSL context per call, so a stream instance is
thread-safe for encryption/decryption. `AESBlockCipher` remains public, is marked `final`, keeps
mutable OpenSSL contexts and is **not** thread-safe.

## Process model

`PersistentQueue` is an embedded, **single-process** FIFO queue backed by local disk storage
through RocksDB. The intended usage is one process that opens the database and acts as both
producer and consumer, for example accumulating diagnostics or telemetry and draining it when a
network connection is available. Within that process, multiple handlers may access the queue only
if calls are serialized externally (e.g., with a mutex or a Boost.Asio strand), because the queue
itself is single-threaded (see Thread safety above). See the Asio demos below for single-threaded
Boost.Asio examples.

Multi-process producer/consumer operation is **not supported**: RocksDB holds an exclusive
`LOCK` on the database directory, so a second process trying to open the same queue fails with
`IO error: While lock file: .../LOCK: Resource temporarily unavailable`. This is a fundamental
limitation of RocksDB as an embedded database, not a defect of `PersistentQueue`.

## Reader / Writer

- `QueueWriter` enqueues messages into the persistent queue.
- `QueueReader` reads and removes messages from the persistent queue.
- `QueueWriter` and `QueueReader` are separate example processes: run them sequentially against
  the same queue. Launching them concurrently fails with the RocksDB lock error described in
  Process model above.
- Both applications support `--help`: it prints the usage and available options without requiring
  a key or creating a database.

### Persistence queue path

- `<root>/<blob_version>/<queue_name>.db`

- `<root>` - root directory (`--root`, default `.`).
- `<queue_name>` - queue name (`--queue-name`, default `fifo_queue`).
- `<blob_version>` - payload format version (`PersistenceQueueMessage::PayloadVersion`).

Both applications create the parent directories automatically.

### Passphrase sources

Exactly one passphrase source must be selected:

- `--passphrase-file <path>` - read passphrase from a regular, non-empty file (trailing CR/LF stripped);
- `ROCKSDB_EP_QUEUE_PASSPHRASE` - read passphrase once from the environment variable, then unset it
  (`secure_getenv()` is used on glibc/Linux);
- `--plaintext` - open the queue without encryption.

There is no default key and no command-line option that accepts a passphrase directly. The maximum
accepted passphrase or passphrase-file size is 4096 bytes.

### Logging

Both applications accept `--log-level <trace|debug|info|warn|error|critical|off>`; the default is
`info`. `ROCKSDB_EP_LOG_LEVEL` may set the same levels and is overridden by the command-line option.
Diagnostics are written to stderr with timestamps and thread IDs; warning and higher severity
messages are flushed immediately.

### Exit codes

`0` success, `1` invalid arguments/configuration/open error/unhandled exception, `2` corrupted or
unreadable queue data (reader fetch failure), `3` failed queue operation (`enqueue()`/`pop()` or
final `close()` flush/WAL sync).

## Asio demo

`QueueAsioDemo` demonstrates the intended single-process use with Boost.Asio. A single-threaded
`boost::asio::io_context` owns a `boost::asio::steady_timer`:

- the timer handler enqueues one `PersistenceQueueMessage` and posts a drain handler with
  `boost::asio::post()`;
- the drain handler fetches the head element, logs it and removes it with `pop()`;
- the next timer tick is scheduled only after a successful enqueue, so a slow disk does not cause
  a burst of catch-up timer events.

All `PersistentQueue` calls run sequentially on the same thread, so no external synchronization is
needed and the queue's single-threaded contract is preserved. The application requires an empty
queue at startup and verifies after the event loop returns that all requested messages were
produced and processed and that the queue is empty.

Options in addition to the shared options above:

- `--messages <n>` - number of messages to produce (default `10`);
- `--interval-ms <n>` - timer interval in milliseconds (default `100`, must be positive).

Example:

```bash
./build/linux/bin/QueueAsioDemo --root /tmp/queue-asio-demo --plaintext \
    --messages 5 --interval-ms 50
```

Like the other CLI examples, `QueueAsioDemo` opens the RocksDB database read-write and cannot run
concurrently with `QueueWriter`, `QueueReader` or another `QueueAsioDemo` instance on the same
queue (see Process model above).

## Asio coroutine demo

`QueueAsioCoroutineDemo` implements the same single-process scenario with C++20 coroutines
(`boost::asio::awaitable`, `co_spawn()` and `use_awaitable`). It uses the same shared options,
requires an empty queue at startup and performs the same final invariant checks.

- the coroutine waits on a `steady_timer`, enqueues one `PersistenceQueueMessage`, yields with
  `co_await boost::asio::post(executor, boost::asio::use_awaitable)`, then fetches, logs and pops
  the head element;
- timer cancellation (`operation_aborted`) is treated as a normal shutdown signal;
- all queue calls still run on one thread, so the single-threaded `PersistentQueue` contract is
  preserved; synchronous RocksDB operations block the event loop exactly as in the callback
  version.

Example:

```bash
./build/linux/bin/QueueAsioCoroutineDemo --root /tmp/queue-asio-coroutine-demo --plaintext \
    --messages 5 --interval-ms 50
```

The same process-model restrictions apply: do not run it concurrently with other queue clients on
the same database.

## Payload

- Binary payload format is built via Boost.Serialization (`binary_oarchive`) with
  `BOOST_CLASS_VERSION(PersistenceQueueMessage, PersistenceQueueMessage::PayloadVersion)`.
- Payload version is persisted both in `meta:PAYLOAD_VERSION` and in the Boost archive; archives
  with a missing (`0`), newer or unsupported older version are rejected.
- `PersistenceQueueMessageSerializer` catches Boost/stream exceptions and rejects a zero alignment
  or serialized output exceeding the configured size limit. `PersistenceQueueMessageDeserializer`
  rejects null/empty/unaligned buffers, catches Boost exceptions and validates the payload
  version.
- `utils::alignStream()` pads the stream without copying its contents through `str()` and
  rejects a zero alignment.
- The CLI apps use a 3 MiB per-element limit (`QueueApp::MaxRawDataSize`); the library default
  maximum is 3 GiB.

## Status

- AES-CTR Encryption Provider is validated with unit tests, including NIST SP 800-38A
  known-answer vectors for AES-128/192/256-CTR, random-access property tests, counter carry/wrap
  boundary tests in `AES_CTR_Internal`, and header validation for both authenticated and
  unauthenticated/custom-prefix configurations.
- `PersistentQueue::create()` returns `std::expected<PersistentQueue, std::string>`, so
  opening/creating a queue never throws on key, database, metadata or encryption errors;
  applications report the error message and exit cleanly.
- Payload version validation, malformed counter/version metadata, serializer/deserializer
  exception handling, size limits and stream alignment are covered by unit tests.
- `PersistentQueue::fetch()` distinguishes an empty queue (`Empty`) from a failed
  read/deserialization (`Error`); `QueueReader` exits with code `2` on such an error instead of
  looping.
- `QueueAsioDemo` exercises the single-process Boost.Asio callback pattern (single-threaded
  `io_context`, timer producer, posted drain handler) for plaintext and encrypted queues.
- `QueueAsioCoroutineDemo` covers the same flow with `awaitable`/`co_spawn` and
  `co_await boost::asio::post(...)`.
- Deferred design work is tracked in `TODO.md` (independent DB-open metadata,
  authenticated data, master-key rotation and a thread-safe queue wrapper).
- The queue is crash-consistent (atomic batches, big-endian counters) and covered by
  reopen/atomicity tests.
- Compression (`Zlib`, `Lz4`, `Zstd`) is covered by plain/encrypted round-trip and SST-size tests;
  the header/file-lifecycle invariant is covered by an encrypted reopen+append test that checks
  fresh per-file IVs.
- Not yet implemented: data authentication (AEAD), multi-threaded queue access, key rotation,
  and CI configuration.

## Static analysis and license

- `.clang-format` and a conservative `.clang-tidy` configuration are provided.
- The project is licensed under the Apache License, Version 2.0; see `LICENSE`.
