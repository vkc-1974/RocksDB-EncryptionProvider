# AGENTS.md

## Project overview

`RocksDB-EncryptionProvider` is an AES-CTR Encryption Provider for RocksDB with
a persistent FIFO queue built on top of it. It implements Envelope Encryption using an
arbitrary Data Encryption Key (DEK), which in turn is encrypted with a master key
(Key Encryption Key, or KEK).


## Stack

- C++23 (`CMAKE_CXX_STANDARD 23`)
- CMake >= 3.24
- vcpkg (x64-linux triplet): rocksdb 11.14.0, spdlog 1.17.0, openssl 3.5.10, boost 1.92.0
  (serialization, test, program_options, asio)
- OpenSSL 3.x (EVP AES-CTR), Boost.Asio, Boost.Serialization, Boost.Test, Boost.ProgramOptions, spdlog
- Generator: GNU Make

## Layout

- `include/` — public headers: `AESBlockCipher.h`, `AES_CTR_CipherStream.h`, `AES_CTR_EncryptionProvider.h`,
  `BaseTypes.h`, `BaseUtils.h`, `PersistentQueue.h`
- `src/` — implementations; static library `rocksdb-ep`
  (PUBLIC include dir `${CMAKE_CURRENT_SOURCE_DIR}/../include`, PUBLIC link libs: `RocksDB::rocksdb`,
  `spdlog::spdlog`, `OpenSSL::Crypto`)
- `tests/` — `TestMain.cpp` (Boost.Test runner) and thematic test translation units; target: `TestMain`
- `apps/` — `QueueWriter.cpp`, `QueueReader.cpp`, `QueueAsioDemo.cpp`,
  `QueueAsioCoroutineDemo.cpp`, `PersistenceQueueMessage.h`
  (payload + serializer/deserializer for the persistent queue messages)
- `cmake/utils.cmake`, `CMakeLists.txt`, `CMakePresets.json`, `vcpkg.json`, `README.md`

## Build & test

```
vcpkg install --triplet x64-linux rocksdb=11.14.0 spdlog=1.17.0 openssl=3.5.10 \
    boost-serialization=1.92.0 boost-test=1.92.0 boost-program-options=1.92.0 boost-asio=1.92.0
cmake --preset linux
cmake --build --preset linux
ctest --test-dir build/linux -C Release
```

Binaries: `build/linux/bin/TestMain`, `build/linux/bin/QueueWriter`, `build/linux/bin/QueueReader`,
`build/linux/bin/QueueAsioDemo`, `build/linux/bin/QueueAsioCoroutineDemo`.

## Key API notes

- RocksDB >= 11: use `rocksdb::DB::Open(const Options&, const std::string&, std::unique_ptr<DB>*)`.
  The raw-pointer overload (`DB**`) is removed/legacy and must not be used.
- AES key lengths: 16 (128), 24 (192), 32 (256) bytes; AES block size = 16; CTR IV length = 16.
- AES-CTR implemented via OpenSSL EVP; random access at block level through big-endian block counter in IV.
- `PersistentQueue` (FIFO): HEAD/TAIL counters (`meta:HEAD`, `meta:TAIL`), value keys `queue:{:020}`.
  Persistence queue file path: `<root>/<blob_version>/<queue_name>.db`.
- `PersistentQueue` is single-threaded (external serialization required) and single-process only:
  RocksDB takes an exclusive `LOCK` on the database directory, so multi-process producer/consumer
  use is unsupported.

## Current state / tasks

- AES-CTR Encryption Provider + PersistentQueue implemented and validated (39 CTest tests);
  end-to-end writer/reader and Boost.Asio timer/coroutine demos verified.
- Reader/writer apps and Asio demos implemented (`QueueWriter`, `QueueReader`, `QueueAsioDemo`,
  `QueueAsioCoroutineDemo`).
- Remaining: git commit of the project, EP improvements (per-file keys/IV), further reader/writer work.

## Conventions

- C++23; exceptions must not propagate out of overridden RocksDB encryption-provider methods
  (RocksDB is not exception-safe).
