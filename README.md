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
- Install dependencies:
  - `vcpkg install --triplet x64-linux rocksdb=11.14.0 spdlog=1.17.0 openssl=3.5.10 boost-serialization=1.92.0 boost-test=1.92.0 boost-program-options=1.92.0`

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

- AES-CTR Encryption Provider is validated with unit tests.
- Reader / Writer applications are under development / validated end to end.
