add_library(rocksdb-ep STATIC
    AESBlockCipher.cpp
    AES_CTR_CipherStream.cpp
    AES_CTR_EncryptionProvider.cpp
    AES_CTR_Internal.cpp
)

target_include_directories(rocksdb-ep PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/../include"
)

target_link_libraries(rocksdb-ep PUBLIC
    RocksDB::rocksdb
    spdlog::spdlog
    OpenSSL::Crypto
)
