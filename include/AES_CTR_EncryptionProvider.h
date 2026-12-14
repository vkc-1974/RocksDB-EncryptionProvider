#pragma once

#include "AES_CTR_CipherStream.h"

namespace ROCKSDB_NAMESPACE
{
// AESEncryptionProvider: encryption provider for RocksDB
class AES_CTR_EncryptionProvider: public EncryptionProvider
{
public:

    explicit AES_CTR_EncryptionProvider(const AESBlob& aKey);

    const char* Name() const override;
    size_t GetPrefixLength() const override;
    Status CreateNewPrefix(const std::string& aFName,
                           char* aPrefix,
                           size_t aPrefixLength) const override;
    Status CreateCipherStream(const std::string& aFName,
                              const EnvOptions& aOptions,
                              Slice& aPrefix,
                              BlockAccessCipherStreamPtr_t* aResult) override;
    Status AddCipher(const std::string& aDescriptor,
                     const char* aCipher,
                     size_t aLen,
                     bool aForWrite) override;
private:

    //
    // TBD: Encrypted File Header.
    //      It is put at the front of every file encrypted, can contain unique
    //      encryption to the file
    struct FileEncryptionInfo
    {
        AESBlob key_{};
        AESBlob iv_{};
    };

    static constexpr size_t EncryptionHeaderLength = 1024;
    static constexpr char AESEncryptionProviderName[] = "AES_CTR_EncryptionProvider";
    static constexpr char EncryptionHeaderMagic[] = "Encrypted";
    static constexpr std::size_t EncryptionHeaderMagicLength = sizeof(EncryptionHeaderMagic) - sizeof(EncryptionHeaderMagic[0]);

    static Status GenerateFileKey(const size_t aKeySize, AESBlob& aFileKey);

    Status EncryptFileKey(AESBlob& aFileKey) const;
    Status DecryptFileKey(AESBlob& aFileKey) const;

    Status WriteEncryptionHeader(char* aPrefixBuf,
                                 const std::size_t aPrefixBufLength) const;
    Status ReadEncryptionHeader(const Slice& aPrefix,
                                FileEncryptionInfo& aFileInfoData) const;
    static Status ReadBlob(const char*& aPtr,
                           std::size_t& aRemaining,
                           const AESBlob::BlobUsage aUsage,
                           AESBlob& aResult);
    Status NewAESCTRCipherStream(const FileEncryptionInfo& aFileInfo,
                                 AES_CTR_CipherStreamPtr_t& aResultStream) const;
    AESBlob key_;
};

}  // namespace ROCKSDB_NAMESPACE
