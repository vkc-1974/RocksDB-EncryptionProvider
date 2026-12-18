#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <utility>
#include "QueueConfig.h"

namespace
{
class TempDirectory
{
public:
    TempDirectory()
    {
        static std::uint64_t sNext = 0;
        const auto sStamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path_ = std::filesystem::temp_directory_path() /
            ("rocksdb-ep-queue-config-" + std::to_string(sStamp) + "-" +
             std::to_string(++sNext));
        std::filesystem::create_directories(path_);
    }

    ~TempDirectory()
    {
        std::error_code sError;
        std::filesystem::remove_all(path_, sError);
    }

    const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

void SetEnvironment(const char* aName, const char* aValue)
{
#if defined(_WIN32)
    _putenv_s(aName, aValue != nullptr ? aValue : "");
#else
    if (aValue != nullptr) {
        ::setenv(aName, aValue, 1);
    } else {
        ::unsetenv(aName);
    }
#endif
}

struct EnvironmentGuard
{
    explicit EnvironmentGuard(const char* aName)
        : name(aName)
    {
        const char* sExisting = std::getenv(aName);
        if (sExisting != nullptr) {
            oldValue = sExisting;
            wasSet = true;
        }
    }

    ~EnvironmentGuard()
    {
        SetEnvironment(name.c_str(), wasSet ? oldValue.c_str() : nullptr);
    }

    std::string name;
    std::string oldValue;
    bool wasSet = false;
};
} // namespace

BOOST_AUTO_TEST_SUITE(QueueConfig_test_suite);

BOOST_AUTO_TEST_CASE(test_build_queue_path_and_parent_directory)
{
    TempDirectory sTemp;
    const auto sQueuePath = QueueApp::BuildQueuePath(
        (sTemp.path() / "root").string(), "work-items");
    BOOST_CHECK_EQUAL(sQueuePath.filename().string(), "work-items.db");
    BOOST_CHECK_EQUAL(sQueuePath.parent_path().filename().string(),
                      std::to_string(PersistenceQueueMessage::PayloadVersion));

    const auto sCreated = QueueApp::EnsureParentDirectory(sQueuePath);
    BOOST_REQUIRE(sCreated.has_value());
    BOOST_CHECK(std::filesystem::is_directory(sQueuePath.parent_path()));
    BOOST_CHECK(QueueApp::EnsureParentDirectory(sQueuePath).has_value());

    const auto sBlocker = sTemp.path() / "not-a-directory";
    {
        std::ofstream sOutput(sBlocker);
        sOutput << "file";
    }
    const auto sImpossible = QueueApp::EnsureParentDirectory(sBlocker / "queue.db");
    BOOST_CHECK(sImpossible.has_value() == false);
}

BOOST_AUTO_TEST_CASE(test_read_passphrase_file_validation_and_newlines)
{
    TempDirectory sTemp;
    const auto sMissing = QueueApp::ReadPassphraseFile(sTemp.path() / "missing.passphrase");
    BOOST_CHECK(sMissing.has_value() == false);

    const auto sEmptyPath = sTemp.path() / "empty.passphrase";
    std::ofstream(sEmptyPath, std::ios::binary);
    const auto sEmpty = QueueApp::ReadPassphraseFile(sEmptyPath);
    BOOST_CHECK(sEmpty.has_value() == false);

    const auto sLargePath = sTemp.path() / "large.passphrase";
    {
        std::ofstream sOutput(sLargePath, std::ios::binary);
        sOutput << std::string(QueueApp::MaxPassphraseLength + 1, 'x');
    }
    const auto sLarge = QueueApp::ReadPassphraseFile(sLargePath);
    BOOST_CHECK(sLarge.has_value() == false);

    const auto sValidPath = sTemp.path() / "valid.passphrase";
    {
        std::ofstream sOutput(sValidPath, std::ios::binary);
        sOutput << "correct horse\r\n";
    }
    const auto sValid = QueueApp::ReadPassphraseFile(sValidPath);
    BOOST_REQUIRE(sValid.has_value());
    BOOST_CHECK_EQUAL(*sValid, "correct horse");
}

BOOST_AUTO_TEST_CASE(test_environment_passphrase_is_taken_once)
{
    EnvironmentGuard sGuard(QueueApp::PassphraseEnvironmentVariable);
    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, nullptr);
    auto sUnset = QueueApp::TakeEnvironmentPassphrase();
    BOOST_REQUIRE(sUnset.has_value());
    BOOST_CHECK(sUnset->has_value() == false);

    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, "one-time-passphrase");
    auto sTaken = QueueApp::TakeEnvironmentPassphrase();
    BOOST_REQUIRE(sTaken.has_value());
    BOOST_REQUIRE(sTaken->has_value());
    BOOST_CHECK_EQUAL(**sTaken, "one-time-passphrase");
    BOOST_CHECK(std::getenv(QueueApp::PassphraseEnvironmentVariable) == nullptr);

    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, "");
    auto sEmpty = QueueApp::TakeEnvironmentPassphrase();
    BOOST_CHECK(sEmpty.has_value() == false);
    BOOST_CHECK(std::getenv(QueueApp::PassphraseEnvironmentVariable) == nullptr);
}

BOOST_AUTO_TEST_CASE(test_key_derivation_and_source_selection)
{
    const auto sKey1 = QueueApp::DeriveKey("alpha-passphrase");
    const auto sKey2 = QueueApp::DeriveKey("alpha-passphrase");
    const auto sOtherKey = QueueApp::DeriveKey("beta-passphrase");
    BOOST_REQUIRE(sKey1.has_value());
    BOOST_REQUIRE(sKey2.has_value());
    BOOST_REQUIRE(sOtherKey.has_value());
    BOOST_CHECK_EQUAL(sKey1->getLength(), QueueApp::DerivedKeyLength);
    BOOST_CHECK(sKey1->getBlob() == sKey2->getBlob());
    BOOST_CHECK(sKey1->getBlob() != sOtherKey->getBlob());

    EnvironmentGuard sGuard(QueueApp::PassphraseEnvironmentVariable);
    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, nullptr);
    auto sPlain = QueueApp::ResolveQueueKey(true, "");
    BOOST_REQUIRE(sPlain.has_value());
    BOOST_CHECK(sPlain->empty());

    TempDirectory sTemp;
    const auto sPassphraseFile = sTemp.path() / "passphrase.txt";
    {
        std::ofstream sOutput(sPassphraseFile, std::ios::binary);
        sOutput << "alpha-passphrase\n";
    }
    auto sFromFile = QueueApp::ResolveQueueKey(false, sPassphraseFile.string());
    BOOST_REQUIRE(sFromFile.has_value());
    BOOST_CHECK(sFromFile->getBlob() == sKey1->getBlob());

    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, "alpha-passphrase");
    auto sFromEnvironment = QueueApp::ResolveQueueKey(false, "");
    BOOST_REQUIRE(sFromEnvironment.has_value());
    BOOST_CHECK(sFromEnvironment->getBlob() == sKey1->getBlob());

    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, "alpha-passphrase");
    auto sConflict = QueueApp::ResolveQueueKey(false, sPassphraseFile.string());
    BOOST_CHECK(sConflict.has_value() == false);
    BOOST_CHECK(std::getenv(QueueApp::PassphraseEnvironmentVariable) == nullptr);

    SetEnvironment(QueueApp::PassphraseEnvironmentVariable, "alpha-passphrase");
    auto sPlainConflict = QueueApp::ResolveQueueKey(true, "");
    BOOST_CHECK(sPlainConflict.has_value() == false);
    BOOST_CHECK(std::getenv(QueueApp::PassphraseEnvironmentVariable) == nullptr);

    std::string sSensitive = "sensitive passphrase";
    QueueApp::SecureWipe(sSensitive);
    BOOST_CHECK(sSensitive.empty());
}

BOOST_AUTO_TEST_CASE(test_log_level_resolution_and_configuration)
{
    auto sDefault = QueueApp::ResolveLogLevel("", "");
    BOOST_REQUIRE(sDefault.has_value());
    BOOST_CHECK_EQUAL(*sDefault, "info");

    auto sEnvironment = QueueApp::ResolveLogLevel("", "debug");
    BOOST_REQUIRE(sEnvironment.has_value());
    BOOST_CHECK_EQUAL(*sEnvironment, "debug");

    auto sExplicit = QueueApp::ResolveLogLevel("warn", "debug");
    BOOST_REQUIRE(sExplicit.has_value());
    BOOST_CHECK_EQUAL(*sExplicit, "warn");
    BOOST_CHECK(QueueApp::ResolveLogLevel("verbose", "").has_value() == false);

    EnvironmentGuard sGuard(QueueApp::LogLevelEnvironmentVariable);
    SetEnvironment(QueueApp::LogLevelEnvironmentVariable, "error");
    BOOST_REQUIRE(QueueApp::ConfigureLogging("").has_value());
    BOOST_REQUIRE(spdlog::get("rocksdb-ep") != nullptr);
    BOOST_CHECK(spdlog::get("rocksdb-ep")->level() == spdlog::level::err);
    BOOST_REQUIRE(QueueApp::ConfigureLogging("trace").has_value());
    BOOST_CHECK(spdlog::get("rocksdb-ep")->level() == spdlog::level::trace);
    BOOST_CHECK(QueueApp::ConfigureLogging("verbose").has_value() == false);
}

BOOST_AUTO_TEST_SUITE_END();
