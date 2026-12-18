#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <spdlog/spdlog.h>
#include <boost/program_options.hpp>
#include "QueueConfig.h"

namespace po = boost::program_options;

namespace
{
/**
 * @brief Runs the queue reader application.
 *
 * @param[in] argc Command-line argument count.
 * @param[in] argv Command-line argument vector.
 *
 * @return Process exit code (see `QueueApp::ExitCode`).
 */
int Run(int argc, char* argv[])
{
    po::options_description sDescription("PersistenceQueueReader");
    QueueApp::AddCommonOptions(sDescription);

    po::variables_map sVariablesMap;
    po::store(po::parse_command_line(argc, argv, sDescription), sVariablesMap);
    po::notify(sVariablesMap);

    if (sVariablesMap.count("help") != 0) {
        std::cout << "Usage: QueueReader [options]\n\n" << sDescription << std::endl;
        return static_cast<int>(QueueApp::ExitCode::Success);
    }

    auto sLoggingResult = QueueApp::ConfigureLogging(
        sVariablesMap["log-level"].as<std::string>());
    if (!sLoggingResult) {
        spdlog::critical("[{0:s}] {1:s}", __FUNCTION__, sLoggingResult.error());
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    const std::string sRoot = sVariablesMap["root"].as<std::string>();
    const std::string sQueueName = sVariablesMap["queue-name"].as<std::string>();
    const std::string sPassphraseFile = sVariablesMap["passphrase-file"].as<std::string>();
    const bool sPlaintext = sVariablesMap["plaintext"].as<bool>();

    auto sKeyResult = QueueApp::ResolveQueueKey(sPlaintext, sPassphraseFile);
    if (!sKeyResult) {
        spdlog::critical("[{0:s}] Failed to configure queue key: [{1:s}]",
                         __FUNCTION__,
                         sKeyResult.error());
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    const std::filesystem::path sQueuePath =
        QueueApp::BuildQueuePath(sRoot, sQueueName);
    auto sDirectoryResult = QueueApp::EnsureParentDirectory(sQueuePath);
    if (!sDirectoryResult) {
        spdlog::critical("[{0:s}] {1:s}", __FUNCTION__, sDirectoryResult.error());
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    const PersistentQueueOptions sQueueOptions = QueueApp::MakeQueueOptions();
    auto sQueueResult = QueueApp::Queue_t::create(sQueuePath,
                                                  *sKeyResult,
                                                  sQueueOptions);
    if (!sQueueResult) {
        spdlog::critical("[{0:s}] Failed to open the persistence queue [{1:s}]: [{2:s}]",
                         __FUNCTION__,
                         sQueuePath.string(),
                         sQueueResult.error());
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    int sProcessedMessages = 0;
    {
        QueueApp::Queue_t& sQueue = *sQueueResult;
        while (true) {
            PersistenceQueueMessage sMessage;
            const auto sResult = sQueue.fetch(sMessage);

            if (sResult == QueueApp::Queue_t::FetchResult::Empty) {
                break;
            }

            if (sResult == QueueApp::Queue_t::FetchResult::Error) {
                spdlog::critical("[{0:s}] Failed to read the head element from the persistence queue [{1:s}]",
                                 __FUNCTION__,
                                 sQueuePath.string());
                return static_cast<int>(QueueApp::ExitCode::DataError);
            }

            spdlog::info("[{0:s}] Received persistence queue message [{1:s}-{2:s}-{3:d}-{4:f}-{5:d}]",
                         __FUNCTION__,
                         sMessage.field1_,
                         sMessage.field2_,
                         sMessage.field3_,
                         sMessage.field4_,
                         sMessage.field5_);
            sProcessedMessages++;

            if (sQueue.pop() == false) {
                spdlog::critical("[{0:s}] Pop from the persistence queue failed", __FUNCTION__);
                return static_cast<int>(QueueApp::ExitCode::OperationFailed);
            }
        }
        if (!sQueue.close()) {
            spdlog::critical("[{0:s}] Failed to flush and close the persistence queue [{1:s}]",
                             __FUNCTION__,
                             sQueuePath.string());
            return static_cast<int>(QueueApp::ExitCode::OperationFailed);
        }
    }

    spdlog::info("[{0:s}] Processed [{1:d}] messages from the persistence queue [{2:s}]",
                 __FUNCTION__,
                 sProcessedMessages,
                 sQueuePath.string());
    return static_cast<int>(QueueApp::ExitCode::Success);
}
} // namespace

int main(int argc, char* argv[])
{
    try {
        QueueApp::InitializeLogging();
        return Run(argc, argv);
    } catch (const std::exception& aException) {
        spdlog::critical("[main] Unhandled exception: [{0:s}]", aException.what());
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    } catch (...) {
        spdlog::critical("[main] Unhandled unknown exception");
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }
}
