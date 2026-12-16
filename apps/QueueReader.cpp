#include <exception>
#include <filesystem>
#include <string>
#include <spdlog/spdlog.h>
#include <boost/program_options.hpp>
#include "PersistenceQueueMessage.h"

namespace po = boost::program_options;

int main(int argc, char* argv[])
{
    try {
        po::options_description sDescription("PersistenceQueueReader");
        sDescription.add_options()
            ("root", po::value<std::string>()->default_value("."), "Root directory of the persistence queue");
        sDescription.add_options()
            ("queue-name", po::value<std::string>()->default_value("fifo_queue"), "Name of the persistence queue");
        sDescription.add_options()
            ("key", po::value<std::string>()->default_value("0123456789ABCDEF"), "AES key of the persistence queue (16/24/32 chars)");
        po::variables_map sVariablesMap;
        po::store(po::parse_command_line(argc, argv, sDescription), sVariablesMap);
        po::notify(sVariablesMap);

        const std::string sRoot = sVariablesMap["root"].as<std::string>();
        const std::string sQueueName = sVariablesMap["queue-name"].as<std::string>();
        const std::string sKeyStr = sVariablesMap["key"].as<std::string>();

        //
        // Note: the binary payload format version is hardcoded for now; the version
        //       is used as a sub-directory name for the persistence queue file
        //
        constexpr std::size_t BlobVersion = 1;
        constexpr std::size_t MaxRawDataSize = 3 * 1024 * 1024;
        constexpr std::size_t Alignment = ROCKSDB_NAMESPACE::AESBlockCipher::BlockSizeValue();

        const std::filesystem::path sQueuePath = std::filesystem::path(sRoot) / std::to_string(BlobVersion) / (sQueueName + ".db");

        ROCKSDB_NAMESPACE::AESBlob sKey(sKeyStr);

        using Queue_t = PersistentQueue<PersistenceQueueMessage,
                                        PersistenceQueueMessageSerializer,
                                        PersistenceQueueMessageDeserializer,
                                        MaxRawDataSize,
                                        Alignment>;

        int sProcessedMessages = 0;
        {
            auto sQueueResult = Queue_t::create(sQueuePath, sKey);
            if (!sQueueResult) {
                spdlog::critical("[{0:s}] Failed to open the persistence queue [{1:s}]: [{2:s}]",
                                 __FUNCTION__,
                                 sQueuePath.string(),
                                 sQueueResult.error());
                return 1;
            }

            Queue_t& sQueue = *sQueueResult;
            while (true) {
                PersistenceQueueMessage sMessage;
                const auto sResult = sQueue.fetch(sMessage);

                if (sResult == Queue_t::FetchResult::Empty) {
                    break;
                }

                if (sResult == Queue_t::FetchResult::Error) {
                    spdlog::critical("[{0:s}] Failed to read the head element from the persistence queue [{1:s}]",
                                     __FUNCTION__,
                                     sQueuePath.string());
                    return 2;
                }

                spdlog::info("[{0:s}] Received persistence queue message [{1:s}]",
                             __FUNCTION__,
                             sMessage.field1_);
                sProcessedMessages++;

                if (sQueue.pop() == false) {
                    spdlog::critical("[{0:s}] Pop from the persistence queue failed", __FUNCTION__);
                    return 3;
                }
            }
        }

        spdlog::info("[{0:s}] Processed [{1:d}] messages from the persistence queue [{2:s}]",
                     __FUNCTION__,
                     sProcessedMessages,
                     sQueuePath.string());
        return 0;
    } catch (const std::exception& aException) {
        spdlog::critical("[main] Unhandled exception: [{0:s}]", aException.what());
        return 1;
    } catch (...) {
        spdlog::critical("[main] Unhandled unknown exception");
        return 1;
    }
}
