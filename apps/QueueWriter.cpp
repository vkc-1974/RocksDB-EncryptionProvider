#include <filesystem>
#include <string>
#include <spdlog/spdlog.h>
#include <boost/program_options.hpp>
#include "PersistenceQueueMessage.h"

namespace po = boost::program_options;

int main(int argc, char* argv[])
{
    po::options_description sDescription("PersistenceQueueWriter");
    sDescription.add_options()
        ("root", po::value<std::string>()->default_value("."), "Root directory of the persistence queue");
    sDescription.add_options()
        ("queue-name", po::value<std::string>()->default_value("fifo_queue"), "Name of the persistence queue");
    sDescription.add_options()
        ("messages", po::value<int>()->default_value(10), "Number of messages to enqueue");
    sDescription.add_options()
        ("key", po::value<std::string>()->default_value("0123456789ABCDEF"), "AES key of the persistence queue (16/24/32 chars)");
    po::variables_map sVariablesMap;
    po::store(po::parse_command_line(argc, argv, sDescription), sVariablesMap);
    po::notify(sVariablesMap);

    const std::string sRoot = sVariablesMap["root"].as<std::string>();
    const std::string sQueueName = sVariablesMap["queue-name"].as<std::string>();
    const int sMessages = sVariablesMap["messages"].as<int>();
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
        for (int sIdx = 0; sIdx < sMessages; sIdx++) {
            PersistenceQueueMessage sMessage;
            sMessage.field1_ = "message-";
            sMessage.field2_ = "A-B-C-D-E-F";
            sMessage.field3_ = 11223344 + sIdx;
            sMessage.field4_ = 0.111222 + sIdx;
            sMessage.field5_ = static_cast<std::int16_t>(sIdx);

            if (sQueue.enqueue(sMessage) == false) {
                spdlog::critical("[{0:s}] Enqueue failed", __FUNCTION__);
                return 1;
            }
        }
    }

    spdlog::info("[{0:s}] Enqueued [{1:d}] messages to the persistence queue [{2:s}]",
                 __FUNCTION__,
                 sMessages,
                 sQueuePath.string());
    return 0;
}
