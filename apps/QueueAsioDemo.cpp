#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <utility>
#include <boost/asio.hpp>
#include <boost/program_options.hpp>
#include <spdlog/spdlog.h>
#include "QueueConfig.h"

namespace po = boost::program_options;
namespace asio = boost::asio;

namespace
{
/**
 * @brief Timer-driven single-threaded Boost.Asio demo for `PersistentQueue`.
 *
 * A `steady_timer` produces messages: every timer handler enqueues one message
 * and posts a drain handler with `boost::asio::post()`. The drain handler
 * fetches and pops one message. Both handlers run on the same `io_context`
 * thread, so `PersistentQueue` is used without any additional synchronization.
 */
class AsioQueueRunner
{
public:
    /// @brief Outcome of the event loop.
    struct Result
    {
        /// @brief Resulting process exit code.
        QueueApp::ExitCode exitCode = QueueApp::ExitCode::Success;

        /// @brief Number of messages enqueued.
        std::size_t produced = 0;

        /// @brief Number of messages fetched and popped.
        std::size_t processed = 0;
    };

    /**
     * @brief Creates the runner.
     *
     * @param[in] aQueue    Open queue used by all handlers.
     * @param[in] aMessages Number of messages to produce.
     * @param[in] aInterval Timer interval between messages.
     */
    AsioQueueRunner(QueueApp::Queue_t& aQueue,
                    const std::size_t aMessages,
                    const std::chrono::milliseconds aInterval)
        : queue_(aQueue),
          messages_(aMessages),
          interval_(aInterval),
          timer_(ioContext_)
    {
    }

    /**
     * @brief Runs the Asio event loop until all messages are produced and drained.
     *
     * @return Produced/processed counters and the resulting exit code.
     */
    Result Run()
    {
        if (messages_ > 0) {
            ScheduleNext();
        }

        ioContext_.run();

        if (failure_ != QueueApp::ExitCode::Success) {
            return {failure_, produced_, processed_};
        }

        if (produced_ != messages_) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "Produced a different number of messages than requested");
            return {failure_, produced_, processed_};
        }

        if (processed_ != produced_) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "Processed a different number of messages than produced");
            return {failure_, produced_, processed_};
        }

        if (!queue_.empty()) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "The queue is not empty after all messages were processed");
            return {failure_, produced_, processed_};
        }

        return {QueueApp::ExitCode::Success, produced_, processed_};
    }

private:
    /**
     * @brief Builds the demo message for a queue position.
     *
     * @param[in] aIndex Zero-based message index.
     *
     * @return Message populated with deterministic demo values.
     */
    static PersistenceQueueMessage MakeMessage(const std::size_t aIndex)
    {
        PersistenceQueueMessage sMessage;
        sMessage.field1_ = "asio-message";
        sMessage.field2_ = "A-B-C-D-E-F";
        sMessage.field3_ = 11223344 + aIndex;
        sMessage.field4_ = 0.111222 + static_cast<double>(aIndex);
        sMessage.field5_ = static_cast<std::int16_t>(aIndex);
        return sMessage;
    }

    /// @brief Arms the timer for the next message.
    void ScheduleNext()
    {
        timer_.expires_after(interval_);
        timer_.async_wait([this](const boost::system::error_code& aError) {
            OnTimer(aError);
        });
    }

    /**
     * @brief Handles one timer tick.
     *
     * Enqueues one message and posts a drain handler. The next timer tick is
     * scheduled only after the current message was successfully enqueued, so a
     * slow disk does not cause a burst of catch-up timer events.
     *
     * @param[in] aError Timer completion error.
     */
    void OnTimer(const boost::system::error_code& aError)
    {
        if (failure_ != QueueApp::ExitCode::Success) {
            return;
        }

        try {
            //
            // Note: Timer cancellation (e.g. during shutdown) is a normal
            //       lifecycle event, not an error; do not reschedule the timer
            //       or fail the event loop.
            if (aError == asio::error::operation_aborted) {
                spdlog::debug("[{0:s}] Timer wait cancelled", __FUNCTION__);
                return;
            }

            if (aError) {
                Fail(QueueApp::ExitCode::GeneralError,
                     "Timer wait failed: " + aError.message());
                return;
            }

            if (produced_ >= messages_) {
                Fail(QueueApp::ExitCode::GeneralError,
                     "Timer fired after all requested messages were produced");
                return;
            }

            const PersistenceQueueMessage sMessage = MakeMessage(produced_);
            if (queue_.enqueue(sMessage) == false) {
                Fail(QueueApp::ExitCode::OperationFailed, "Enqueue failed");
                return;
            }
            ++produced_;

            //
            // Note: `post()` guarantees that the drain handler runs in a later
            //       event-loop turn instead of recursively inside this timer
            //       handler.
            asio::post(ioContext_, [this] {
                OnDrain();
            });

            if (produced_ < messages_) {
                ScheduleNext();
            }
        } catch (const std::exception& aException) {
            Fail(QueueApp::ExitCode::GeneralError,
                 std::string("Exception in timer handler: ") + aException.what());
        } catch (...) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "Unknown exception in timer handler");
        }
    }

    /**
     * @brief Processes and removes one message in a separate event-loop turn.
     *
     * The message is fetched without removing it. The log call simulates
     * message processing/delivery (for example, sending telemetry to a remote
     * server). `pop()` is called only after processing succeeds, so a failed
     * processing attempt leaves the head message in the queue for a later retry
     * and preserves the queue's at-least-once delivery semantics.
     */
    void OnDrain()
    {
        if (failure_ != QueueApp::ExitCode::Success) {
            return;
        }

        try {
            PersistenceQueueMessage sMessage;
            const auto sFetchResult = queue_.fetch(sMessage);

            if (sFetchResult == QueueApp::Queue_t::FetchResult::Empty) {
                Fail(QueueApp::ExitCode::GeneralError,
                     "The queue became empty before the posted drain handler ran");
                return;
            }

            if (sFetchResult == QueueApp::Queue_t::FetchResult::Error) {
                Fail(QueueApp::ExitCode::DataError,
                     "Failed to fetch the head element from the persistence queue");
                return;
            }

            //
            // Note: This log call simulates processing the head message, for
            //       example sending telemetry data to a remote server. In a
            //       real application the message is removed only after
            //       processing succeeds (e.g. in the success callback of the
            //       send operation). On failure `pop()` is not called, so the
            //       message stays at the head of the queue until the next
            //       attempt.
            spdlog::info("[{0:s}] Received persistence queue message [{1:s}-{2:s}-{3:d}-{4:f}-{5:d}]",
                         __FUNCTION__,
                         sMessage.field1_,
                         sMessage.field2_,
                         sMessage.field3_,
                         sMessage.field4_,
                         sMessage.field5_);

            if (queue_.pop() == false) {
                Fail(QueueApp::ExitCode::OperationFailed, "Pop failed");
                return;
            }
            ++processed_;
        } catch (const std::exception& aException) {
            Fail(QueueApp::ExitCode::GeneralError,
                 std::string("Exception in drain handler: ") + aException.what());
        } catch (...) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "Unknown exception in drain handler");
        }
    }

    /**
     * @brief Records the first failure and stops the event loop.
     *
     * @param[in] aExitCode Exit code associated with the failure.
     * @param[in] aMessage  Human-readable error message.
     */
    void Fail(const QueueApp::ExitCode aExitCode, std::string aMessage)
    {
        if (failure_ != QueueApp::ExitCode::Success) {
            return;
        }

        failure_ = aExitCode;
        error_ = std::move(aMessage);
        spdlog::critical("[{0:s}] {1:s}", __FUNCTION__, error_);
        ioContext_.stop();
    }

    /// @brief Queue used by all handlers.
    QueueApp::Queue_t& queue_;

    /// @brief Number of messages to produce.
    const std::size_t messages_;

    /// @brief Delay between timer ticks.
    const std::chrono::milliseconds interval_;

    /// @brief Single-threaded event loop shared by timer and drain handlers.
    asio::io_context ioContext_;

    /// @brief Timer producing the demo messages.
    asio::steady_timer timer_;

    /// @brief Number of messages successfully enqueued.
    std::size_t produced_ = 0;

    /// @brief Number of messages successfully fetched and popped.
    std::size_t processed_ = 0;

    /// @brief First asynchronous failure, if any.
    QueueApp::ExitCode failure_ = QueueApp::ExitCode::Success;

    /// @brief Human-readable description of the first asynchronous failure.
    std::string error_;
};

/**
 * @brief Runs the Boost.Asio queue demo application.
 *
 * @param[in] argc Command-line argument count.
 * @param[in] argv Command-line argument vector.
 *
 * @return Process exit code (see `QueueApp::ExitCode`).
 */
int Run(int argc, char* argv[])
{
    po::options_description sDescription("QueueAsioDemo");
    QueueApp::AddCommonOptions(sDescription);
    sDescription.add_options()
        ("messages",
         po::value<int>()->default_value(10),
         "Number of messages to enqueue")
        ("interval-ms",
         po::value<int>()->default_value(100),
         "Timer interval between messages in milliseconds");

    po::variables_map sVariablesMap;
    po::store(po::parse_command_line(argc, argv, sDescription), sVariablesMap);
    po::notify(sVariablesMap);

    if (sVariablesMap.count("help") != 0) {
        std::cout << "Usage: QueueAsioDemo [options]\n\n" << sDescription << std::endl;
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
    const int sMessages = sVariablesMap["messages"].as<int>();
    const int sIntervalMs = sVariablesMap["interval-ms"].as<int>();
    const std::string sPassphraseFile = sVariablesMap["passphrase-file"].as<std::string>();
    const bool sPlaintext = sVariablesMap["plaintext"].as<bool>();

    if (sMessages < 0) {
        spdlog::critical("[{0:s}] Invalid message count [{1:d}]", __FUNCTION__, sMessages);
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    if (sIntervalMs <= 0) {
        spdlog::critical("[{0:s}] Invalid timer interval [{1:d}] ms", __FUNCTION__, sIntervalMs);
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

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

    QueueApp::Queue_t& sQueue = *sQueueResult;
    if (!sQueue.empty()) {
        spdlog::critical("[{0:s}] The persistence queue [{1:s}] must be empty before starting the demo",
                         __FUNCTION__,
                         sQueuePath.string());
        const bool sClosed = sQueue.close();
        if (!sClosed) {
            spdlog::critical("[{0:s}] Failed to flush and close the persistence queue [{1:s}]",
                             __FUNCTION__,
                             sQueuePath.string());
            return static_cast<int>(QueueApp::ExitCode::OperationFailed);
        }
        return static_cast<int>(QueueApp::ExitCode::GeneralError);
    }

    AsioQueueRunner::Result sResult;
    {
        AsioQueueRunner sRunner(sQueue,
                                static_cast<std::size_t>(sMessages),
                                std::chrono::milliseconds(sIntervalMs));
        sResult = sRunner.Run();
    }

    if (!sQueue.close()) {
        spdlog::critical("[{0:s}] Failed to flush and close the persistence queue [{1:s}]",
                         __FUNCTION__,
                         sQueuePath.string());
        if (sResult.exitCode == QueueApp::ExitCode::Success) {
            sResult.exitCode = QueueApp::ExitCode::OperationFailed;
        }
    }

    if (sResult.exitCode != QueueApp::ExitCode::Success) {
        return static_cast<int>(sResult.exitCode);
    }

    spdlog::info("[{0:s}] Produced [{1:d}] and processed [{2:d}] messages from the persistence queue [{3:s}]",
                 __FUNCTION__,
                 sResult.produced,
                 sResult.processed,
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
