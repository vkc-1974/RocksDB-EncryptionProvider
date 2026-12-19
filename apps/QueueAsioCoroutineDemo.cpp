#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/redirect_error.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/this_coro.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/program_options.hpp>
#include <boost/system/error_code.hpp>
#include <spdlog/spdlog.h>
#include "QueueConfig.h"

namespace po = boost::program_options;
namespace asio = boost::asio;

namespace
{
/**
 * @brief Error carrying the process exit code for a failed coroutine step.
 *
 * The exception is caught by the `co_spawn()` completion handler, which
 * converts it into the runner's `Result`.
 */
class DemoFailure final: public std::runtime_error
{
public:
    /**
     * @brief Creates a failure with its associated process exit code.
     *
     * @param[in] aExitCode Exit code to report.
     * @param[in] aMessage  Human-readable error description.
     */
    DemoFailure(const QueueApp::ExitCode aExitCode, std::string aMessage)
        : std::runtime_error(std::move(aMessage)),
          exitCode_(aExitCode)
    {
    }

    /**
     * @brief Returns the process exit code associated with this failure.
     *
     * @return Process exit code to report.
     */
    QueueApp::ExitCode ExitCode() const noexcept
    {
        return exitCode_;
    }

private:
    /// @brief Process exit code associated with this failure.
    QueueApp::ExitCode exitCode_;
};

/**
 * @brief Timer-driven single-threaded Boost.Asio coroutine demo for
 *        `PersistentQueue`.
 *
 * A `steady_timer` produces messages. The coroutine waits for every timer
 * tick, enqueues one message, yields to a separate event-loop turn with
 * `boost::asio::post()`, then fetches, processes and pops the message. All
 * queue calls run on the same `io_context` thread, so `PersistentQueue` is
 * used without additional synchronization.
 */
class CoroutineQueueRunner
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
     * @param[in] aQueue    Open queue used by the coroutine.
     * @param[in] aMessages Number of messages to produce.
     * @param[in] aInterval Timer interval between messages.
     */
    CoroutineQueueRunner(QueueApp::Queue_t& aQueue,
                         const std::size_t aMessages,
                         const std::chrono::milliseconds aInterval)
        : queue_(aQueue),
          messages_(aMessages),
          interval_(aInterval)
    {
    }

    /**
     * @brief Runs the Asio event loop until all messages are produced and drained.
     *
     * @return Produced/processed counters and the resulting exit code.
     */
    Result Run()
    {
        asio::co_spawn(ioContext_,
                       RunCoroutine(),
                       [this](const std::exception_ptr& aException) {
                           OnComplete(aException);
                       });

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
        sMessage.field1_ = "asio-coroutine-message";
        sMessage.field2_ = "A-B-C-D-E-F";
        sMessage.field3_ = 11223344 + aIndex;
        sMessage.field4_ = 0.111222 + static_cast<double>(aIndex);
        sMessage.field5_ = static_cast<std::int16_t>(aIndex);
        return sMessage;
    }

    /**
     * @brief Produces and drains messages sequentially in a coroutine.
     *
     * Timer cancellation is treated as a normal shutdown signal. Any other
     * timer error or queue failure is reported as an exception, which is
     * converted into a failure by `OnComplete()`.
     */
    asio::awaitable<void> RunCoroutine()
    {
        const auto sExecutor = co_await asio::this_coro::executor;
        asio::steady_timer sTimer(sExecutor);

        for (std::size_t sIndex = 0; sIndex < messages_; ++sIndex) {
            sTimer.expires_after(interval_);

            boost::system::error_code sError;
            co_await sTimer.async_wait(
                asio::redirect_error(asio::use_awaitable, sError));

            //
            // Note: Timer cancellation (e.g. during shutdown) is a normal
            //       lifecycle event, not an error. The final invariant checks
            //       in Run() still reject an incomplete demo run.
            if (sError == asio::error::operation_aborted) {
                spdlog::debug("[{0:s}] Timer wait cancelled", __FUNCTION__);
                co_return;
            }

            if (sError) {
                throw DemoFailure(
                    QueueApp::ExitCode::GeneralError,
                    "Timer wait failed: " + sError.message());
            }

            const PersistenceQueueMessage sMessage = MakeMessage(sIndex);
            if (queue_.enqueue(sMessage) == false) {
                throw DemoFailure(QueueApp::ExitCode::OperationFailed,
                                  "Enqueue failed");
            }
            ++produced_;

            //
            // Note: `post()` yields to a later event-loop turn instead of
            //       processing the message recursively inside the timer step.
            co_await asio::post(sExecutor, asio::use_awaitable);

            PersistenceQueueMessage sFetchedMessage;
            const auto sFetchResult = queue_.fetch(sFetchedMessage);

            if (sFetchResult == QueueApp::Queue_t::FetchResult::Empty) {
                throw DemoFailure(
                    QueueApp::ExitCode::GeneralError,
                    "The queue became empty before the posted drain step ran");
            }

            if (sFetchResult == QueueApp::Queue_t::FetchResult::Error) {
                throw DemoFailure(
                    QueueApp::ExitCode::DataError,
                    "Failed to fetch the head element from the persistence queue");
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
                         sFetchedMessage.field1_,
                         sFetchedMessage.field2_,
                         sFetchedMessage.field3_,
                         sFetchedMessage.field4_,
                         sFetchedMessage.field5_);

            if (queue_.pop() == false) {
                throw DemoFailure(QueueApp::ExitCode::OperationFailed,
                                  "Pop failed");
            }
            ++processed_;
        }
    }

    /**
     * @brief Converts a coroutine exception into a runner failure.
     *
     * @param[in] aException Exception thrown by the coroutine, or empty on
     *                       successful completion.
     */
    void OnComplete(const std::exception_ptr& aException)
    {
        if (!aException) {
            return;
        }

        try {
            std::rethrow_exception(aException);
        } catch (const DemoFailure& aFailure) {
            Fail(aFailure.ExitCode(), aFailure.what());
        } catch (const std::exception& aExceptionObject) {
            Fail(QueueApp::ExitCode::GeneralError, aExceptionObject.what());
        } catch (...) {
            Fail(QueueApp::ExitCode::GeneralError,
                 "Unknown exception in coroutine");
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

    /// @brief Queue used by the coroutine.
    QueueApp::Queue_t& queue_;

    /// @brief Number of messages to produce.
    const std::size_t messages_;

    /// @brief Delay between timer ticks.
    const std::chrono::milliseconds interval_;

    /// @brief Single-threaded event loop running the coroutine.
    asio::io_context ioContext_;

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
 * @brief Runs the Boost.Asio coroutine queue demo application.
 *
 * @param[in] argc Command-line argument count.
 * @param[in] argv Command-line argument vector.
 *
 * @return Process exit code (see `QueueApp::ExitCode`).
 */
int Run(int argc, char* argv[])
{
    po::options_description sDescription("QueueAsioCoroutineDemo");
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
        std::cout << "Usage: QueueAsioCoroutineDemo [options]\n\n"
                  << sDescription << std::endl;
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

    CoroutineQueueRunner::Result sResult;
    {
        CoroutineQueueRunner sRunner(sQueue,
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
