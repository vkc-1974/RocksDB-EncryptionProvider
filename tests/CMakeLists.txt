if (DEFINED ENV{TMPDIR} AND NOT "$ENV{TMPDIR}" STREQUAL "")
  set(default_test_tmpdir "$ENV{TMPDIR}/rocksdb-ep-tests")
else()
  set(default_test_tmpdir "${CMAKE_CURRENT_BINARY_DIR}/tmp")
endif()
set(ROCKSDB_EP_TEST_TMPDIR "${default_test_tmpdir}" CACHE PATH
    "Base directory for isolated RocksDB-EncryptionProvider test data")

add_executable(TestMain
    TestMain.cpp
    BlockCipherTests.cpp
    StreamCipherTests.cpp
    SerializationTests.cpp
    QueueTests.cpp
    EncryptionHeaderTests.cpp
    PersistentQueueTests.cpp
    FeatureTests.cpp
    QueueConfigTests.cpp
)

if (MSVC)
  target_compile_options(TestMain PRIVATE /utf-8)
endif()

target_include_directories(TestMain PRIVATE
    "${PROJECT_SOURCE_DIR}/apps"
    "${PROJECT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_link_libraries(TestMain
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::unit_test_framework
    Boost::program_options
)

set(TEST_SUITES
    Block_Encrypt_Decrypt_test_suite
    Stream_Encrypt_Decrypt_test_suite
    Simple_Serialize_Deserialize_test_suite
    Simple_Persistent_Queue_test_suite
    Cyclic_Simple_Persistent_Queue_test_suite
    Cyclic_Reopen_Persistent_Queue_test_suite
    Cyclic_Reopen_Encrypted_Persistent_Queue_test_suite
    Encryption_Header_Validation_test_suite
    PersistentQueue_Atomicity_test_suite
    PersistentQueue_Create_test_suite
    PersistentQueue_Compression_test_suite
    BaseUtils_test_suite
    AES_CTR_Internal_test_suite
    Encryption_Provider_Options_test_suite
    PersistentQueue_PayloadVersion_test_suite
    PersistenceQueueMessage_Serialization_test_suite
    PersistentQueue_SerializationError_test_suite
    QueueConfig_test_suite
)

set(TEST_ENVIRONMENT)
if (CMAKE_CXX_FLAGS MATCHES "sanitize=address")
  list(APPEND TEST_ENVIRONMENT
      "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp")
endif()

foreach(suite IN LISTS TEST_SUITES)
  set(suite_tmp_dir "${ROCKSDB_EP_TEST_TMPDIR}/${suite}")
  file(MAKE_DIRECTORY "${suite_tmp_dir}")

  add_test(NAME ${suite}
      COMMAND TestMain
              --run_test=${suite}
              --log_level=nothing
              --detect_memory_leaks=0)

  set(suite_environment "${TEST_ENVIRONMENT}")
  list(APPEND suite_environment "TMPDIR=${suite_tmp_dir}")
  set_tests_properties("${suite}" PROPERTIES
      WORKING_DIRECTORY "${suite_tmp_dir}"
      ENVIRONMENT "${suite_environment}")
endforeach()

#
# End-to-end CLI checks. Each scenario owns an isolated database root. The
# wrapper asserts both the exact process exit code and a representative log
# message, while fixtures ensure setup/cleanup ordering under parallel CTest.
#
set(app_test_root "${ROCKSDB_EP_TEST_TMPDIR}/apps")
set(plain_root "${app_test_root}/plain-root")
set(encrypted_root "${app_test_root}/encrypted-root")
set(asio_root "${app_test_root}/asio-root")
set(asio_plain_root "${asio_root}/plain")
set(asio_encrypted_root "${asio_root}/encrypted")
set(asio_coroutine_root "${app_test_root}/asio-coroutine-root")
set(asio_coroutine_plain_root "${asio_coroutine_root}/plain")
set(asio_coroutine_encrypted_root "${asio_coroutine_root}/encrypted")
set(app_work_dir "${app_test_root}/work")
file(MAKE_DIRECTORY "${app_work_dir}")

add_test(NAME QueueApps_Writer_Help
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueWriter>"
            "-DAPP_ARGS=--help"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Usage: QueueWriter [options]"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Writer_Help PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Reader_Help
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--help"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Usage: QueueReader [options]"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Reader_Help PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Asio_Help
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioDemo>"
            "-DAPP_ARGS=--help"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Usage: QueueAsioDemo [options]"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Asio_Help PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_AsioCoroutine_Help
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioCoroutineDemo>"
            "-DAPP_ARGS=--help"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Usage: QueueAsioCoroutineDemo [options]"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_AsioCoroutine_Help PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Plaintext_Writer
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueWriter>"
            "-DAPP_ARGS=--root;${plain_root};--plaintext;--messages;5"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Enqueued [5] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Plaintext_Writer PROPERTIES
    FIXTURES_SETUP queue_apps_plaintext
    RESOURCE_LOCK queue_apps_plaintext_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Plaintext_Reader
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--root;${plain_root};--plaintext"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Processed [5] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Plaintext_Reader PROPERTIES
    FIXTURES_REQUIRED queue_apps_plaintext
    RESOURCE_LOCK queue_apps_plaintext_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Plaintext_Reader_Empty
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--root;${plain_root};--plaintext"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Processed [0] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Plaintext_Reader_Empty PROPERTIES
    FIXTURES_REQUIRED queue_apps_plaintext
    DEPENDS QueueApps_Plaintext_Reader
    RESOURCE_LOCK queue_apps_plaintext_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Plaintext_Cleanup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${plain_root}")
set_tests_properties(QueueApps_Plaintext_Cleanup PROPERTIES
    FIXTURES_CLEANUP queue_apps_plaintext
    DEPENDS QueueApps_Plaintext_Reader_Empty
    RESOURCE_LOCK queue_apps_plaintext_lock)

add_test(NAME QueueApps_Encrypted_Writer
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueWriter>"
            "-DAPP_ARGS=--root;${encrypted_root};--messages;2"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Enqueued [2] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Encrypted_Writer PROPERTIES
    FIXTURES_SETUP queue_apps_encrypted
    RESOURCE_LOCK queue_apps_encrypted_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir};ROCKSDB_EP_QUEUE_PASSPHRASE=e2e-correct-passphrase")

add_test(NAME QueueApps_Encrypted_Wrong_Key
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--root;${encrypted_root}"
            "-DEXPECT_EXIT=1"
            "-DEXPECT_TEXT=Failed to open the persistence queue"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Encrypted_Wrong_Key PROPERTIES
    FIXTURES_REQUIRED queue_apps_encrypted
    RESOURCE_LOCK queue_apps_encrypted_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir};ROCKSDB_EP_QUEUE_PASSPHRASE=e2e-wrong-passphrase")

add_test(NAME QueueApps_Encrypted_Cleanup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${encrypted_root}")
set_tests_properties(QueueApps_Encrypted_Cleanup PROPERTIES
    FIXTURES_CLEANUP queue_apps_encrypted
    DEPENDS QueueApps_Encrypted_Wrong_Key
    RESOURCE_LOCK queue_apps_encrypted_lock)

add_test(NAME QueueApps_Asio_Setup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${asio_root}")
set_tests_properties(QueueApps_Asio_Setup PROPERTIES
    FIXTURES_SETUP queue_apps_asio)

add_test(NAME QueueApps_Asio_Plaintext
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioDemo>"
            "-DAPP_ARGS=--root;${asio_plain_root};--plaintext;--messages;3;--interval-ms;5"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Produced [3] and processed [3] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Asio_Plaintext PROPERTIES
    FIXTURES_REQUIRED queue_apps_asio
    RESOURCE_LOCK queue_apps_asio_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Asio_Encrypted
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioDemo>"
            "-DAPP_ARGS=--root;${asio_encrypted_root};--messages;3;--interval-ms;5"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Produced [3] and processed [3] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Asio_Encrypted PROPERTIES
    FIXTURES_REQUIRED queue_apps_asio
    RESOURCE_LOCK queue_apps_asio_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir};ROCKSDB_EP_QUEUE_PASSPHRASE=asio-e2e-passphrase")

add_test(NAME QueueApps_Asio_Cleanup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${asio_root}")
set_tests_properties(QueueApps_Asio_Cleanup PROPERTIES
    FIXTURES_CLEANUP queue_apps_asio
    DEPENDS "QueueApps_Asio_Plaintext;QueueApps_Asio_Encrypted"
    RESOURCE_LOCK queue_apps_asio_lock)

add_test(NAME QueueApps_AsioCoroutine_Setup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${asio_coroutine_root}")
set_tests_properties(QueueApps_AsioCoroutine_Setup PROPERTIES
    FIXTURES_SETUP queue_apps_asio_coroutine)

add_test(NAME QueueApps_AsioCoroutine_Plaintext
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioCoroutineDemo>"
            "-DAPP_ARGS=--root;${asio_coroutine_plain_root};--plaintext;--messages;3;--interval-ms;5"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Produced [3] and processed [3] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_AsioCoroutine_Plaintext PROPERTIES
    FIXTURES_REQUIRED queue_apps_asio_coroutine
    RESOURCE_LOCK queue_apps_asio_coroutine_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_AsioCoroutine_Encrypted
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueAsioCoroutineDemo>"
            "-DAPP_ARGS=--root;${asio_coroutine_encrypted_root};--messages;3;--interval-ms;5"
            "-DEXPECT_EXIT=0"
            "-DEXPECT_TEXT=Produced [3] and processed [3] messages"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_AsioCoroutine_Encrypted PROPERTIES
    FIXTURES_REQUIRED queue_apps_asio_coroutine
    RESOURCE_LOCK queue_apps_asio_coroutine_lock
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir};ROCKSDB_EP_QUEUE_PASSPHRASE=asio-coroutine-e2e-passphrase")

add_test(NAME QueueApps_AsioCoroutine_Cleanup
    COMMAND "${CMAKE_COMMAND}" -E rm -rf "${asio_coroutine_root}")
set_tests_properties(QueueApps_AsioCoroutine_Cleanup PROPERTIES
    FIXTURES_CLEANUP queue_apps_asio_coroutine
    DEPENDS "QueueApps_AsioCoroutine_Plaintext;QueueApps_AsioCoroutine_Encrypted"
    RESOURCE_LOCK queue_apps_asio_coroutine_lock)

add_test(NAME QueueApps_Plaintext_Passphrase_Conflict
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--root;${app_test_root}/conflict-root;--plaintext;--passphrase-file;${CMAKE_CURRENT_SOURCE_DIR}/missing-passphrase"
            "-DEXPECT_EXIT=1"
            "-DEXPECT_TEXT=mutually exclusive"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Plaintext_Passphrase_Conflict PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")

add_test(NAME QueueApps_Invalid_Log_Level
    COMMAND "${CMAKE_COMMAND}"
            "-DAPP=$<TARGET_FILE:QueueReader>"
            "-DAPP_ARGS=--root;${app_test_root}/invalid-level-root;--plaintext;--log-level;verbose"
            "-DEXPECT_EXIT=1"
            "-DEXPECT_TEXT=Unsupported log level [verbose]"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckApp.cmake")
set_tests_properties(QueueApps_Invalid_Log_Level PROPERTIES
    WORKING_DIRECTORY "${app_work_dir}"
    ENVIRONMENT "TMPDIR=${app_work_dir}")
