add_executable(UnitTest_001
    UnitTest_001.cpp
    FeatureTests.cpp
)

if (MSVC)
  target_compile_options(UnitTest_001 PRIVATE /utf-8)
endif()

target_include_directories(UnitTest_001 PRIVATE
    ${PROJECT_SOURCE_DIR}/apps
    ${PROJECT_SOURCE_DIR}/src
)

target_link_libraries(UnitTest_001
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::unit_test_framework
)

#
# Register every Boost.Test suite as a separate CTest test, so failures are
# reported per suite. Queue-based suites share the same on-disk databases and
# therefore must not run concurrently.
#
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
)

set(SERIAL_TEST_SUITES
    Simple_Persistent_Queue_test_suite
    Cyclic_Simple_Persistent_Queue_test_suite
    Cyclic_Reopen_Persistent_Queue_test_suite
    Cyclic_Reopen_Encrypted_Persistent_Queue_test_suite
    PersistentQueue_Atomicity_test_suite
    PersistentQueue_Create_test_suite
    PersistentQueue_Compression_test_suite
    Encryption_Provider_Options_test_suite
    PersistentQueue_PayloadVersion_test_suite
    PersistentQueue_SerializationError_test_suite
)

foreach(suite IN LISTS TEST_SUITES)
  add_test(NAME ${suite}
      COMMAND UnitTest_001
              --run_test=${suite}
              --log_level=nothing
              --detect_memory_leaks=0)

  if (suite IN_LIST SERIAL_TEST_SUITES)
    set_tests_properties(${suite} PROPERTIES RUN_SERIAL TRUE)
  endif()
endforeach()

#
# OpenSSL allocates thread-local state on RocksDB's long-lived background
# worker threads. Those allocations are not project leaks, so suppress only
# those two OpenSSL frames for AddressSanitizer/LeakSanitizer runs.
#
if (CMAKE_CXX_FLAGS MATCHES "sanitize=address")
  set_tests_properties(${TEST_SUITES} PROPERTIES
      ENVIRONMENT "LSAN_OPTIONS=suppressions=${CMAKE_CURRENT_SOURCE_DIR}/lsan.supp")
endif()
