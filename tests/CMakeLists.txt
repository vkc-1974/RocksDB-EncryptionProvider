add_executable(UnitTest_001
    UnitTest_001.cpp
)

if (MSVC)
  target_compile_options(UnitTest_001 PRIVATE /utf-8)
endif()

target_link_libraries(UnitTest_001
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::unit_test_framework
)

add_test(NAME test_UnitTest_001
    COMMAND UnitTest_001
           --log_level=all
           --detect_memory_leaks=0
)
