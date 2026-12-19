add_executable(QueueWriter
    QueueWriter.cpp
)

target_link_libraries(QueueWriter
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::program_options
)

add_executable(QueueReader
    QueueReader.cpp
)

target_link_libraries(QueueReader
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::program_options
)

add_executable(QueueAsioDemo
    QueueAsioDemo.cpp
)

target_link_libraries(QueueAsioDemo
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::program_options
    Boost::asio
)

add_executable(QueueAsioCoroutineDemo
    QueueAsioCoroutineDemo.cpp
)

target_link_libraries(QueueAsioCoroutineDemo
    PRIVATE
    rocksdb-ep
    Boost::serialization
    Boost::program_options
    Boost::asio
)
