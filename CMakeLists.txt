cmake_minimum_required(VERSION 3.20)

project(ztm VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(ZMQ REQUIRED IMPORTED_TARGET libzmq)

find_path(CPPZMQ_INCLUDE_DIR
    NAMES zmq.hpp
    HINTS ${ZMQ_INCLUDE_DIRS}
)
if(NOT CPPZMQ_INCLUDE_DIR)
    message(FATAL_ERROR
        "cppzmq header zmq.hpp not found. Install cppzmq or set CPPZMQ_INCLUDE_DIR.")
endif()

include(FetchContent)

FetchContent_Declare(
    Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG v3.7.1
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(Catch2)

list(APPEND CMAKE_MODULE_PATH "${catch2_SOURCE_DIR}/extras")
include(Catch)

add_library(ztm_warnings INTERFACE)
if(CMAKE_CXX_COMPILER_ID MATCHES "AppleClang|Clang|GNU")
    target_compile_options(ztm_warnings INTERFACE -Wall -Wextra -Wpedantic)
endif()

add_library(ztm_core STATIC
    src/cert.cpp
    src/crypto.cpp
    src/fault_network.cpp
    src/faulty_transport.cpp
    src/in_memory_transport.cpp
    src/joiner.cpp
    src/member_node.cpp
    src/membership.cpp
    src/messages.cpp
    src/node.cpp
    src/retry.cpp
    src/revocation.cpp
    src/revocation_collector.cpp
    src/verifier.cpp
    src/zmq_transport.cpp
)
target_include_directories(ztm_core PUBLIC
    include
    ${CPPZMQ_INCLUDE_DIR}
)
target_link_libraries(ztm_core PUBLIC
    ztm_warnings
    PkgConfig::SODIUM
    PkgConfig::ZMQ
)

enable_testing()

add_executable(smoke_test tests/smoke_test.cpp)
target_link_libraries(smoke_test PRIVATE
    ztm_warnings
    PkgConfig::SODIUM
    Catch2::Catch2WithMain
)

catch_discover_tests(smoke_test)

add_executable(crypto_test tests/crypto_test.cpp)
target_link_libraries(crypto_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(crypto_test)

add_executable(cert_test tests/cert_test.cpp)
target_link_libraries(cert_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(cert_test)

add_executable(verifier_test tests/verifier_test.cpp)
target_link_libraries(verifier_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(verifier_test)

add_executable(revocation_test tests/revocation_test.cpp)
target_link_libraries(revocation_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(revocation_test)

add_executable(membership_test tests/membership_test.cpp)
target_link_libraries(membership_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(membership_test)

add_executable(messages_test tests/messages_test.cpp)
target_link_libraries(messages_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(messages_test)

add_executable(in_memory_transport_test tests/in_memory_transport_test.cpp)
target_link_libraries(in_memory_transport_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(in_memory_transport_test)

add_executable(join_test tests/join_test.cpp)
target_link_libraries(join_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(join_test)

add_executable(revocation_collector_test tests/revocation_collector_test.cpp)
target_link_libraries(revocation_collector_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(revocation_collector_test)

add_executable(sync_test tests/sync_test.cpp)
target_link_libraries(sync_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(sync_test)

add_executable(partition_test tests/partition_test.cpp)
target_link_libraries(partition_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(partition_test)

add_executable(ack_test tests/ack_test.cpp)
target_link_libraries(ack_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(ack_test)

add_executable(retry_test tests/retry_test.cpp)
target_link_libraries(retry_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(retry_test)

add_executable(zmq_transport_test tests/zmq_transport_test.cpp)
target_link_libraries(zmq_transport_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(zmq_transport_test)

add_executable(node_test tests/node_test.cpp)
target_link_libraries(node_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(node_test)

add_executable(faulty_transport_test tests/faulty_transport_test.cpp)
target_link_libraries(faulty_transport_test PRIVATE
    ztm_core
    Catch2::Catch2WithMain
)

catch_discover_tests(faulty_transport_test)

add_executable(ztm_provision apps/ztm_provision.cpp)
target_link_libraries(ztm_provision PRIVATE ztm_core)

add_executable(ztm_node apps/ztm_node.cpp)
target_link_libraries(ztm_node PRIVATE ztm_core)
target_include_directories(ztm_node PRIVATE apps)

add_executable(ztm_experiment apps/ztm_experiment.cpp)
target_link_libraries(ztm_experiment PRIVATE ztm_core)

set_target_properties(ztm_provision ztm_node ztm_experiment PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

add_test(NAME e2e_join
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e.sh"
            "$<TARGET_FILE:ztm_provision>"
            "$<TARGET_FILE:ztm_node>"
)
set_tests_properties(e2e_join PROPERTIES TIMEOUT 120)

add_test(NAME exp_determinism
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/exp_determinism.sh"
            "$<TARGET_FILE:ztm_experiment>"
)
set_tests_properties(exp_determinism PROPERTIES TIMEOUT 120)

add_test(NAME exp2_matrix
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/exp2_matrix.sh"
            "$<TARGET_FILE:ztm_experiment>"
)
set_tests_properties(exp2_matrix PROPERTIES TIMEOUT 120)

add_test(NAME report_scripts
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/report_scripts.sh"
)
set_tests_properties(report_scripts PROPERTIES TIMEOUT 300 RUN_SERIAL TRUE)
