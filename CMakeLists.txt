cmake_minimum_required(VERSION 3.20)

# Prefer clang++, fall back to g++ (unless a compiler was chosen with CXX=... or -DCMAKE_CXX_COMPILER=...)
if(NOT CMAKE_CXX_COMPILER AND NOT DEFINED ENV{CXX})
  find_program(RAAZ_CLANGXX_PATH clang++)
  find_program(RAAZ_GXX_PATH g++)
  if(RAAZ_CLANGXX_PATH)
    set(CMAKE_CXX_COMPILER ${RAAZ_CLANGXX_PATH})
  elseif(RAAZ_GXX_PATH)
    set(CMAKE_CXX_COMPILER ${RAAZ_GXX_PATH})
  endif()
endif()

project(raaz LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)   # build/compile_commands.json, used by .clangd
set(CMAKE_COLOR_DIAGNOSTICS ON)

message(STATUS "CPP Compiler: ${CMAKE_CXX_COMPILER}")

# The code uses std::expected. clang before 19 cannot use libstdc++'s <expected> (it hides it behind a
# newer __cpp_concepts value), so check up front and give a useful message instead of hundreds of errors.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "-std=c++23")
check_cxx_source_compiles("#include <expected>
int main() { std::expected<int, int> e = 1; return *e - 1; }" RAAZ_HAS_STD_EXPECTED)
unset(CMAKE_REQUIRED_FLAGS)
if(NOT RAAZ_HAS_STD_EXPECTED)
  message(FATAL_ERROR "This compiler/standard library has no std::expected. Use GCC 13+, or clang 19+, e.g.\n"
                      "  cmake -S . -B build -DCMAKE_CXX_COMPILER=g++")
endif()


# Dependencies (system packages, found through pkg-config)
#   Debian/Ubuntu: libsodium-dev libsqlite3-dev libtorrent-rasterbar-dev libboost-dev
#   Arch/Artix:    libsodium sqlite libtorrent-rasterbar boost
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(SQLITE REQUIRED IMPORTED_TARGET sqlite3)
pkg_check_modules(LIBTORRENT IMPORTED_TARGET libtorrent-rasterbar)   # optional: Phase 5 transport

option(RAAZ_TORRENT "Build the libtorrent transport (needs libtorrent-rasterbar)" ON)
if(RAAZ_TORRENT AND NOT LIBTORRENT_FOUND)
  message(WARNING "libtorrent-rasterbar not found: building without the torrent transport")
  set(RAAZ_TORRENT OFF)
endif()
message(STATUS "Torrent transport: ${RAAZ_TORRENT}")


# Default to Debug if not specified
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

set(VALID_BUILD_TYPES Debug Release DebugNoSan)
set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS ${VALID_BUILD_TYPES})

message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")

# Debug: sanitizers + no optimisation. -fno-sanitize-recover=all makes UBSan
# hard-abort on the first violation instead of warning and continuing.
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all")
set(CMAKE_EXE_LINKER_FLAGS_DEBUG "-fsanitize=address,undefined")

# DebugNoSan: debug info, no sanitizers - clean for lldb/gdb
set(CMAKE_CXX_FLAGS_DEBUGNOSAN "-g -O0 -fno-omit-frame-pointer")
set(CMAKE_EXE_LINKER_FLAGS_DEBUGNOSAN "")

# Release: full optimisation
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")
set(CMAKE_EXE_LINKER_FLAGS_RELEASE "")


option(RAAZ_WARNINGS_AS_ERRORS "Treat warnings as errors" OFF)

set(WARN_FLAGS
    -Wall
    -Wextra
    -Wshadow
    -Wno-unused-parameter
    -Wconversion
    -Wsign-conversion
    -Wold-style-cast
    -Wnon-virtual-dtor
    -Woverloaded-virtual
    -Wcast-align
    -Wcast-qual
    -Wformat=2
    -Wnull-dereference
    -Wimplicit-fallthrough
)

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  list(APPEND WARN_FLAGS -Wsuggest-override)
endif()

if(RAAZ_WARNINGS_AS_ERRORS)
  list(APPEND WARN_FLAGS -Werror)
endif()


# Everything in src/ is header-only; main.cpp is the CLI and daemon.
# raaz_deps carries the include path, libraries and feature flags shared by every target.
add_library(raaz_deps INTERFACE)
target_include_directories(raaz_deps INTERFACE src)
target_link_libraries(raaz_deps INTERFACE PkgConfig::SODIUM PkgConfig::SQLITE Threads::Threads)
if(RAAZ_TORRENT)
  target_compile_definitions(raaz_deps INTERFACE RAAZ_TORRENT=1)
  target_link_libraries(raaz_deps INTERFACE PkgConfig::LIBTORRENT)
endif()

add_executable(raaz
    src/main.cpp
)
target_link_libraries(raaz PRIVATE raaz_deps)
target_compile_options(raaz PRIVATE ${WARN_FLAGS})


# Tests: utest.h, one executable for all of test/. Run: ./build/raaz_tests  (or ctest)
set(TEST_FILES
    test/main.cpp
    test/test_crypto.cpp
    test/test_record.cpp
    test/test_store.cpp
    test/test_vault.cpp
    test/test_sync.cpp
    test/test_storage_role.cpp
    test/test_web.cpp
)
if(RAAZ_TORRENT)
  list(APPEND TEST_FILES test/test_torrent.cpp)
endif()

add_executable(raaz_tests ${TEST_FILES})
target_include_directories(raaz_tests SYSTEM PRIVATE third_party/utest)   # SYSTEM: no warnings from utest.h
target_link_libraries(raaz_tests PRIVATE raaz_deps)
target_compile_options(raaz_tests PRIVATE ${WARN_FLAGS})

enable_testing()
add_test(NAME raaz_tests COMMAND raaz_tests)


# Benchmarks: ubench.h, one executable for all of bench/. Use a Release build:
#   cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release && cmake --build rel && ./rel/raaz_bench
set(BENCH_FILES
    bench/main.cpp
    bench/bench_crypto.cpp
    bench/bench_store.cpp
    bench/bench_sync.cpp
)

add_executable(raaz_bench ${BENCH_FILES})
target_include_directories(raaz_bench SYSTEM PRIVATE third_party/ubench)
target_link_libraries(raaz_bench PRIVATE raaz_deps)
target_compile_options(raaz_bench PRIVATE ${WARN_FLAGS})
