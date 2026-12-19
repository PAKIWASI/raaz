cmake_minimum_required(VERSION 3.25)
project(raaz CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra -Wno-unused-parameter)
find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(SQLITE REQUIRED IMPORTED_TARGET sqlite3)
pkg_check_modules(LT IMPORTED_TARGET libtorrent-rasterbar)   # optional, phase 8
find_package(Threads REQUIRED)

option(RAAZ_TORRENT "Build the libtorrent transport into the raaz binary (phase 5)" ON)
add_executable(raaz src/main.cpp)
target_link_libraries(raaz PRIVATE PkgConfig::SODIUM PkgConfig::SQLITE Threads::Threads)
if(LT_FOUND AND RAAZ_TORRENT)
  target_compile_definitions(raaz PRIVATE RAAZ_TORRENT=1)
  target_link_libraries(raaz PRIVATE PkgConfig::LT)
endif()

enable_testing()
add_executable(test_core tests/test_core.cpp)
target_link_libraries(test_core PRIVATE PkgConfig::SODIUM PkgConfig::SQLITE Threads::Threads)
add_test(NAME core COMMAND test_core)

if(LT_FOUND)
  add_executable(tor_test tor_test.cpp)
  target_link_libraries(tor_test PRIVATE PkgConfig::SODIUM PkgConfig::SQLITE PkgConfig::LT Threads::Threads)
endif()

# Benchmarks (not built by default): cmake --build build --target bench && ./build/bench
add_executable(bench EXCLUDE_FROM_ALL bench/bench.cpp)
target_link_libraries(bench PRIVATE PkgConfig::SODIUM PkgConfig::SQLITE Threads::Threads)
