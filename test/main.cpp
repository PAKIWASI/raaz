// Test runner for every file in test/. Each test file registers its tests with UTEST(...).
//
//   ./build/raaz_tests                     run everything
//   ./build/raaz_tests --filter=sync.*     run one group
//   ./build/raaz_tests --list-tests        show test names
#include "utest.h"
#include <iostream>
#include <sodium.h>

UTEST_STATE();

auto main(int argc, const char* const argv[]) -> int
{
    if (sodium_init() < 0) {
        std::cerr << "libsodium failed to initialise\n";
        return 1;
    }
    return utest_main(argc, argv);
}
