// Test runner for every file in test/. Each test file registers its tests with UTEST(...).
//
//   ./build/raaz_tests                     run everything
//   ./build/raaz_tests --filter=sync.*     run one group
//   ./build/raaz_tests --list-tests        show test names
#include "utest.h"
#include <cstdio>
#include <sodium.h>

UTEST_STATE();

int main(int argc, const char* const argv[])
{
    if (sodium_init() < 0) {
        std::fputs("libsodium failed to initialise\n", stderr);
        return 1;
    }
    return utest_main(argc, argv);
}
