// Benchmark runner for every file in bench/. Build in Release for meaningful numbers:
//
//   cmake -S . -B rel -DCMAKE_BUILD_TYPE=Release && cmake --build rel
//   ./rel/raaz_bench                          run everything
//   ./rel/raaz_bench --filter=sync.*          run one group
//   ./rel/raaz_bench --output=results.csv     also write a CSV
#include "ubench.h"
#include <iostream>
#include <sodium.h>

UBENCH_STATE();

auto main(int argc, const char* const argv[]) -> int
{
    if (sodium_init() < 0) {
        std::cerr << "libsodium failed to initialise\n";
        return 1;
    }
    return ubench_main(argc, argv);
}
