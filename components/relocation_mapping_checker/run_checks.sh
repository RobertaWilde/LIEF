#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$ROOT/build"
CXX="${CXX:-g++}"
CC="${CC:-gcc}"
SMOKE_ELF="${RMC_SMOKE_ELF:-/bin/cat}"
JOBS="${RMC_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "$BUILD"

cmake -S "$ROOT" -B "$BUILD/cmake" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_COMPILER="$CC"
cmake --build "$BUILD/cmake" --parallel "$JOBS"
ctest --test-dir "$BUILD/cmake" --output-on-failure

"$BUILD/cmake/rmc_check" --json "$SMOKE_ELF" | grep -F '"status":"valid"' >/dev/null
"$BUILD/cmake/rmc_c_api_test" "$SMOKE_ELF" >/dev/null

SANITIZER_COMMON="-std=c++17 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Wshadow -I$ROOT/include"
CORE_SOURCES="$ROOT/src/relocation_mapping_checker.cpp $ROOT/src/relocation_mapping_check_c.cpp"
TEST_SOURCE="$ROOT/tests/test_relocation_mapping_checker.cpp"

"$CXX" $SANITIZER_COMMON -fsanitize=address,undefined -fno-sanitize-recover=all \
  $CORE_SOURCES "$TEST_SOURCE" -pthread \
  -o "$BUILD/rmc_tests_asan"
ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" \
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1" \
  "$BUILD/rmc_tests_asan"

"$CXX" $SANITIZER_COMMON -fsanitize=thread \
  $CORE_SOURCES "$TEST_SOURCE" -pthread \
  -o "$BUILD/rmc_tests_tsan"
TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" \
  "$BUILD/rmc_tests_tsan"

echo "relocation mapping checker checks passed"
