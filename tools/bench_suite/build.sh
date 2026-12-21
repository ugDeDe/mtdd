#!/usr/bin/env bash
# Build one mtdd tree for A/B benchmarking: Release -O2 -DNDEBUG, no -march,
# BUILD_TESTING=ON (needed for mtdd_bench_connections), targets mtdd + harness.
# usage: build.sh SRC_TREE BUILD_DIR [JOBS]
# Run under the shared build lock: flock "$LOCK" tools/bench_suite/build.sh ...
set -euo pipefail
src=$(cd "$1" && pwd); out=$2; jobs=${3:-2}
# A tree without the harness (v1.0.3) gets the current harness source and the
# same CMake block (MEASUREMENT_PROTOCOL 4.1: one harness, either tree's libs).
here=$(cd "$(dirname "$0")/../.." && pwd)
if ! grep -q mtdd_bench_connections "$src/CMakeLists.txt"; then
    cp "$here/tools/bench_connections.cpp" "$src/tools/bench_connections.cpp"
    cat >>"$src/CMakeLists.txt" <<'CM'

# added by tools/bench_suite/build.sh (harness from the newer tree)
if(BUILD_TESTING AND TARGET mtdd_runtime AND TARGET mtdd_web)
  add_executable(mtdd_bench_connections EXCLUDE_FROM_ALL tools/bench_connections.cpp)
  target_link_libraries(mtdd_bench_connections PRIVATE mtdd_runtime mtdd_web GTest::gtest)
  target_compile_options(mtdd_bench_connections PRIVATE -Wno-array-bounds)
endif()
CM
fi
cmake -S "$src" -B "$out" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=ON -DCMAKE_CXX_FLAGS_RELEASE="-O2 -DNDEBUG" >"$out.configure.log" 2>&1 || { cat "$out.configure.log"; exit 1; }
cmake --build "$out" -j"$jobs" --target mtdd
cmake --build "$out" -j"$jobs" --target mtdd_bench_connections || echo "WARN: harness build failed"
sha256sum "$out/mtdd" "$out/mtdd_bench_connections" 2>/dev/null || true
