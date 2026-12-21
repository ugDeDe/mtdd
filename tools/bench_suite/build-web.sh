#!/usr/bin/env bash
# SRC_TREE and BUILD_DIR must correspond to the same Release build.
set -euo pipefail
src=$(realpath "$1")
out=$(realpath "$2")
here=$(dirname "$(realpath "$0")")
mkdir -p "$out/web-client"
# Only the shared fixtures, not tests of APIs absent from the older tree.
sed '/^TEST(WebTls,/,$d' "$here/../../tests/unit/runtime_cases_web_tls.cpp" \
    > "$out/web-client/runtime_cases_web_tls.cpp"
c++ -O2 -DNDEBUG -std=c++20 -DGTEST_LINKED_AS_SHARED_LIBRARY=1 \
    -I"$out/web-client" -I"$src/tests/unit" -I"$src/include" \
    "$here/web_sessions.cpp" "$src/tests/unit/runtime_cases_web_gateway.cpp" \
    -L"$out" -lmtdd_web -lmtdd_runtime -lgtest_main -lnghttp2 -lmtdd_config \
    -lcurl -lmtdd_protocol -lmtdd_io -lmtdd_control -levent_pthreads -levent \
    -lssl -lcrypto -lgtest -pthread -o "$out/bench_web"
