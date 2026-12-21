# Standalone build of the bench_suite load tools. They reuse the protocol code
# of tools/loadgen (local, gitignored tooling: LOADGEN_DIR must point at it).
#   cmake -S tools/bench_suite -B .local-build/bench/tools -G Ninja \
#         -DCMAKE_BUILD_TYPE=Release -DLOADGEN_DIR=$PWD/tools/loadgen
#   cmake --build .local-build/bench/tools -j2
cmake_minimum_required(VERSION 3.20)
project(mtdd_bench_suite LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(LOADGEN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../loadgen" CACHE PATH "tools/loadgen checkout")
set(LOADGEN_OPENSSL_AES ON CACHE BOOL "" FORCE)
set(LOADGEN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory("${LOADGEN_DIR}" loadgen)
add_executable(mtload mtload.cpp)
target_link_libraries(mtload PRIVATE loadgen_core)
target_compile_options(mtload PRIVATE -Wall -Wextra)
