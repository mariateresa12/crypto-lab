cmake_minimum_required(VERSION 3.18)
project(crypto_lab CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# --- OpenSSL program ---
find_package(OpenSSL 3.0 REQUIRED)
add_executable(crypto_demo crypto_demo.cpp)
target_link_libraries(crypto_demo PRIVATE OpenSSL::SSL OpenSSL::Crypto)
# The legacy RSA_* API (deprecated in OpenSSL 3) is used on purpose
target_compile_options(crypto_demo PRIVATE -Wno-deprecated-declarations)

# --- wolfSSL program ---
find_path(WOLFSSL_INCLUDE wolfssl/ssl.h REQUIRED)
find_library(WOLFSSL_LIB wolfssl REQUIRED)
add_executable(wolf_demo wolf_demo.cpp)
target_include_directories(wolf_demo PRIVATE ${WOLFSSL_INCLUDE})
target_link_libraries(wolf_demo PRIVATE ${WOLFSSL_LIB})