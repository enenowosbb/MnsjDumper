cmake_minimum_required(VERSION 3.20)
project(dumper C CXX ASM_MASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

if (CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "x64 build required")
endif()

add_compile_options(/W3 /GS- /Gy /Zi /utf-8 /EHsc)
add_link_options(/DEBUG /PDBALTPATH:%_PDB%)

include_directories(${CMAKE_SOURCE_DIR}/include
                    ${CMAKE_SOURCE_DIR}/third_party/cjson)

add_library(dumper SHARED
    src/dllmain.cpp
    src/paths.cpp
    src/hook.cpp
    src/hook_stub.asm
    src/scanner.cpp
    src/aes_cfb8.cpp
    src/console.cpp
    third_party/cjson/cJSON.c
)
set_source_files_properties(third_party/cjson/cJSON.c PROPERTIES
    COMPILE_DEFINITIONS "_CRT_SECURE_NO_WARNINGS")

set_target_properties(dumper PROPERTIES
    OUTPUT_NAME "dumper"
    SUFFIX ".dll"
)

target_link_libraries(dumper PRIVATE bcrypt shlwapi Shell32)
