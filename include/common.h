#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <filesystem>

namespace dumper {

void consoleAttach();
void log(const char* fmt, ...);

void startExtractor();

void recordKey(const std::string& uuid, const std::string& asciiKey);

void scanAndDecryptAll();

extern std::unordered_map<std::string, std::string> gUuidToKey;
extern std::mutex gKeysMtx;

std::filesystem::path appdataPath(const char* rel);

}
