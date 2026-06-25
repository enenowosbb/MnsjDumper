#include "common.h"
#include <psapi.h>

extern "C" {
    void dumper_hook_stub();
    uint64_t dumper_hook_resume_va;
    extern volatile uint64_t dumper_stub_hit_count;
    void dumper_on_dispatch_post(void* uuidStr, void* asciiKeyStr);
}

namespace dumper {

std::unordered_map<std::string, std::string> gUuidToKey;
std::mutex gKeysMtx;

static bool readMsvcString(void* pStr, std::string& out) {
    if (!pStr) return false;
    __try {
        auto base = reinterpret_cast<uint8_t*>(pStr);
        size_t size = *reinterpret_cast<size_t*>(base + 16);
        size_t cap = *reinterpret_cast<size_t*>(base + 24);
        if (size > 4096 || cap > (size_t)1 << 30) return false;
        const char* data = (cap <= 15)
            ? reinterpret_cast<const char*>(base)
            : *reinterpret_cast<const char**>(base);
        if (!data) return false;
        out.assign(data, size);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool looksLikeAsciiKey(const std::string& s) {
    if (s.size() != 16) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return false;
    }
    return true;
}

static bool looksLikeUuid(const std::string& s) {
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        char c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
    }
    return true;
}

void recordKey(const std::string& uuid, const std::string& asciiKey) {
    bool isNew = false;
    {
        std::lock_guard<std::mutex> lk(gKeysMtx);
        auto [it, inserted] = gUuidToKey.insert({uuid, asciiKey});
        isNew = inserted;
    }
    if (!isNew) return;

    log("[KEY] %s -> %s", uuid.c_str(), asciiKey.c_str());

    wchar_t path[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", path, MAX_PATH);
    if (n) {
        wcsncat_s(path, MAX_PATH, L"\\AppData\\Roaming\\mnsjdumps\\uuid_key_map.jsonl", _TRUNCATE);
        CreateDirectoryW((std::filesystem::path(path).parent_path()).c_str(), nullptr);
        HANDLE h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            char line[256];
            int ln = _snprintf_s(line, sizeof(line), _TRUNCATE, "{\"uuid\":\"%s\",\"key\":\"%s\"}\r\n", uuid.c_str(), asciiKey.c_str());
            if (ln > 0) {
                DWORD wrote;
                WriteFile(h, line, (DWORD)ln, &wrote, nullptr);
            }
            CloseHandle(h);
        }
    }

    CreateThread(nullptr, 0, [](LPVOID) -> DWORD { scanAndDecryptAll(); return 0; }, nullptr, 0, nullptr);
}

}

extern "C" void dumper_on_dispatch_post(void* uuidStr, void* asciiKeyStr) {
    std::string uuid, key;
    if (!dumper::readMsvcString(uuidStr, uuid)) return;
    if (!dumper::readMsvcString(asciiKeyStr, key)) return;
    if (!dumper::looksLikeAsciiKey(key)) return;
    if (!dumper::looksLikeUuid(uuid)) return;
    dumper::recordKey(uuid, key);
}

namespace dumper {

static bool matchPattern(const uint8_t* p, const uint8_t* pat, const char* mask, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (mask[i] == 'x' && p[i] != pat[i]) return false;
    }
    return true;
}

static uint8_t* allocNear(void* nearTo, size_t sz) {
    uintptr_t target = (uintptr_t)nearTo;
    uintptr_t low = target > 0x7FFF0000ULL ? target - 0x7FFF0000ULL : 0x10000ULL;
    uintptr_t high = target + 0x7FFF0000ULL;

    for (uintptr_t addr = (target & ~0xFFFFULL); addr < high; addr += 0x10000) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi))) continue;
        if (mbi.State != MEM_FREE) {
            addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize - 0x10000;
            continue;
        }
        void* p = VirtualAlloc((LPVOID)addr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t*)p;
    }
    for (uintptr_t addr = (target & ~0xFFFFULL); addr > low; addr -= 0x10000) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi))) continue;
        if (mbi.State != MEM_FREE) continue;
        void* p = VirtualAlloc((LPVOID)addr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (p) return (uint8_t*)p;
    }
    return nullptr;
}

bool installHook(uint8_t* nopAddr) {
    uint8_t* tramp = allocNear(nopAddr, 64);
    if (!tramp) return false;

    uint8_t* p = tramp;
    uint64_t stubVa = (uint64_t)&dumper_hook_stub;
    uint32_t lo = (uint32_t)(stubVa & 0xFFFFFFFFu);
    uint32_t hi = (uint32_t)((stubVa >> 32) & 0xFFFFFFFFu);

    *p++ = 0x68;
    memcpy(p, &lo, 4); p += 4;
    *p++ = 0xC7; *p++ = 0x44; *p++ = 0x24; *p++ = 0x04;
    memcpy(p, &hi, 4); p += 4;
    *p++ = 0xC3;

    FlushInstructionCache(GetCurrentProcess(), tramp, 64);

    DWORD old = 0;
    if (!VirtualProtect(nopAddr, 6, PAGE_EXECUTE_READWRITE, &old)) return false;

    int64_t rel = (int64_t)tramp - ((int64_t)nopAddr + 5);
    if (rel > INT32_MAX || rel < INT32_MIN) {
        VirtualProtect(nopAddr, 6, old, &old);
        return false;
    }

    uint8_t patch[6] = { 0xE9, 0, 0, 0, 0, 0x90 };
    int32_t r32 = (int32_t)rel;
    memcpy(patch + 1, &r32, 4);
    memcpy(nopAddr, patch, 6);

    VirtualProtect(nopAddr, 6, old, &old);
    FlushInstructionCache(GetCurrentProcess(), nopAddr, 6);

    dumper_hook_resume_va = reinterpret_cast<uint64_t>(nopAddr + 6);
    return true;
}

static size_t scanModuleAll(const uint8_t* pat, const char* mask, size_t len, uint8_t** out, size_t cap) {
    size_t n = 0;
    uint8_t* cursor = (uint8_t*)0x10000;
    uint8_t* hardEnd = (uint8_t*)0x00007FFFFFFE0000ULL;

    while (cursor < hardEnd) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(cursor, &mbi, sizeof(mbi))) {
            cursor += 0x10000;
            continue;
        }

        uint8_t* regionBase = (uint8_t*)mbi.BaseAddress;
        uint8_t* regionEnd = regionBase + mbi.RegionSize;
        if (regionEnd <= cursor) {
            cursor += 0x10000;
            continue;
        }

        bool execReadable = mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

        if (!execReadable) {
            cursor = regionEnd;
            continue;
        }

        size_t regionSize = (size_t)(regionEnd - cursor);
        if (regionSize >= len) {
            for (size_t off = 0; off + len <= regionSize; ++off) {
                if (matchPattern(cursor + off, pat, mask, len)) {
                    if (n < cap) out[n] = cursor + off;
                    ++n;
                }
            }
        }
        cursor = regionEnd;
    }
    return n;
}

}

extern "C" void dumper_run_extractor_thread() {
    dumper::consoleAttach();
    dumper::startExtractor();
}

namespace dumper {

void startExtractor() {
    HMODULE exe = GetModuleHandleW(nullptr);
    if (!exe) {
        MessageBoxA(nullptr, "GetModuleHandle failed", "Dumper", MB_OK | MB_ICONERROR);
        return;
    }

    static constexpr uint8_t patBytes[] = {
        0x8D, 0x54, 0x24, 0x48,
        0x48, 0x8D, 0x4D, 0x88,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x4C, 0x8B, 0xC0,
        0x48, 0x8D, 0x55, 0xA0,
        0x48, 0x8B, 0xCF,
        0x48, 0x8B, 0xC3,
        0xFF, 0x15, 0x00, 0x00, 0x00, 0x00,
        0x90
    };
    const char* patMask = "xxxxxxxxx????xxxxxxxxxxxxxxx????x";

    uint8_t* hits[8] = {};
    size_t nHits = scanModuleAll(patBytes, patMask, sizeof(patBytes), hits, 8);

    if (nHits != 1) {
        char msg[128];
        _snprintf_s(msg, sizeof(msg), _TRUNCATE, "pattern hits = %zu (expected 1); refusing to patch", nHits);
        MessageBoxA(nullptr, msg, "Dumper", MB_OK | MB_ICONERROR);
        return;
    }

    uint8_t* nop = hits[0] + sizeof(patBytes) - 1;
    if (!installHook(nop)) {
        MessageBoxA(nullptr, "install_hook failed", "Dumper", MB_OK | MB_ICONERROR);
        return;
    }

    log("[*] hook installed at %p", nop);
}

}
