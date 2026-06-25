#include "common.h"

namespace dumper {

std::filesystem::path appdataPath(const char* rel) {
    wchar_t buf[MAX_PATH] = {};
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", buf, MAX_PATH);
    std::filesystem::path p;
    if (n) p = std::filesystem::path(buf) / L"AppData";
    if (rel && *rel) {
        std::wstring w;
        w.reserve(strlen(rel));
        for (const char* c = rel; *c; ++c) w.push_back((wchar_t)(unsigned char)*c);
        p /= w;
    }
    return p;
}

}
