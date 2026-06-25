#include "common.h"
#include <cstdarg>
#include <cstdio>

namespace dumper {

static HANDLE gConsole = INVALID_HANDLE_VALUE;
static std::mutex gConsoleMtx;

void consoleAttach() {
    AllocConsole();
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleTitleA("Dumper");
    gConsole = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (gConsole == INVALID_HANDLE_VALUE) return;

    log("[*] Dumper loaded.");
}

void log(const char* fmt, ...) {
    if (gConsole == INVALID_HANDLE_VALUE) return;

    char body[2048];
    va_list ap;
    va_start(ap, fmt);
    int n = _vsnprintf_s(body, sizeof(body), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n < 0) n = (int)strlen(body);

    SYSTEMTIME t;
    GetLocalTime(&t);
    char line[2160];
    int m = _snprintf_s(line, sizeof(line), _TRUNCATE, "[%02u:%02u:%02u.%03u] %s\r\n", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, body);
    if (m <= 0) return;

    std::lock_guard<std::mutex> lk(gConsoleMtx);
    DWORD wrote;
    WriteConsoleA(gConsole, line, (DWORD)m, &wrote, nullptr);
}

}
