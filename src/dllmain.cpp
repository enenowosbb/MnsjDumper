#define WIN32_LEAN_AND_MEAN
#include <windows.h>

extern "C" void dumper_run_extractor_thread();

static DWORD WINAPI threadMain(LPVOID) {
    dumper_run_extractor_thread();
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        DisableThreadLibraryCalls(h);
        HANDLE th = CreateThread(nullptr, 0, threadMain, nullptr, 0, nullptr);
        if (!th) {
            MessageBoxA(nullptr, "CreateThread failed", "Dumper", MB_OK | MB_ICONERROR);
        } else {
            CloseHandle(th);
        }
        break;
    }
    case DLL_PROCESS_DETACH:
        break;
    }
    return TRUE;
}

extern "C" __declspec(dllexport) void dumper_entry() {
    CreateThread(nullptr, 0, threadMain, nullptr, 0, nullptr);
}
