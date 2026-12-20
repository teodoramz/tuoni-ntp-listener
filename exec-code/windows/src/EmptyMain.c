#include <windows.h>

__declspec(dllexport) void __cdecl start(const char *pipeName) {
    (void)pipeName;
    Sleep(10000);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res) {
    (void)h; (void)r; (void)res; return TRUE;
}
BOOL WINAPI DllMainCRTStartup(HINSTANCE h, DWORD r, LPVOID res) {
    return DllMain(h, r, res);
}
