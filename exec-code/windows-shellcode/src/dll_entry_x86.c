#include <stdint.h>
typedef void *HANDLE;
typedef unsigned long DWORD;
typedef int BOOL;

#define DLL_PROCESS_ATTACH 1
#define DLL_PROCESS_DETACH 0

void __attribute__((stdcall)) shellcode_entry(void);

__attribute__((dllexport)) void __attribute__((stdcall)) start(void) {
    shellcode_entry();
}

BOOL __attribute__((stdcall)) DllMain(HANDLE hModule, DWORD reason, void *reserved) {
    return 1;
}
