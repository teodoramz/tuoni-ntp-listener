#include <windows.h>
#include <stdio.h>

static void *g_sc_base = NULL;

LONG WINAPI CrashHandler(EXCEPTION_POINTERS *ep) {
    char buf[512];
    wsprintfA(buf, "code=0x%08X addr=%p EIP=0x%08X base=%p offset=0x%X\r\n"
              "EAX=%08X EBX=%08X ECX=%08X EDX=%08X\r\n"
              "ESI=%08X EDI=%08X EBP=%08X ESP=%08X\r\n",
              (unsigned)ep->ExceptionRecord->ExceptionCode,
              ep->ExceptionRecord->ExceptionAddress,
              (unsigned)ep->ContextRecord->Eip,
              g_sc_base,
              (unsigned)(ep->ContextRecord->Eip - (DWORD)g_sc_base),
              (unsigned)ep->ContextRecord->Eax, (unsigned)ep->ContextRecord->Ebx,
              (unsigned)ep->ContextRecord->Ecx, (unsigned)ep->ContextRecord->Edx,
              (unsigned)ep->ContextRecord->Esi, (unsigned)ep->ContextRecord->Edi,
              (unsigned)ep->ContextRecord->Ebp, (unsigned)ep->ContextRecord->Esp);

    HANDLE f = CreateFileA("C:\\Windows\\Temp\\rdll_crash.txt",
        GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w; WriteFile(f, buf, lstrlenA(buf), &w, NULL);
        CloseHandle(f);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char **argv) {
    AddVectoredExceptionHandler(1, CrashHandler);

    const char *path = "C:\\Users\\test\\Desktop\\ntp_shellcode_x86.bin";
    if (argc > 1) path = argv[1];

    FILE *f = fopen(path, "rb");
    if (!f) { printf("Cannot open %s\n", path); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    printf("Shellcode: %ld bytes\n", sz);

    void *mem = VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!mem) { printf("VirtualAlloc failed\n"); fclose(f); return 1; }
    fread(mem, 1, sz, f);
    fclose(f);
    g_sc_base = mem;

    printf("Loaded at %p\n", mem);
    fflush(stdout);

    HANDLE t = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)mem, NULL, 0, NULL);
    if (!t) { printf("CreateThread failed\n"); return 1; }

    printf("Thread created, waiting 20s...\n");
    fflush(stdout);

    DWORD rc = WaitForSingleObject(t, 20000);
    DWORD exitCode = 0;
    GetExitCodeThread(t, &exitCode);

    if (rc == WAIT_TIMEOUT) printf("Thread still running (good)\n");
    else printf("Thread exited: rc=%lu exit=%lu\n", rc, exitCode);

    fflush(stdout);
    TerminateThread(t, 0);
    CloseHandle(t);
    return 0;
}
