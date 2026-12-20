#ifndef SHELLCODE_WIN_API_H
#define SHELLCODE_WIN_API_H

#include <stdint.h>
#include <stddef.h>

typedef void *HANDLE;
typedef void *HMODULE;
typedef unsigned long DWORD;
typedef int BOOL;
typedef unsigned char BYTE;
typedef char *LPSTR;
typedef const char *LPCSTR;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef unsigned long *LPDWORD;
typedef struct _OVERLAPPED *LPOVERLAPPED;
typedef struct _SECURITY_ATTRIBUTES *LPSECURITY_ATTRIBUTES;

#define INVALID_HANDLE_VALUE ((HANDLE)(intptr_t)-1)
#define TRUE  1
#define FALSE 0

#define GENERIC_READ      0x80000000
#define GENERIC_WRITE     0x40000000
#define OPEN_EXISTING     3
#define FILE_ATTRIBUTE_NORMAL 0x80

#define MEM_COMMIT   0x1000
#define MEM_RESERVE  0x2000
#define MEM_RELEASE  0x8000
#define PAGE_READWRITE 0x04

/* Winsock constants */
#define SC_AF_INET       2
#define SC_SOCK_DGRAM    2
#define SC_IPPROTO_UDP   17
#define SC_SOL_SOCKET    0xFFFF
#define SC_SO_RCVTIMEO   0x1006
#define SC_INVALID_SOCKET (~(uintptr_t)0)

typedef struct { DWORD dwLowDateTime; DWORD dwHighDateTime; } sc_FILETIME;

typedef struct {
    int16_t  sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char     sin_zero[8];
} sc_sockaddr_in;

typedef struct { char data[512]; } sc_WSADATA;

/* kernel32 */
typedef HMODULE  (__stdcall *fn_LoadLibraryA)(LPCSTR);
typedef void*    (__stdcall *fn_GetProcAddress)(HMODULE, LPCSTR);
typedef HANDLE   (__stdcall *fn_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL     (__stdcall *fn_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL     (__stdcall *fn_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL     (__stdcall *fn_CloseHandle)(HANDLE);
typedef void     (__stdcall *fn_Sleep)(DWORD);
typedef LPVOID   (__stdcall *fn_VirtualAlloc)(LPVOID, size_t, DWORD, DWORD);
typedef BOOL     (__stdcall *fn_VirtualFree)(LPVOID, size_t, DWORD);
typedef DWORD    (__stdcall *fn_GetLastError)(void);
typedef void     (__stdcall *fn_ExitThread)(DWORD);
typedef BOOL     (__stdcall *fn_WaitNamedPipeA)(LPCSTR, DWORD);
typedef BOOL     (__stdcall *fn_PeekNamedPipe)(HANDLE, LPVOID, DWORD, LPDWORD, LPDWORD, LPDWORD);
typedef BOOL     (__stdcall *fn_GetComputerNameA)(LPSTR, LPDWORD);
typedef DWORD    (__stdcall *fn_GetCurrentProcessId)(void);
typedef BOOL     (__stdcall *fn_GetUserNameA)(LPSTR, LPDWORD);
typedef DWORD    (__stdcall *fn_GetModuleFileNameA)(HMODULE, LPSTR, DWORD);
typedef DWORD    (__stdcall *fn_GetTickCount)(void);
typedef void     (__stdcall *fn_GetSystemTimeAsFileTime)(sc_FILETIME*);

/* ws2_32 */
typedef int      (__stdcall *fn_WSAStartup)(uint16_t, void*);
typedef uintptr_t(__stdcall *fn_sc_socket)(int, int, int);
typedef int      (__stdcall *fn_sendto)(uintptr_t, const char*, int, int, const void*, int);
typedef int      (__stdcall *fn_recvfrom)(uintptr_t, char*, int, int, void*, int*);
typedef int      (__stdcall *fn_closesocket)(uintptr_t);
typedef uint16_t (__stdcall *fn_htons)(uint16_t);
typedef int      (__stdcall *fn_setsockopt)(uintptr_t, int, int, const char*, int);
typedef uint32_t (__stdcall *fn_inet_addr)(const char*);

/* bcrypt */
typedef long     (__stdcall *fn_BCryptGenRandom)(void*, BYTE*, DWORD, DWORD);
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002

typedef struct {
    fn_LoadLibraryA      LoadLibraryA;
    fn_GetProcAddress    GetProcAddress;
    fn_CreateFileA       CreateFileA;
    fn_ReadFile          ReadFile;
    fn_WriteFile         WriteFile;
    fn_CloseHandle       CloseHandle;
    fn_Sleep             Sleep;
    fn_VirtualAlloc      VirtualAlloc;
    fn_VirtualFree       VirtualFree;
    fn_GetLastError      GetLastError;
    fn_ExitThread        ExitThread;
    fn_WaitNamedPipeA    WaitNamedPipeA;
    fn_PeekNamedPipe     PeekNamedPipe;
    fn_GetComputerNameA  GetComputerNameA;
    fn_GetCurrentProcessId GetCurrentProcessId;
    fn_GetUserNameA      GetUserNameA;
    fn_GetModuleFileNameA GetModuleFileNameA;
    fn_GetTickCount      GetTickCount;
    fn_GetSystemTimeAsFileTime GetSystemTimeAsFileTime;

    fn_WSAStartup        WSAStartup;
    fn_sc_socket         socket;
    fn_sendto            sendto;
    fn_recvfrom          recvfrom;
    fn_closesocket       closesocket;
    fn_htons             htons;
    fn_setsockopt        setsockopt;
    fn_inet_addr         inet_addr;

    fn_BCryptGenRandom   BCryptGenRandom;
} win_api_t;

extern win_api_t api;

int sc_resolve_apis(void);

static inline void sc_random_bytes(uint8_t *buf, uint32_t len)
{
    if (api.BCryptGenRandom)
        api.BCryptGenRandom(0, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

#endif
