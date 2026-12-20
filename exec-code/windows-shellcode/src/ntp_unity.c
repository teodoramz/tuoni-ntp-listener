/*
 * Unity build: all shellcode sources as one translation unit.
 * Eliminates MinGW .refptr indirection for the global `api` struct.
 */
#include "crt_stubs.c"
#include "win_api.c"
#include "pipe_ipc.c"
#include "crypto.c"
#include "ntp_shellcode.c"
