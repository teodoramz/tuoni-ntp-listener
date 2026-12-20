/*
 * Minimal test DLL - only pipe IPC, no sockets.
 * Tests whether the agent's reflective loader works with our DLL.
 */
#include <windows.h>
#include <stdint.h>

static void my_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t*)dst;
    const uint8_t *s = (const uint8_t*)src;
    while (n--) *d++ = *s++;
}

static size_t my_strlen(const char *s) {
    size_t n = 0; while (*s++) n++; return n;
}

#define TLV_IS_REQUEST    0x01
#define TLV_SEQUENCE      0x02
#define TLV_DATA          0x04
#define TLV_METADATA_REQ  0x21
#define TLV_RESULT_REQ    0x22
#define TLV_PARENT_FLAG   0x80
#define MAX_FRAME         (64 * 1024)

static int pipe_read_exact(HANDLE h, uint8_t *buf, uint32_t count) {
    uint32_t total = 0;
    while (total < count) {
        DWORD nr = 0;
        if (!ReadFile(h, buf+total, count-total, &nr, NULL)) return -1;
        if (nr == 0) return -1;
        total += nr;
    }
    return 0;
}

static int pipe_read_msg(HANDLE h, uint8_t **out, uint32_t *out_len) {
    uint32_t len = 0;
    if (pipe_read_exact(h, (uint8_t*)&len, 4) != 0) return -1;
    if (len == 0 || len > MAX_FRAME) { *out = NULL; *out_len = 0; return len == 0 ? 0 : -1; }
    uint8_t *buf = (uint8_t*)VirtualAlloc(0, len, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE);
    if (!buf) return -1;
    if (pipe_read_exact(h, buf, len) != 0) { VirtualFree(buf, 0, MEM_RELEASE); return -1; }
    *out = buf; *out_len = len;
    return 0;
}

static int pipe_write_msg(HANDLE h, const uint8_t *data, uint32_t len) {
    DWORD nw = 0;
    if (!WriteFile(h, &len, 4, &nw, NULL) || nw != 4) return -1;
    uint32_t total = 0;
    while (total < len) {
        nw = 0;
        if (!WriteFile(h, data+total, len-total, &nw, NULL) || nw == 0) return -1;
        total += nw;
    }
    return 0;
}

static uint32_t tlv_write(uint8_t *buf, uint8_t type, const void *data, uint32_t dlen) {
    buf[0] = type;
    my_memcpy(buf+1, &dlen, 4);
    if (data && dlen > 0) my_memcpy(buf+5, data, dlen);
    return 5 + dlen;
}

static uint32_t tlv_write_parent(uint8_t *buf, uint8_t type, const uint8_t *c, uint32_t clen) {
    buf[0] = type | TLV_PARENT_FLAG;
    my_memcpy(buf+1, &clen, 4);
    if (c && clen > 0) my_memcpy(buf+5, c, clen);
    return 5 + clen;
}

__declspec(dllexport) void __cdecl start(const char *pipeName) {
    if (!pipeName || !*pipeName) return;

    char path[512];
    const char prefix[] = "\\\\.\\pipe\\";
    size_t plen = sizeof(prefix) - 1;
    size_t nlen = my_strlen(pipeName);
    if (plen + nlen >= sizeof(path)) return;
    my_memcpy(path, prefix, plen);
    my_memcpy(path + plen, pipeName, nlen);
    path[plen + nlen] = '\0';

    HANDLE pipe = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                              0, NULL, OPEN_EXISTING, 0, NULL);
    if (pipe == INVALID_HANDLE_VALUE) return;

    DWORD mode = PIPE_READMODE_BYTE;
    SetNamedPipeHandleState(pipe, &mode, NULL, NULL);

    /* Read initial configuration (discard) */
    uint8_t *cfg = NULL; uint32_t cfg_len = 0;
    if (pipe_read_msg(pipe, &cfg, &cfg_len) != 0) { CloseHandle(pipe); return; }
    if (cfg) VirtualFree(cfg, 0, MEM_RELEASE);

    /* Simple heartbeat loop using pipe IPC */
    int seq = 1;
    while (1) {
        /* Request metadata */
        uint8_t children[64], msg[128];
        uint32_t off = 0;
        uint8_t yes = 0x01;
        off += tlv_write(children+off, TLV_IS_REQUEST, &yes, 1);
        off += tlv_write(children+off, TLV_SEQUENCE, &seq, 4);
        uint32_t mlen = tlv_write_parent(msg, TLV_METADATA_REQ, children, off);
        if (pipe_write_msg(pipe, msg, mlen) != 0) break;
        seq++;

        uint8_t *resp = NULL; uint32_t rlen = 0;
        if (pipe_read_msg(pipe, &resp, &rlen) != 0) break;
        if (!resp) break;
        VirtualFree(resp, 0, MEM_RELEASE);

        /* Request data to send */
        off = 0;
        off += tlv_write(children+off, TLV_IS_REQUEST, &yes, 1);
        off += tlv_write(children+off, TLV_SEQUENCE, &seq, 4);
        mlen = tlv_write_parent(msg, TLV_RESULT_REQ, children, off);
        if (pipe_write_msg(pipe, msg, mlen) != 0) break;
        seq++;

        resp = NULL; rlen = 0;
        if (pipe_read_msg(pipe, &resp, &rlen) != 0) break;
        if (resp) VirtualFree(resp, 0, MEM_RELEASE);

        Sleep(5000);
    }

    CloseHandle(pipe);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID res) {
    (void)h; (void)r; (void)res; return TRUE;
}
BOOL WINAPI DllMainCRTStartup(HINSTANCE h, DWORD r, LPVOID res) {
    return DllMain(h, r, res);
}
