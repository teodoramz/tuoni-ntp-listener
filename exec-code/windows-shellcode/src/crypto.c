#include "crypto.h"

/* ========== Utility ========== */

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
    return (int)(1 & ((d - 1) >> 8));  /* 1 if equal */
}

/* ========== ChaCha20 ========== */

#define QR(a,b,c,d) do { \
    a += b; d ^= a; d = rotl32(d,16); \
    c += d; b ^= c; b = rotl32(b,12); \
    a += b; d ^= a; d = rotl32(d, 8); \
    c += d; b ^= c; b = rotl32(b, 7); \
} while(0)

void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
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

void chacha20_encrypt(const uint8_t key[32], const uint8_t nonce[12],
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

/* HChaCha20: 256-bit output from (key, 128-bit nonce) */
void hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t subkey[32]) {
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
    /* HChaCha20 output = first 4 + last 4 words (no add-back) */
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

/* ========== Poly1305 ========== */

void poly1305_mac(const uint8_t *msg, size_t len,
                  const uint8_t key[32], uint8_t tag[16]) {
    /* r clamped */
    uint64_t r0 = load64_le(key)   & 0x0ffffffc0fffffff;
    uint64_t r1 = load64_le(key+8) & 0x0ffffffc0ffffffc;

    /* Split r into 26-bit limbs for safe multiplication */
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

    /* Final reduction */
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

    uint32_t mask = (g4 >> 31) - 1;  /* all-ones if g4 >= 0 (i.e. h >= p) */
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0&mask)|g0; h1 = (h1&mask)|g1; h2 = (h2&mask)|g2; h3 = (h3&mask)|g3; h4 = (h4&mask)|g4;

    uint64_t hh0 = (uint64_t)h0 | ((uint64_t)h1 << 26) | ((uint64_t)h2 << 52);
    uint64_t hh1 = (h2 >> 12) | ((uint64_t)h3 << 14) | ((uint64_t)h4 << 40);

    /* Add s (second 128 bits of key) */
    uint64_t s0 = load64_le(key+16);
    uint64_t ss1 = load64_le(key+24);
    hh0 += s0;
    hh1 += ss1 + (hh0 < s0 ? 1 : 0);

    store64_le(tag, hh0);
    store64_le(tag+8, hh1);
}

/* ========== XChaCha20-Poly1305 AEAD ========== */

int xchacha20_poly1305_encrypt(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext, uint8_t tag[16])
{
    uint8_t subkey[32];
    hchacha20(key, nonce, subkey);

    /* Sub-nonce for ChaCha20: [4 zero bytes][last 8 bytes of nonce] */
    uint8_t sub_nonce[12];
    mem_zero(sub_nonce, 4);
    for (int i = 0; i < 8; i++) sub_nonce[4+i] = nonce[16+i];

    /* Generate Poly1305 key from first 32 bytes of ChaCha20 stream (counter=0) */
    uint8_t poly_key[64];
    uint8_t zeros[64];
    mem_zero(zeros, 64);
    chacha20_encrypt(subkey, sub_nonce, 0, zeros, poly_key, 64);

    /* Encrypt plaintext with counter starting at 1 */
    chacha20_encrypt(subkey, sub_nonce, 1, plaintext, ciphertext, pt_len);

    /* Compute Poly1305 tag over: AAD || pad || ciphertext || pad || lengths */
    /* We need to build the MAC input */
    size_t aad_padded = aad_len + ((16 - (aad_len & 15)) & 15);
    size_t ct_padded = pt_len + ((16 - (pt_len & 15)) & 15);
    size_t mac_input_len = aad_padded + ct_padded + 16;

    /* Allocate on stack (max ~2500 bytes for our use case) */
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

int xchacha20_poly1305_decrypt(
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

    /* Verify tag */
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

/* ========== X25519 (Curve25519) — TweetNaCl style ========== */
/* Field element: 16 limbs of int64_t, ~16 bits each */

typedef int64_t gf[16];

static void gf_set(gf o, int64_t v) {
    int i;
    for (i = 0; i < 16; i++) o[i] = 0;
    o[0] = v;
}

static void gf_cpy(gf o, const gf a) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i];
}

static void gf_add(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void gf_car25519(gf o) {
    int i;
    int64_t c;
    for (i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i+1)*(i<15)] += c - 1 + 37*(c-1)*(i==15);
        o[i] -= c << 16;
    }
}

static void gf_mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            t[i+j] += a[i] * b[j];
    for (i = 0; i < 15; i++) t[i] += 38 * t[i+16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    gf_car25519(o);
    gf_car25519(o);
}

static void gf_sq(gf o, const gf a) {
    gf_mul(o, a, a);
}

static void gf_inv(gf o, const gf a) {
    gf c;
    int i;
    gf_cpy(c, a);
    for (i = 253; i >= 0; i--) {
        gf_sq(c, c);
        if (i != 2 && i != 4) gf_mul(c, c, a);
    }
    gf_cpy(o, c);
}

static void gf_pack(uint8_t out[32], const gf n) {
    int i, j;
    gf m, t;
    gf_cpy(t, n);
    gf_car25519(t);
    gf_car25519(t);
    gf_car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1);
            m[i-1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        for (i = 0; i < 16; i++)
            t[i] = t[i] * b + m[i] * (1 - b);
    }
    for (i = 0; i < 16; i++) {
        out[2*i] = (uint8_t)(t[i] & 0xff);
        out[2*i+1] = (uint8_t)(t[i] >> 8);
    }
}

static void gf_unpack(gf o, const uint8_t n[32]) {
    int i;
    for (i = 0; i < 16; i++)
        o[i] = (int64_t)n[2*i] + ((int64_t)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}

static void gf_cswap(gf p, gf q, int64_t b) {
    int i;
    int64_t t;
    b = -b;
    for (i = 0; i < 16; i++) {
        t = b & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static const gf _121665 = {0xDB41, 1};

void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    int64_t r;
    int i;
    gf a, b, c, d, e, f, bp, t;

    for (i = 0; i < 31; i++) z[i] = scalar[i];
    z[31] = (scalar[31] & 127) | 64;
    z[0] = scalar[0] & 248;

    gf_unpack(bp, point);
    for (i = 0; i < 16; i++) {
        b[i] = bp[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (i = 254; i >= 0; --i) {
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

void x25519_scalarmult_base(uint8_t out[32], const uint8_t scalar[32]) {
    uint8_t base[32];
    mem_zero(base, 32);
    base[0] = 9;
    x25519_scalarmult(out, scalar, base);
}
