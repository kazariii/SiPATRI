// One portable implementation of SHA-256, HMAC/HKDF-SHA256 (RFC 5869), ChaCha20,
// Poly1305 and ChaCha20-Poly1305 (RFC 8439) for ESP32, native hosts and WebAssembly.
// Only the operating-system RNG differs per platform. No Mbed TLS/OpenSSL dependency:
// the same source compiles in the Wokwi web Arduino builder regardless of its core.
#include "pqc_crypto.h"
#include <cstring>
extern "C" {
#include "fndsa.h"
}
#if defined(ARDUINO)
#if __has_include(<esp_random.h>)
#include <esp_random.h>  // ESP-IDF 4.4+; IDF 5 no longer pulls it in via esp_system.h
#else
#include <esp_system.h>
#endif
#elif defined(__wasm__)
extern "C" __attribute__((import_module("env"), import_name("pqc_random")))
void pqc_random(void* out, size_t length);
#elif defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#else
#include <unistd.h>
#endif

namespace pqc {
namespace {
uint32_t load32(const uint8_t* p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
void store32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v); p[1] = uint8_t(v >> 8); p[2] = uint8_t(v >> 16); p[3] = uint8_t(v >> 24);
}
uint32_t rotr(uint32_t v, unsigned n) { return (v >> n) | (v << (32 - n)); }
uint32_t rotl(uint32_t v, unsigned n) { return (v << n) | (v >> (32 - n)); }

// ---- SHA-256 (FIPS 180-4) ----
const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
struct Sha256 {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint8_t buffer[64] = {};
    uint64_t total = 0;
    void block(const uint8_t* p) {
        uint32_t w[64];
        for (unsigned i = 0; i < 16; ++i)
            w[i] = uint32_t(p[4*i]) << 24 | uint32_t(p[4*i+1]) << 16 | uint32_t(p[4*i+2]) << 8 | p[4*i+3];
        for (unsigned i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
            const uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
        for (unsigned i = 0; i < 64; ++i) {
            const uint32_t t1 = k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
            const uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
            k = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
        erase(w, sizeof(w));
    }
    void update(const void* data, size_t length) {
        if (!length) return;
        const uint8_t* p = static_cast<const uint8_t*>(data);
        size_t used = total % 64;
        total += length;
        if (used) {
            const size_t take = length < 64 - used ? length : 64 - used;
            std::memcpy(buffer + used, p, take); p += take; length -= take; used += take;
            if (used < 64) return;
            block(buffer);
        }
        for (; length >= 64; p += 64, length -= 64) block(p);
        std::memcpy(buffer, p, length);
    }
    void finish(uint8_t out[32]) {
        const uint64_t bits = total * 8;
        const uint8_t pad = 0x80;
        update(&pad, 1);
        const uint8_t zero[64] = {};
        update(zero, (120 - total % 64) % 64);
        uint8_t length[8];
        for (unsigned i = 0; i < 8; ++i) length[i] = uint8_t(bits >> (56 - 8*i));
        update(length, 8);
        for (unsigned i = 0; i < 8; ++i) {
            out[4*i] = uint8_t(h[i] >> 24); out[4*i+1] = uint8_t(h[i] >> 16);
            out[4*i+2] = uint8_t(h[i] >> 8); out[4*i+3] = uint8_t(h[i]);
        }
        erase(this, sizeof(*this));
    }
};

void hmac(const uint8_t* key, size_t key_length, const uint8_t* a, size_t a_length,
          const uint8_t* b, size_t b_length, uint8_t out[32]) {
    uint8_t pad[64] = {}, inner[32];
    if (key_length > 64) { Sha256 s; s.update(key, key_length); s.finish(pad); }
    else std::memcpy(pad, key, key_length);
    for (auto& x : pad) x ^= 0x36;
    Sha256 in; in.update(pad, 64); in.update(a, a_length); in.update(b, b_length); in.finish(inner);
    for (auto& x : pad) x ^= 0x36 ^ 0x5c;
    Sha256 outer; outer.update(pad, 64); outer.update(inner, 32); outer.finish(out);
    erase(pad, sizeof(pad)); erase(inner, sizeof(inner));
}

// ---- ChaCha20 (RFC 8439 section 2.3) ----
void quarter(uint32_t* x, unsigned a, unsigned b, unsigned c, unsigned d) {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
}
void chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (unsigned i = 0; i < 8; ++i) s[4+i] = load32(key + 4*i);
    s[12] = counter;
    for (unsigned i = 0; i < 3; ++i) s[13+i] = load32(nonce + 4*i);
    uint32_t x[16];
    std::memcpy(x, s, sizeof(x));
    for (unsigned i = 0; i < 10; ++i) {
        quarter(x, 0, 4, 8, 12); quarter(x, 1, 5, 9, 13); quarter(x, 2, 6, 10, 14); quarter(x, 3, 7, 11, 15);
        quarter(x, 0, 5, 10, 15); quarter(x, 1, 6, 11, 12); quarter(x, 2, 7, 8, 13); quarter(x, 3, 4, 9, 14);
    }
    for (unsigned i = 0; i < 16; ++i) store32(out + 4*i, x[i] + s[i]);
    erase(s, sizeof(s)); erase(x, sizeof(x));
}
bool chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                const uint8_t* input, size_t length, uint8_t* output) {
    // The 32-bit block counter must not wrap under one nonce.
    if ((uint64_t(length) + 63) / 64 > uint64_t(0xffffffffu) - counter + 1) return false;
    uint8_t stream[64];
    for (size_t done = 0; done < length; done += 64, ++counter) {
        chacha_block(key, nonce, counter, stream);
        const size_t n = length - done < 64 ? length - done : 64;
        for (size_t i = 0; i < n; ++i) output[done+i] = input[done+i] ^ stream[i];
    }
    erase(stream, sizeof(stream));
    return true;
}

// ---- Poly1305 (RFC 8439 section 2.5), 26-bit limbs, constant time ----
struct Poly1305 {
    uint32_t r[5], h[5] = {}, pad[4];
    uint8_t buffer[16] = {};
    size_t used = 0;
    explicit Poly1305(const uint8_t key[32]) {
        r[0] = load32(key) & 0x3ffffff;
        r[1] = (load32(key+3) >> 2) & 0x3ffff03;
        r[2] = (load32(key+6) >> 4) & 0x3ffc0ff;
        r[3] = (load32(key+9) >> 6) & 0x3f03fff;
        r[4] = (load32(key+12) >> 8) & 0x00fffff;
        for (unsigned i = 0; i < 4; ++i) pad[i] = load32(key + 16 + 4*i);
    }
    void block(const uint8_t m[16], uint32_t hibit) {
        const uint32_t s1 = r[1]*5, s2 = r[2]*5, s3 = r[3]*5, s4 = r[4]*5;
        uint32_t h0 = h[0] + (load32(m) & 0x3ffffff);
        uint32_t h1 = h[1] + ((load32(m+3) >> 2) & 0x3ffffff);
        uint32_t h2 = h[2] + ((load32(m+6) >> 4) & 0x3ffffff);
        uint32_t h3 = h[3] + ((load32(m+9) >> 6) & 0x3ffffff);
        uint32_t h4 = h[4] + ((load32(m+12) >> 8) | hibit);
        uint64_t d0 = uint64_t(h0)*r[0] + uint64_t(h1)*s4 + uint64_t(h2)*s3 + uint64_t(h3)*s2 + uint64_t(h4)*s1;
        uint64_t d1 = uint64_t(h0)*r[1] + uint64_t(h1)*r[0] + uint64_t(h2)*s4 + uint64_t(h3)*s3 + uint64_t(h4)*s2;
        uint64_t d2 = uint64_t(h0)*r[2] + uint64_t(h1)*r[1] + uint64_t(h2)*r[0] + uint64_t(h3)*s4 + uint64_t(h4)*s3;
        uint64_t d3 = uint64_t(h0)*r[3] + uint64_t(h1)*r[2] + uint64_t(h2)*r[1] + uint64_t(h3)*r[0] + uint64_t(h4)*s4;
        uint64_t d4 = uint64_t(h0)*r[4] + uint64_t(h1)*r[3] + uint64_t(h2)*r[2] + uint64_t(h3)*r[1] + uint64_t(h4)*r[0];
        uint32_t c = uint32_t(d0 >> 26); h0 = uint32_t(d0) & 0x3ffffff;
        d1 += c; c = uint32_t(d1 >> 26); h1 = uint32_t(d1) & 0x3ffffff;
        d2 += c; c = uint32_t(d2 >> 26); h2 = uint32_t(d2) & 0x3ffffff;
        d3 += c; c = uint32_t(d3 >> 26); h3 = uint32_t(d3) & 0x3ffffff;
        d4 += c; c = uint32_t(d4 >> 26); h4 = uint32_t(d4) & 0x3ffffff;
        h0 += c*5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;
        h[0] = h0; h[1] = h1; h[2] = h2; h[3] = h3; h[4] = h4;
    }
    void update(const uint8_t* m, size_t length) {
        if (used) {
            const size_t take = length < 16 - used ? length : 16 - used;
            std::memcpy(buffer + used, m, take); m += take; length -= take; used += take;
            if (used < 16) return;
            block(buffer, 1u << 24); used = 0;
        }
        for (; length >= 16; m += 16, length -= 16) block(m, 1u << 24);
        std::memcpy(buffer, m, length); used = length;
    }
    void finish(uint8_t tag[16]) {
        if (used) {
            buffer[used] = 1;
            std::memset(buffer + used + 1, 0, 15 - used);
            block(buffer, 0);
        }
        uint32_t h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4], c;
        c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
        c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
        c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
        c = h4 >> 26; h4 &= 0x3ffffff; h0 += c*5;
        c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;
        // Constant-time selection of h or h - (2^130 - 5).
        uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint32_t g4 = h4 + c - (1u << 26);
        uint32_t keep_g = (g4 >> 31) - 1;
        h0 = (h0 & ~keep_g) | (g0 & keep_g); h1 = (h1 & ~keep_g) | (g1 & keep_g);
        h2 = (h2 & ~keep_g) | (g2 & keep_g); h3 = (h3 & ~keep_g) | (g3 & keep_g);
        h4 = (h4 & ~keep_g) | (g4 & keep_g);
        const uint32_t w0 = h0 | (h1 << 26), w1 = (h1 >> 6) | (h2 << 20);
        const uint32_t w2 = (h2 >> 12) | (h3 << 14), w3 = (h3 >> 18) | (h4 << 8);
        uint64_t f = uint64_t(w0) + pad[0];             store32(tag, uint32_t(f));
        f = uint64_t(w1) + pad[1] + (f >> 32);          store32(tag+4, uint32_t(f));
        f = uint64_t(w2) + pad[2] + (f >> 32);          store32(tag+8, uint32_t(f));
        f = uint64_t(w3) + pad[3] + (f >> 32);          store32(tag+12, uint32_t(f));
        erase(this, sizeof(*this));
    }
};

void aead_tag(const uint8_t otk[32], const uint8_t* aad, size_t aad_length,
              const uint8_t* ciphertext, size_t length, uint8_t tag[16]) {
    static const uint8_t zero[16] = {};
    Poly1305 mac(otk);
    mac.update(aad, aad_length); mac.update(zero, (16 - aad_length % 16) % 16);
    mac.update(ciphertext, length); mac.update(zero, (16 - length % 16) % 16);
    uint8_t lengths[16];
    for (unsigned i = 0; i < 8; ++i) {
        lengths[i] = uint8_t(uint64_t(aad_length) >> (8*i));
        lengths[8+i] = uint8_t(uint64_t(length) >> (8*i));
    }
    mac.update(lengths, 16);
    mac.finish(tag);
}
}

void erase(void* ptr, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (n--) *p++ = 0;
}
bool aead(bool decrypt, const uint8_t key[32], const uint8_t nonce[12],
          const uint8_t* aad, size_t aad_length, const uint8_t* input,
          size_t length, uint8_t* output, uint8_t tag[16]) {
    uint8_t block[64], otk[32], expected[16];
    chacha_block(key, nonce, 0, block);
    std::memcpy(otk, block, 32);
    erase(block, sizeof(block));
    bool ok = true;
    if (decrypt) {
        // Authenticate the ciphertext before releasing any plaintext.
        aead_tag(otk, aad, aad_length, input, length, expected);
        uint8_t different = 0;
        for (unsigned i = 0; i < 16; ++i) different |= expected[i] ^ tag[i];
        ok = different == 0 && chacha_xor(key, nonce, 1, input, length, output);
    } else {
        ok = chacha_xor(key, nonce, 1, input, length, output);
        if (ok) aead_tag(otk, aad, aad_length, output, length, tag);
    }
    erase(otk, sizeof(otk)); erase(expected, sizeof(expected));
    if (!ok) erase(output, length);
    return ok;
}
bool chacha20(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
              const uint8_t* input, size_t length, uint8_t* output) {
    return chacha_xor(key, nonce, counter, input, length, output);
}
bool poly1305(const uint8_t one_time_key[32], const uint8_t* message, size_t length,
              uint8_t tag[16]) {
    Poly1305 mac(one_time_key);
    mac.update(message, length);
    mac.finish(tag);
    return true;
}
bool random_bytes(void* out, size_t length) {
#if defined(ARDUINO)
    // Caller enables the Wi-Fi radio first. Simulator entropy is not hardware assurance.
    esp_fill_random(out, length);
    return true;
#elif defined(__wasm__)
    pqc_random(out, length);  // crypto.getRandomValues in the browser and Node.js.
    return true;
#elif defined(_WIN32)
    return BCryptGenRandom(nullptr, static_cast<PUCHAR>(out), static_cast<ULONG>(length),
                           BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
    uint8_t* p = static_cast<uint8_t*>(out);
    for (size_t n; length; p += n, length -= n) {
        n = length < 256 ? length : 256;  // getentropy() limit per call.
        if (getentropy(p, n) != 0) return false;
    }
    return true;
#endif
}
bool sha256(const void* data, size_t length, uint8_t hash[32]) {
    Sha256 s; s.update(data, length); s.finish(hash);
    return true;
}
bool hkdf(const uint8_t secret[32], const uint8_t salt[32],
          const uint8_t* info, size_t length, uint8_t key[32]) {
    uint8_t prk[32];
    const uint8_t one = 1;
    hmac(salt, 32, secret, 32, nullptr, 0, prk);         // Extract.
    hmac(prk, 32, info, length, &one, 1, key);           // Expand, first 32-byte block.
    erase(prk, sizeof(prk));
    return true;
}
bool sign(const uint8_t secret[SIGN_SK], const char* context, const void* message,
          size_t length, uint8_t signature[SIGNATURE], void* workspace) {
    uint8_t seed[40];
    bool ok = random_bytes(seed, sizeof(seed)) &&
        fndsa_sign_seeded_temp(secret, SIGN_SK, context, std::strlen(context), FNDSA_HASH_ID_RAW,
          message, length, seed, sizeof(seed), signature, SIGNATURE,
          workspace, SIGN_WORKSPACE) == SIGNATURE;
    erase(seed, sizeof(seed)); erase(workspace, SIGN_WORKSPACE);
    if (!ok) erase(signature, SIGNATURE);
    return ok;
}
bool verify(const uint8_t public_key[SIGN_PK], const char* context, const void* message,
            size_t length, const uint8_t signature[SIGNATURE], void* workspace) {
    return fndsa_verify_temp(signature, SIGNATURE, public_key, SIGN_PK, context,
        std::strlen(context), FNDSA_HASH_ID_RAW, message, length, workspace, SIGN_WORKSPACE) == 1;
}
}  // namespace pqc
