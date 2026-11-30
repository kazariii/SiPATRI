// Line-oriented driver for tests/test_crypto_vectors.py. Each stdin line is one
// operation with hex arguments ("-" = empty); one hex result line is printed.
//   sha <data> | hkdf <secret32> <salt32> <info> | chacha <key> <nonce> <counter> <data>
//   poly <key32> <data> | aead <key> <nonce> <aad> <plain>
// aead prints ciphertext||tag after checking decryption and tag-forgery rejection.
#include "pqc_crypto.h"
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
using Bytes = std::vector<uint8_t>;

static Bytes unhex(const std::string& s) {
    Bytes out;
    if (s == "-") return out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(uint8_t(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}
static void print(const Bytes& b) {
    for (uint8_t x : b) std::printf("%02x", x);
    std::printf("\n");
}
static void fail(const char* why) { std::printf("ERR %s\n", why); }

int main() {
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream in(line);
        std::string op, a, b, c, d;
        in >> op >> a >> b >> c >> d;
        if (op == "sha") {
            Bytes data = unhex(a), hash(32);
            pqc::sha256(data.data(), data.size(), hash.data());
            print(hash);
        } else if (op == "hkdf") {
            Bytes secret = unhex(a), salt = unhex(b), info = unhex(c), key(32);
            if (secret.size() != 32 || salt.size() != 32) { fail("size"); continue; }
            pqc::hkdf(secret.data(), salt.data(), info.data(), info.size(), key.data());
            print(key);
        } else if (op == "chacha") {
            Bytes key = unhex(a), nonce = unhex(b), data = unhex(d), out(data.size());
            if (!pqc::chacha20(key.data(), nonce.data(), uint32_t(std::stoul(c)), data.data(), data.size(), out.data())) { fail("chacha"); continue; }
            print(out);
        } else if (op == "poly") {
            Bytes key = unhex(a), data = unhex(b), tag(16);
            pqc::poly1305(key.data(), data.data(), data.size(), tag.data());
            print(tag);
        } else if (op == "aead") {
            Bytes key = unhex(a), nonce = unhex(b), aad = unhex(c), plain = unhex(d);
            Bytes cipher(plain.size() + 1), tag(16), back(plain.size() + 1);
            if (!pqc::aead(false, key.data(), nonce.data(), aad.data(), aad.size(), plain.data(), plain.size(), cipher.data(), tag.data())) { fail("seal"); continue; }
            if (!pqc::aead(true, key.data(), nonce.data(), aad.data(), aad.size(), cipher.data(), plain.size(), back.data(), tag.data()) ||
                !std::equal(plain.begin(), plain.end(), back.begin())) { fail("open"); continue; }
            Bytes forged = tag; forged[0] ^= 1;
            if (pqc::aead(true, key.data(), nonce.data(), aad.data(), aad.size(), cipher.data(), plain.size(), back.data(), forged.data())) { fail("forgery accepted"); continue; }
            cipher.resize(plain.size());
            cipher.insert(cipher.end(), tag.begin(), tag.end());
            print(cipher);
        } else {
            fail("op");
        }
    }
    return 0;
}
