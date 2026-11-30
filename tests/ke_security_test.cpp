// Key exchange security tests (Uji 6-9).
// Runs the real LK3/1 Channel and the ML-KEM-512 primitives natively and prints one
// JSON line per case, then a summary. Exit code 1 if any case fails.
#include "pqc_session.h"
#include "mlkem_native.h"
extern "C" {
#include "fndsa.h"
}
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
using namespace pqc;
using namespace pqc::session;

namespace {
unsigned passed = 0, failed = 0;
Identity client = {}, server = {}, attacker = {};
// Byte offsets in M2/M3 (docs/protokol-sesi-pqc.md, wire format).
constexpr size_t M2_PK = 5 + 32 + 16, M2_BODY = M2_PK + KEM_PK, M3_CT = 5;
constexpr char SERVER_CONTEXT[] = "infus/session-v1/server";

// Raw ML-KEM-512; the protocol adds signatures, HKDF and finished tags on top.
bool kem_keypair(uint8_t pk[KEM_PK], uint8_t sk[KEM_SK]) {
    uint8_t coins[64];
    bool ok = random_bytes(coins, sizeof(coins)) && pqc_mlkem_keypair_derand(pk, sk, coins) == 0;
    erase(coins, sizeof(coins));
    return ok;
}
bool kem_encaps(const uint8_t pk[KEM_PK], uint8_t ct[KEM_CT], uint8_t key[32]) {
    uint8_t coins[32];
    bool ok = random_bytes(coins, sizeof(coins)) && pqc_mlkem_enc_derand(ct, key, pk, coins) == 0;
    erase(coins, sizeof(coins));
    return ok;
}
bool kem_decaps(const uint8_t ct[KEM_CT], const uint8_t sk[KEM_SK], uint8_t key[32]) {
    return pqc_mlkem_dec(key, ct, sk) == 0;
}
// First 8 bytes of SHA256(key): shows both keys match without printing them.
void fingerprint(const uint8_t key[32], uint8_t out[8]) {
    uint8_t hash[32];
    sha256(key, 32, hash);
    std::memcpy(out, hash, 8);
}

void report(int uji, const char* name, bool ok, const std::string& detail) {
    std::printf("{\"uji\":%d,\"case\":\"%s\",\"passed\":%s,\"detail\":\"%s\"}\n",
                uji, name, ok ? "true" : "false", detail.c_str());
    ok ? ++passed : ++failed;
}
std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
Event rx(Channel& c, const Packet& in, uint64_t now, Packet& out) {
    uint8_t plain[MAX_MESSAGE]; size_t n = 0;
    return c.receive(in.data, in.size, now, out, plain, n);
}
struct Session {
    Packet m1, m2, m3, m4, data;
    bool ok = false;
};
// Full handshake between c and s; keeps every frame for replay tests.
Session handshake(Channel& c, Channel& s, uint64_t now) {
    Session h; Packet ignored;
    h.ok = c.begin(now, h.m1) && rx(s, h.m1, now+1, h.m2) == Event::Send &&
        rx(c, h.m2, now+2, h.m3) == Event::Send && rx(s, h.m3, now+3, h.m4) == Event::Established &&
        rx(c, h.m4, now+4, ignored) == Event::Established;
    const uint8_t text[] = "uji key exchange";
    h.ok = h.ok && c.encrypt(text, sizeof(text), now+5, h.data);
    return h;
}
bool decrypts(Channel& receiver, const Packet& p, uint64_t now) {
    uint8_t plain[MAX_MESSAGE]; size_t n = 0; Packet out;
    return receiver.receive(p.data, p.size, now, out, plain, n) == Event::Plaintext;
}

void uji6() {
    // ML-KEM: both sides derive the same key; the key never appears on the wire.
    unsigned same = 0, hidden = 0;
    uint8_t pk[KEM_PK], sk[KEM_SK], ct[KEM_CT], a[32], b[32], fa[8] = {}, fb[8] = {};
    for (unsigned i = 0; i < 31; ++i) {
        bool ok = kem_keypair(pk, sk) && kem_encaps(pk, ct, a) && kem_decaps(ct, sk, b);
        same += ok && !std::memcmp(a, b, 32);
        std::string wire = hex(pk, KEM_PK) + hex(ct, KEM_CT);
        hidden += wire.find(hex(a, 32)) == std::string::npos;
        if (i == 0) { fingerprint(a, fa); fingerprint(b, fb); }
    }
    report(6, "ml-kem shared key equal on both sides", same == 31 && hidden == 31,
           std::to_string(same) + "/31 equal, key absent from pk||ct in " + std::to_string(hidden) +
           "/31, sample fingerprint " + hex(fa, 8) + " == " + hex(fb, 8));
    // Full protocol: equal session id, and each side decrypts what the other encrypted.
    unsigned ok = 0;
    for (unsigned i = 0; i < 10; ++i) {
        Channel c(Role::Client, client), s(Role::Server, server);
        Session h = handshake(c, s, 1000 + i * 100);
        Packet back; const uint8_t reply[] = "ack";
        ok += h.ok && !std::memcmp(c.id(), s.id(), 16) && decrypts(s, h.data, 1000 + i * 100 + 6) &&
            s.encrypt(reply, sizeof(reply), 1000 + i * 100 + 7, back) && decrypts(c, back, 1000 + i * 100 + 8);
    }
    report(6, "lk3 handshake gives matching directional keys", ok == 10,
           std::to_string(ok) + "/10 sessions: same session id, c2s and s2c data decrypt");
}

void uji7() {
    uint8_t pk[KEM_PK], sk[KEM_SK], ct[KEM_CT], a[32], b[32];
    kem_keypair(pk, sk); kem_encaps(pk, ct, a);
    ct[100] ^= 1;
    bool rejected = kem_decaps(ct, sk, b) && std::memcmp(a, b, 32);
    report(7, "1-bit flip in KEM ciphertext gives a different key (implicit rejection)", rejected,
           "decapsulation returns success but key differs; finished tag check fails closed");
    ct[100] ^= 1;
    uint8_t bad_pk[KEM_PK]; std::memcpy(bad_pk, pk, KEM_PK); bad_pk[10] ^= 1;
    uint8_t ct2[KEM_CT], c[32], d[32];
    bool differs = kem_encaps(bad_pk, ct2, c) && kem_decaps(ct2, sk, d) && std::memcmp(c, d, 32);
    report(7, "1-bit flip in KEM public key gives mismatched keys", differs,
           "encapsulation under modified pk does not match the owner's decapsulation");

    Packet out;
    {
        Channel cl(Role::Client, client), sv(Role::Server, server);
        Session h; cl.begin(1, h.m1); rx(sv, h.m1, 2, h.m2);
        Packet m2 = h.m2; m2.data[M2_PK + 7] ^= 1;
        report(7, "flipped KEM public key in M2 rejected by client", rx(cl, m2, 3, out) == Event::Rejected,
               "server signature covers M1||M2 body including the KEM public key");
    }
    {
        Channel cl(Role::Client, client), sv(Role::Server, server);
        Session h; cl.begin(1, h.m1); rx(sv, h.m1, 2, h.m2); rx(cl, h.m2, 3, h.m3);
        Packet m3 = h.m3; m3.data[M3_CT + 7] ^= 1;
        bool rej = rx(sv, m3, 4, out) == Event::Rejected && !sv.active();
        report(7, "flipped KEM ciphertext in M3 rejected by server", rej,
               "client signature covers the ciphertext; server never activates");
    }
    {
        // MITM 1: attacker swaps in its own ML-KEM public key, keeps the server signature.
        Channel cl(Role::Client, client), sv(Role::Server, server);
        Session h; cl.begin(1, h.m1); rx(sv, h.m1, 2, h.m2);
        uint8_t apk[KEM_PK], ask[KEM_SK]; kem_keypair(apk, ask);
        Packet m2 = h.m2; std::memcpy(m2.data + M2_PK, apk, KEM_PK);
        report(7, "MITM replaces KEM public key (old signature)", rx(cl, m2, 3, out) == Event::Rejected,
               "signature no longer matches; client never encapsulates to the attacker");
        // MITM 2: attacker also re-signs M2 with its own FN-DSA key.
        static uint8_t transcript[HELLO_SIZE + M2_BODY];
        std::memcpy(transcript, h.m1.data, HELLO_SIZE);
        std::memcpy(transcript + HELLO_SIZE, m2.data, M2_BODY);
        static uint8_t workspace[SIGN_WORKSPACE];
        bool signed_ok = sign(attacker.secret, SERVER_CONTEXT, transcript, sizeof(transcript),
                              m2.data + M2_BODY, workspace);
        report(7, "MITM re-signs M2 with attacker identity", signed_ok && rx(cl, m2, 3, out) == Event::Rejected,
               "client verifies against the pinned server public key only");
    }
    {
        // MITM 3: attacker encapsulates to the server's key itself and forwards its own M3.
        Channel cl(Role::Client, client), sv(Role::Server, server);
        Session h; cl.begin(1, h.m1); rx(sv, h.m1, 2, h.m2); rx(cl, h.m2, 3, h.m3);
        Packet m3 = h.m3; uint8_t secret[32], coins[32] = {1};
        bool forged = pqc_mlkem_enc_derand(m3.data + M3_CT, secret, h.m2.data + M2_PK, coins) == 0;
        report(7, "MITM substitutes its own KEM ciphertext in M3",
               forged && rx(sv, m3, 4, out) == Event::Rejected && !sv.active(),
               "server checks the pinned client signature before decapsulation");
    }
}

void uji8() {
    Channel cl(Role::Client, client), sv(Role::Server, server);
    Session a = handshake(cl, sv, 100);
    Packet out;
    // New handshake B on the same channels; replay frames of A into it.
    cl.reset(); sv.reset();
    Session b; cl.begin(200, b.m1); rx(sv, b.m1, 201, b.m2);
    report(8, "old M2 replayed to client in new handshake", rx(cl, a.m2, 202, out) == Event::Rejected,
           "server signature binds the client's fresh nonce in M1");
    rx(cl, b.m2, 203, b.m3);
    bool rej = rx(sv, a.m3, 204, out) == Event::Rejected && !sv.active();
    report(8, "old M3 replayed to server in new handshake", rej,
           "transcript hash differs; signature and finished tag fail");
    report(8, "old M4 replayed to client in new handshake", rx(cl, a.m4, 205, out) == Event::Rejected && !cl.active(),
           "session id and finished tag belong to session A");
    // Attacker replays only the old M1: the server answers with fresh values the
    // attacker cannot complete without the client's private key.
    Channel sv2(Role::Server, server); Packet m2_replay;
    bool fresh = rx(sv2, a.m1, 300, m2_replay) == Event::Send &&
        std::memcmp(m2_replay.data + 5, a.m2.data + 5, 32 + 16 + KEM_PK);
    bool closed = fresh && rx(sv2, a.m3, 301, out) == Event::Rejected && !sv2.active();
    report(8, "old M1 replayed: server sends new nonce/session/KEM key, old M3 still rejected", closed,
           "no session is formed from recorded handshake frames");
    report(8, "old data frame rejected after reset", !decrypts(sv, a.data, 302),
           "keys of session A were erased on reset");
}

void uji9() {
    std::set<std::string> ids, pks, keys;
    Packet prev; bool have_prev = false; unsigned stale = 0, total = 0;
    for (unsigned i = 0; i < 10; ++i) {
        Channel c(Role::Client, client), s(Role::Server, server);
        Session h = handshake(c, s, 5000 + i * 100);
        ids.insert(hex(c.id(), 16)); pks.insert(hex(h.m2.data + M2_PK, KEM_PK));
        if (have_prev) { ++total; stale += !decrypts(s, prev, 5000 + i * 100 + 9); }
        prev = h.data; have_prev = h.ok;
    }
    report(9, "every session has a new session id and ephemeral KEM key", ids.size() == 10 && pks.size() == 10,
           std::to_string(ids.size()) + " distinct ids, " + std::to_string(pks.size()) + " distinct KEM public keys of 10");
    report(9, "data frame from previous session rejected in next session", stale == total && total == 9,
           std::to_string(stale) + "/" + std::to_string(total) + " old frames rejected");
    uint8_t pk[KEM_PK], sk[KEM_SK], ct[KEM_CT], k[32];
    for (unsigned i = 0; i < 31; ++i)
        if (kem_keypair(pk, sk) && kem_encaps(pk, ct, k)) keys.insert(hex(k, 32));
    report(9, "31 key exchanges give 31 different keys", keys.size() == 31,
           std::to_string(keys.size()) + " distinct derived keys");
}
}

int main() {
    bool keys = fndsa_keygen(DEGREE, client.secret, client.public_key) == 1 &&
        fndsa_keygen(DEGREE, server.secret, server.public_key) == 1 &&
        fndsa_keygen(DEGREE, attacker.secret, attacker.public_key) == 1;
    if (!keys) { std::puts("{\"error\":\"identity generation failed\"}"); return 1; }
    std::memcpy(client.peer, server.public_key, SIGN_PK);
    std::memcpy(server.peer, client.public_key, SIGN_PK);
    std::memcpy(attacker.peer, server.public_key, SIGN_PK);
    uji6(); uji7(); uji8(); uji9();
    std::printf("{\"summary\":true,\"passed\":%u,\"failed\":%u,\"profile\":\"LK3/1 ML-KEM-512 prospective FN-DSA-512 ChaCha20-Poly1305\"}\n",
                passed, failed);
    return failed ? 1 : 0;
}
