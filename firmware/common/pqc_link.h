#pragma once
// Encrypted MQTT links between this ESP32 and its peers: protocol LK3/1
// (ML-KEM-512 + FN-DSA-512 handshake, ChaCha20-Poly1305 data) over a public broker.
//
// One MQTT client, one crypto worker task and one pqc::session::Channel per link.
// A Client link starts and renews the handshake; a Server link answers it. The
// application only ever sees authenticated plaintext through poll().
#include <stddef.h>
#include <stdint.h>
#include "pqc_session.h"

namespace pqc_link {
constexpr size_t MAX_LINKS = 2, MAX_TEXT = pqc::MAX_MESSAGE;

struct Link {
    const char* name;                       // log label, e.g. "ranjang01"
    pqc::session::Role role;
    const char* inbound;                    // topic this device subscribes to
    const char* outbound;                   // topic this device publishes to
    const pqc::session::Identity* identity; // own key pair + pinned peer public key
};

enum class UpdateKind : uint8_t { Established, Message, Lost };
struct Update {
    uint8_t link;
    UpdateKind kind;
    size_t length;
    char text[MAX_TEXT + 1];  // NUL-terminated authenticated plaintext (Message only)
};

// Allocates the channels, then starts Wi-Fi (Wokwi-GUEST), MQTT and the crypto worker.
// device names the MQTT client id; links and their identities must stay valid for the whole program.
bool begin(const char* device, const char* broker, uint16_t port, const Link* links, size_t count);
// Queues text (1..160 bytes) for encryption on an established link. Call from loop() only.
bool send(uint8_t link, const char* text);
// Non-blocking; returns the next authenticated message or link state change.
bool poll(Update& update);
bool established(uint8_t link);
}  // namespace pqc_link
