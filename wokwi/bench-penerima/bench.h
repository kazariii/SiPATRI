#pragma once
// Benchmark S0-S6 untuk laporan pengujian, dipakai bersama oleh pengirim (Node Ranjang 01)
// dan penerima (Nurse Station). Keduanya ESP32 di Wokwi web dan berbicara lewat broker
// publik yang sama dengan sistem SiPATRI, pada topik <prefix>/bench/up dan /bench/down.
// Waktu diukur dengan esp_timer, yaitu jam simulator Wokwi, bukan papan fisik.
#include <Arduino.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include <esp_timer.h>
#include <esp_idf_version.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <cstdarg>
#include <cstring>
#include "pqc.h"
#include "identity.h"

extern "C" {
int pqc_mlkem_keypair_derand(uint8_t pk[800], uint8_t sk[1632], const uint8_t coins[64]);
int pqc_mlkem_enc_derand(uint8_t ct[768], uint8_t ss[32], const uint8_t pk[800], const uint8_t coins[32]);
int pqc_mlkem_dec(uint8_t ss[32], const uint8_t ct[768], const uint8_t sk[1632]);
}

namespace bench {
using namespace pqc;
namespace ps = pqc::session;

constexpr unsigned ITERATIONS = 31, SCENARIOS = 7;
constexpr uint8_t PING = 0xFF;  // pengirim menunggu penerima siap sebelum mulai
// Up:   'B' scenario phase attempt iter(u16 LE) body
// Down: 'b' scenario phase attempt iter(u16 LE) ok receiver_us(u32 LE) body
constexpr size_t UP_HEADER = 6, DOWN_HEADER = 11, NONCE = 12, TAG = 16;
constexpr size_t MAX_BODY = ps::MAX_PACKET, MAX_MESSAGE_SIZE = DOWN_HEADER + MAX_BODY;
const char UP_TOPIC[] = TOPIC_PREFIX "/bench/up";
const char DOWN_TOPIC[] = TOPIC_PREFIX "/bench/down";
const char RESULT_TOPIC[] = TOPIC_PREFIX "/bench/result";  // salinan hasil pengirim, untuk direkam
const char SIGN_CONTEXT[] = "infus/bench-v1";
const char KE_INFO[] = "infus/bench-ke";
// S1, S2 dan S4 menurut definisinya tidak memakai key exchange, jadi memakai kunci simetris
// khusus benchmark ini. Kunci ini publik dan hanya melindungi payload sintetis di bawah.
const char SHARED_KEY_TEXT[] = "sipatri/bench-key-publik-demo-01";
static_assert(sizeof(SHARED_KEY_TEXT) == 33, "kunci benchmark 32 byte");
// Bentuk JSON sama dengan telemetri Node Ranjang (sketch.ino), dengan nilai sampel tetap.
const char PLAINTEXT[] =
    "{\"t\":\"tel\",\"bed\":\"01\",\"seq\":17,\"ml\":432.5,\"mlh\":120,\"tilt\":5,\"g\":1.00,"
    "\"fall\":0,\"call\":0,\"clamp\":0,\"low\":0,\"fast\":0,\"pos\":0,\"imu\":1,\"bag\":1}";
constexpr size_t PLAINTEXT_SIZE = sizeof(PLAINTEXT) - 1;
static_assert(PLAINTEXT_SIZE <= MAX_MESSAGE, "payload muat di frame Data LK3/1");

inline uint64_t us() { return esp_timer_get_time(); }
inline const uint8_t* shared_key() { return reinterpret_cast<const uint8_t*>(SHARED_KEY_TEXT); }
inline const uint8_t* plaintext() { return reinterpret_cast<const uint8_t*>(PLAINTEXT); }
inline bool same(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}
// RFC 8439 2.6: kunci Poly1305 sekali pakai = blok ChaCha20 ke-0 untuk nonce ini.
inline bool poly_key(const uint8_t nonce[NONCE], uint8_t key[32]) {
    const uint8_t zero[32] = {};
    return chacha20(shared_key(), nonce, 0, zero, 32, key);
}

// S0-S4, pengirim: menyusun body satu pesan; 0 bila gagal.
inline size_t seal(unsigned scenario, const uint8_t sign_secret[SIGN_SK], void* workspace, uint8_t* body) {
    const uint8_t* plain = plaintext();
    const size_t n = PLAINTEXT_SIZE;
    switch (scenario) {
    case 0:  // plaintext apa adanya
        std::memcpy(body, plain, n);
        return n;
    case 1:  // nonce || ChaCha20(plaintext)
        return random_bytes(body, NONCE) && chacha20(shared_key(), body, 1, plain, n, body + NONCE) ? NONCE + n : 0;
    case 2: {  // nonce || plaintext || Poly1305
        uint8_t key[32];
        bool ok = random_bytes(body, NONCE) && poly_key(body, key);
        if (ok) {
            std::memcpy(body + NONCE, plain, n);
            ok = poly1305(key, body + NONCE, n, body + NONCE + n);
        }
        erase(key, sizeof(key));
        return ok ? NONCE + n + TAG : 0;
    }
    case 3:  // plaintext || tanda tangan FN-DSA
        std::memcpy(body, plain, n);
        return sign(sign_secret, SIGN_CONTEXT, body, n, body + n, workspace) ? n + SIGNATURE : 0;
    case 4: {  // (nonce || ChaCha20-Poly1305) lalu tanda tangan FN-DSA atas paket terenkripsi
        const size_t m = NONCE + n + TAG;
        return random_bytes(body, NONCE) &&
               aead(false, shared_key(), body, nullptr, 0, plain, n, body + NONCE, body + NONCE + n) &&
               sign(sign_secret, SIGN_CONTEXT, body, m, body + m, workspace) ? m + SIGNATURE : 0;
    }
    }
    return 0;
}

// S0-S4, penerima: true hanya bila semua pemeriksaan lolos dan plaintext asli pulih.
inline bool open(unsigned scenario, const uint8_t* body, size_t length, const uint8_t sign_public[SIGN_PK],
                 void* workspace, uint8_t* scratch) {
    const uint8_t* plain = plaintext();
    const size_t n = PLAINTEXT_SIZE;
    switch (scenario) {
    case 0:
        return length == n && same(body, plain, n);
    case 1:
        return length == NONCE + n && chacha20(shared_key(), body, 1, body + NONCE, n, scratch) && same(scratch, plain, n);
    case 2: {
        if (length != NONCE + n + TAG) return false;
        uint8_t key[32], tag[TAG];
        const bool ok = poly_key(body, key) && poly1305(key, body + NONCE, n, tag) &&
                        same(tag, body + NONCE + n, TAG) && same(body + NONCE, plain, n);
        erase(key, sizeof(key));
        return ok;
    }
    case 3:
        return length == n + SIGNATURE && verify(sign_public, SIGN_CONTEXT, body, n, body + n, workspace) &&
               same(body, plain, n);
    case 4: {
        const size_t m = NONCE + n + TAG;
        if (length != m + SIGNATURE) return false;
        uint8_t tag[TAG];
        std::memcpy(tag, body + NONCE + n, TAG);
        return verify(sign_public, SIGN_CONTEXT, body, m, body + m, workspace) &&
               aead(true, shared_key(), body, nullptr, 0, body + NONCE, n, scratch, tag) && same(scratch, plain, n);
    }
    }
    return false;
}

// S5: ML-KEM-512, lalu HKDF-SHA256 dengan salt SHA256(pk || ct).
inline bool ke_key(const uint8_t secret[32], const uint8_t pk[KEM_PK], const uint8_t ct[KEM_CT], uint8_t key[32]) {
    static uint8_t transcript[KEM_PK + KEM_CT];
    uint8_t salt[32];
    std::memcpy(transcript, pk, KEM_PK);
    std::memcpy(transcript + KEM_PK, ct, KEM_CT);
    const bool ok = sha256(transcript, sizeof(transcript), salt) &&
                    hkdf(secret, salt, reinterpret_cast<const uint8_t*>(KE_INFO), sizeof(KE_INFO) - 1, key);
    erase(salt, sizeof(salt));
    return ok;
}
inline bool ke_keypair(uint8_t pk[KEM_PK], uint8_t sk[KEM_SK]) {
    uint8_t coins[64];
    const bool ok = random_bytes(coins, sizeof(coins)) && pqc_mlkem_keypair_derand(pk, sk, coins) == 0;
    erase(coins, sizeof(coins));
    return ok;
}
inline bool ke_encaps(const uint8_t pk[KEM_PK], uint8_t ct[KEM_CT], uint8_t key[32]) {
    uint8_t coins[32], secret[32];
    const bool ok = random_bytes(coins, sizeof(coins)) && pqc_mlkem_enc_derand(ct, secret, pk, coins) == 0 &&
                    ke_key(secret, pk, ct, key);
    erase(coins, sizeof(coins));
    erase(secret, sizeof(secret));
    return ok;
}
inline bool ke_decaps(const uint8_t pk[KEM_PK], const uint8_t ct[KEM_CT], const uint8_t sk[KEM_SK], uint8_t key[32]) {
    uint8_t secret[32];
    const bool ok = pqc_mlkem_dec(secret, ct, sk) == 0 && ke_key(secret, pk, ct, key);
    erase(secret, sizeof(secret));
    return ok;
}
// 8 byte pertama SHA256(kunci): kedua pihak membandingkan kunci tanpa mengirimnya.
inline bool fingerprint(const uint8_t key[32], uint8_t out[8]) {
    uint8_t hash[32];
    const bool ok = sha256(key, 32, hash);
    std::memcpy(out, hash, 8);
    return ok;
}

// ---------- transport MQTT: satu task jaringan di core 0, antrean masuk/keluar ----------
struct Message {
    uint16_t size;
    bool result;  // true: kirim ke RESULT_TOPIC
    uint8_t data[MAX_MESSAGE_SIZE];
};
inline QueueHandle_t inbox = nullptr, outbox = nullptr;
inline WiFiClient tcp;
inline PubSubClient mqtt(tcp);
inline volatile bool online = false;
inline const char* device_name = nullptr;
inline const char* inbound_topic = nullptr;
inline const char* outbound_topic = nullptr;

inline void on_message(char*, uint8_t* data, unsigned int size) {
    if (size > MAX_MESSAGE_SIZE) return;
    static Message in;  // hanya dipanggil dari mqtt.loop() di task jaringan
    in.size = size;
    in.result = false;
    std::memcpy(in.data, data, size);
    if (xQueueSend(inbox, &in, 0) != pdTRUE) Serial.println("[MQTT] antrean masuk penuh; pesan dibuang");
}

inline void network(void*) {
    WiFi.mode(WIFI_STA);
    WiFi.begin("Wokwi-GUEST", "", 6);
    mqtt.setServer(BROKER_HOST, 1883);
    mqtt.setCallback(on_message);
    mqtt.setKeepAlive(120);
    mqtt.setSocketTimeout(2);
    Serial.println("[WIFI] menyambung ke Wokwi-GUEST...");
    static Message out;
    bool wifi_up = false;
    uint32_t attempt = 0;
    for (;;) {
        if (WiFi.status() != WL_CONNECTED) {
            online = false;
            if (wifi_up) Serial.println("[WIFI] terputus");
            wifi_up = false;
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        if (!wifi_up) {
            wifi_up = true;
            Serial.printf("[WIFI] tersambung, IP %s\n", WiFi.localIP().toString().c_str());
        }
        if (!mqtt.connected()) {
            online = false;
            if (attempt && millis() - attempt < 5000) { vTaskDelay(pdMS_TO_TICKS(20)); continue; }
            attempt = millis();
            char id[40];
            snprintf(id, sizeof(id), "infus-%s-%08lx", device_name, static_cast<unsigned long>(esp_random()));
            if (!mqtt.connect(id) || !mqtt.subscribe(inbound_topic, 0)) {
                Serial.printf("[MQTT] gagal tersambung ke %s:1883 (state=%d)\n", BROKER_HOST, mqtt.state());
                mqtt.disconnect();
                continue;
            }
            Serial.printf("[MQTT] tersambung ke %s:1883 sebagai %s, subscribe %s\n", BROKER_HOST, id, inbound_topic);
            online = true;
        }
        mqtt.loop();
        while (xQueueReceive(outbox, &out, 0) == pdTRUE) {
            if (!mqtt.publish(out.result ? RESULT_TOPIC : outbound_topic, out.data, out.size, false)) {
                Serial.printf("[MQTT] publish %u B gagal; sambung ulang\n", static_cast<unsigned>(out.size));
                mqtt.disconnect();
                break;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
}

inline bool start(const char* device, const char* inbound, const char* outbound) {
    device_name = device;
    inbound_topic = inbound;
    outbound_topic = outbound;
    inbox = xQueueCreate(4, sizeof(Message));
    outbox = xQueueCreate(4, sizeof(Message));
    if (!inbox || !outbox || !mqtt.setBufferSize(2048)) return false;
    // Tanda tangan FN-DSA menahan CPU beberapa detik; task idle tidak diawasi watchdog.
#if ESP_IDF_VERSION_MAJOR >= 5
    const esp_task_wdt_config_t watchdog = {5000, 0, true};  // timeout, idle_core_mask, panic
    esp_task_wdt_reconfigure(&watchdog);
#else
    disableCore0WDT();
    disableCore1WDT();
#endif
    return xTaskCreatePinnedToCore(network, "bench-mqtt", 8192, nullptr, 2, nullptr, 0) == pdPASS;
}

inline void put(uint8_t* header, size_t header_size, const uint8_t* body, size_t size) {
    static Message out;  // satu task pemanggil di setiap sisi
    std::memcpy(out.data, header, header_size);
    if (size) std::memcpy(out.data + header_size, body, size);
    out.size = header_size + size;
    out.result = false;
    xQueueSend(outbox, &out, portMAX_DELAY);
}
// Satu baris hasil ke serial monitor dan ke RESULT_TOPIC (QoS 0: bisa hilang; serial tetap utuh).
inline void report(const char* format, ...) {
    static Message out;
    va_list args;
    va_start(args, format);
    const int n = vsnprintf(reinterpret_cast<char*>(out.data), sizeof(out.data), format, args);
    va_end(args);
    if (n <= 0) return;
    Serial.println(reinterpret_cast<char*>(out.data));
    out.size = n < static_cast<int>(sizeof(out.data)) ? n : sizeof(out.data) - 1;
    out.result = true;
    xQueueSend(outbox, &out, portMAX_DELAY);
}
}  // namespace bench
