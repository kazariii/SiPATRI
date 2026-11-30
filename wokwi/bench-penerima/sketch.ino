// Benchmark S0-S6, sisi PENERIMA (peran Nurse Station).
// Memverifikasi setiap pesan dari bench-pengirim, mengukur waktu kriptografinya sendiri
// dengan esp_timer, lalu membalas hasil dan waktunya di header balasan. Pesan duplikat
// (QoS 0 di broker publik) dijawab dengan balasan yang sama tanpa menghitung ulang.
#include "bench.h"
#include <new>

using namespace bench;

ps::Identity identity;
ps::Channel* server = nullptr;
uint8_t* workspace = nullptr;
uint8_t kem_pk[KEM_PK], kem_sk[KEM_SK];
Message in, out;
uint8_t last_request[UP_HEADER];
bool have_last = false;

void worker(void*) {
    static uint8_t scratch[MAX_MESSAGE];
    static ps::Packet packet;
    for (;;) {
        if (xQueueReceive(inbox, &in, portMAX_DELAY) != pdTRUE) continue;
        if (in.size < UP_HEADER || in.data[0] != 'B') continue;
        if (have_last && same(in.data, last_request, UP_HEADER)) {
            xQueueSend(outbox, &out, portMAX_DELAY);  // balasan yang sama, tanpa kunci baru
            continue;
        }
        const uint8_t s = in.data[1], phase = in.data[2];
        const uint16_t iter = in.data[4] | in.data[5] << 8;
        const uint8_t* body = in.data + UP_HEADER;
        const size_t n = in.size - UP_HEADER;
        uint8_t* reply = out.data + DOWN_HEADER;
        size_t size = 0;
        bool ok = false;
        const uint64_t t = us();
        if (s == PING) {
            ok = true;
        } else if (s <= 4) {
            ok = open(s, body, n, BED_PUBLIC, workspace, scratch);
        } else if (s == 5 && phase == 0) {
            ok = ke_keypair(kem_pk, kem_sk);
            std::memcpy(reply, kem_pk, KEM_PK);
            size = KEM_PK;
        } else if (s == 5 && phase == 1) {
            uint8_t key[32];
            ok = n == KEM_CT && ke_decaps(kem_pk, body, kem_sk, key) && fingerprint(key, reply);
            erase(key, sizeof(key));
            size = 8;
        } else if (s == 6) {
            if (phase == 0) server->reset();  // iterasi atau percobaan baru: handshake baru
            uint8_t text[MAX_MESSAGE];
            size_t length = 0;
            const ps::Event event = server->receive(body, n, us() / 1000, packet, text, length);
            if (phase == 0) {
                ok = event == ps::Event::Send;  // M1 -> M2 (kunci ML-KEM baru + tanda tangan)
            } else if (phase == 1) {
                ok = event == ps::Event::Established;  // M3 -> M4
            } else {
                char ack[24];
                const int m = snprintf(ack, sizeof(ack), "{\"ack\":%u}", iter);
                ok = event == ps::Event::Plaintext && length == PLAINTEXT_SIZE && same(text, plaintext(), length) &&
                     server->encrypt(reinterpret_cast<const uint8_t*>(ack), m, us() / 1000, packet);
            }
            std::memcpy(reply, packet.data, packet.size);
            size = packet.size;
        }
        const uint32_t elapsed = static_cast<uint32_t>(us() - t);
        const uint8_t header[DOWN_HEADER] = {'b', s, phase, in.data[3], in.data[4], in.data[5], static_cast<uint8_t>(ok),
                                             static_cast<uint8_t>(elapsed), static_cast<uint8_t>(elapsed >> 8),
                                             static_cast<uint8_t>(elapsed >> 16), static_cast<uint8_t>(elapsed >> 24)};
        std::memcpy(out.data, header, DOWN_HEADER);
        out.size = DOWN_HEADER + size;
        std::memcpy(last_request, in.data, UP_HEADER);
        have_last = true;
        xQueueSend(outbox, &out, portMAX_DELAY);
        if (s == PING) Serial.println("[BENCH] ping dari pengirim; siap");
        else Serial.printf("[BENCH] S%u fase %u iterasi %u: %s, %lu us\n", s, phase, iter, ok ? "OK" : "GAGAL",
                           static_cast<unsigned long>(elapsed));
    }
}

void setup() {
    Serial.begin(115200);
    Serial.println("\n== Benchmark S0-S6 SiPATRI: PENERIMA (Nurse Station) ==");
    std::memcpy(identity.secret, STATION_SECRET, sizeof(identity.secret));
    std::memcpy(identity.public_key, STATION_PUBLIC, sizeof(identity.public_key));
    std::memcpy(identity.peer, BED_PUBLIC, sizeof(identity.peer));
    server = new (std::nothrow) ps::Channel(ps::Role::Server, identity);
    workspace = static_cast<uint8_t*>(malloc(SIGN_WORKSPACE));
    if (!server || !workspace || !start("bench-penerima", UP_TOPIC, DOWN_TOPIC) ||
        xTaskCreatePinnedToCore(worker, "bench-worker", 32768, nullptr, 1, nullptr, 1) != pdPASS) {
        Serial.println("[BENCH] gagal dimulai");
        return;
    }
    Serial.println("[BENCH] menunggu pengirim (proyek bench-pengirim)...");
}

void loop() { vTaskDelay(portMAX_DELAY); }
