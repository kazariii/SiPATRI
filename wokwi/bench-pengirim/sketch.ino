// Benchmark S0-S6, sisi PENGIRIM (peran Node Ranjang 01).
// Jalankan bersama proyek penerima (bench-penerima). Pengirim mengukur waktu kriptografinya
// sendiri, menerima waktu kriptografi penerima di setiap balasan, dan mengukur latency
// end-to-end lewat broker publik. Setiap skenario berjalan di task baru agar puncak stack
// dapat diukur. Di akhir, serial monitor mencetak tabel ringkasan.
#include "bench.h"
#include <esp_heap_caps.h>
#include <new>

using namespace bench;

constexpr uint32_t REPLY_TIMEOUT_MS = 30000, PING_TIMEOUT_MS = 5000;
constexpr uint32_t STACK = 32768;
constexpr unsigned MAX_ATTEMPTS = 5;
constexpr float VOLT = 3.3f, MILLIAMP = 68.0f;  // estimasi datasheet ESP32, 240 MHz, radio aktif
const char* const NAMES[SCENARIOS] = {
    "S0: Baseline (Plaintext)", "S1: Confidentiality (C)", "S2: Integrity (I)",
    "S3: Authentication (A)", "S4: Gabungan CIA (C+I+A)", "S5: Key Exchange (KE)", "S6: Gabungan KE + CIA"};

struct Sample { uint64_t sender, receiver, e2e; size_t up, down; };
struct Range { double avg, min, max; };  // di atas fungsi pertama: prototipe otomatis Arduino memakainya
struct Stats {
    Sample samples[ITERATIONS];
    unsigned count, retries, failures;
    size_t heap, stack;
};
// Buffer kerja satu skenario; dialokasikan di awal skenario agar pemakaian heap terukur.
struct Work {
    uint8_t body[MAX_BODY];
    uint8_t* workspace = nullptr;     // S3, S4: workspace FN-DSA
    uint8_t* kem = nullptr;           // S5: pk || ct
    ps::Channel* channel = nullptr;   // S6: client LK3/1
    ps::Packet* packet = nullptr;     // S6
};
enum class Outcome { Ok, Timeout, Failed };

ps::Identity identity;
Stats stats[SCENARIOS];
size_t heap_start = 0;
TaskHandle_t main_task = nullptr;
Message reply;

uint32_t receiver_us(const Message& m) {
    return m.data[7] | m.data[8] << 8 | m.data[9] << 16 | static_cast<uint32_t>(m.data[10]) << 24;
}
const uint8_t* reply_body() { return reply.data + DOWN_HEADER; }
size_t reply_size() { return reply.size - DOWN_HEADER; }

// Kirim satu permintaan, tunggu balasan dengan skenario, fase, percobaan dan iterasi yang sama.
bool exchange(uint8_t s, uint8_t phase, uint8_t attempt, uint16_t iter, const uint8_t* body, size_t size,
              uint32_t timeout_ms, Sample* x) {
    uint8_t header[UP_HEADER] = {'B', s, phase, attempt, static_cast<uint8_t>(iter), static_cast<uint8_t>(iter >> 8)};
    put(header, sizeof(header), body, size);
    const uint64_t deadline = us() + timeout_ms * 1000ULL;
    while (us() < deadline) {
        if (xQueueReceive(inbox, &reply, pdMS_TO_TICKS(50)) != pdTRUE) continue;
        if (reply.size < DOWN_HEADER || reply.data[0] != 'b' || reply.data[1] != s || reply.data[2] != phase ||
            reply.data[3] != attempt || (reply.data[4] | reply.data[5] << 8) != iter) continue;
        if (x) {
            x->receiver += receiver_us(reply);
            x->down += reply_size();
        }
        return reply.data[6] == 1;
    }
    Serial.printf("[BENCH] tidak ada balasan dalam %lu ms (S%u fase %u iterasi %u)\n",
                  static_cast<unsigned long>(timeout_ms), s, phase, iter);
    reply.size = 0;
    return false;
}
// Bedakan balasan yang hilang (diulang) dari balasan yang menyatakan gagal.
Outcome lost_or_failed() { return reply.size == 0 ? Outcome::Timeout : Outcome::Failed; }

Outcome iteration(uint8_t s, uint16_t i, uint8_t a, Work& w, Sample& x) {
    x = {};
    uint64_t t;
    if (s <= 4) {
        t = us();
        const size_t n = seal(s, identity.secret, w.workspace, w.body);
        x.sender += us() - t;
        if (!n) return Outcome::Failed;
        x.up = n;
        if (!exchange(s, 0, a, i, w.body, n, REPLY_TIMEOUT_MS, &x)) return lost_or_failed();
        return Outcome::Ok;
    }
    if (s == 5) {
        uint8_t* pk = w.kem;
        uint8_t* ct = w.kem + KEM_PK;
        uint8_t key[32], fp[8];
        // Fase 0: penerima membuat pasangan kunci ML-KEM baru dan mengirim pk.
        if (!exchange(s, 0, a, i, nullptr, 0, REPLY_TIMEOUT_MS, &x)) return lost_or_failed();
        if (reply_size() != KEM_PK) return Outcome::Failed;
        std::memcpy(pk, reply_body(), KEM_PK);
        t = us();
        bool ok = ke_encaps(pk, ct, key);
        x.sender += us() - t;
        if (!ok) return Outcome::Failed;
        x.up = KEM_CT;
        // Fase 1: penerima dekapsulasi lalu membalas sidik kunci 8 byte.
        ok = exchange(s, 1, a, i, ct, KEM_CT, REPLY_TIMEOUT_MS, &x);
        if (!ok) { erase(key, sizeof(key)); return lost_or_failed(); }
        t = us();
        ok = reply_size() == 8 && fingerprint(key, fp) && same(fp, reply_body(), 8);
        x.sender += us() - t;
        erase(key, sizeof(key));
        return ok ? Outcome::Ok : Outcome::Failed;
    }
    // S6: sesi LK3/1 penuh (M1-M4), satu frame data, dan ACK terenkripsi.
    ps::Channel& c = *w.channel;
    ps::Packet& p = *w.packet;
    uint8_t text[MAX_MESSAGE];
    size_t length = 0;
    c.reset();
    t = us();
    bool ok = c.begin(us() / 1000, p);
    x.sender += us() - t;
    if (!ok) return Outcome::Failed;
    x.up += p.size;
    if (!exchange(s, 0, a, i, p.data, p.size, REPLY_TIMEOUT_MS, &x)) return lost_or_failed();  // M1 -> M2
    t = us();
    ok = c.receive(reply_body(), reply_size(), us() / 1000, p, text, length) == ps::Event::Send;  // verifikasi M2, enkapsulasi, tanda tangan M3
    x.sender += us() - t;
    if (!ok) return Outcome::Failed;
    x.up += p.size;
    if (!exchange(s, 1, a, i, p.data, p.size, REPLY_TIMEOUT_MS, &x)) return lost_or_failed();  // M3 -> M4
    t = us();
    ok = c.receive(reply_body(), reply_size(), us() / 1000, p, text, length) == ps::Event::Established &&
         c.encrypt(plaintext(), PLAINTEXT_SIZE, us() / 1000, p);
    x.sender += us() - t;
    if (!ok) return Outcome::Failed;
    x.up += p.size;
    if (!exchange(s, 2, a, i, p.data, p.size, REPLY_TIMEOUT_MS, &x)) return lost_or_failed();  // DATA -> ACK
    char expected[24];
    const int n = snprintf(expected, sizeof(expected), "{\"ack\":%u}", i);
    t = us();
    ok = c.receive(reply_body(), reply_size(), us() / 1000, p, text, length) == ps::Event::Plaintext &&
         length == static_cast<size_t>(n) && same(text, reinterpret_cast<const uint8_t*>(expected), length);
    x.sender += us() - t;
    return ok ? Outcome::Ok : Outcome::Failed;
}

void run(void* arg) {
    const uint8_t s = static_cast<uint8_t>(reinterpret_cast<uintptr_t>(arg));
    Stats& st = stats[s];
    st = {};
    const size_t before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    Work* w = new (std::nothrow) Work();
    bool ok = w != nullptr;
    if (ok && (s == 3 || s == 4)) ok = (w->workspace = static_cast<uint8_t*>(malloc(SIGN_WORKSPACE))) != nullptr;
    if (ok && s == 5) ok = (w->kem = static_cast<uint8_t*>(malloc(KEM_PK + KEM_CT))) != nullptr;
    if (ok && s == 6) {
        w->channel = new (std::nothrow) ps::Channel(ps::Role::Client, identity);
        w->packet = new (std::nothrow) ps::Packet();
        ok = w->channel && w->packet;
    }
    st.heap = before - heap_caps_get_free_size(MALLOC_CAP_8BIT);
    if (!ok) Serial.println("[BENCH] alokasi memori gagal");
    for (uint16_t i = 0; ok && i < ITERATIONS; ++i) {
        Sample x;
        Outcome outcome = Outcome::Timeout;
        for (uint8_t a = 0; a < MAX_ATTEMPTS && outcome == Outcome::Timeout; ++a) {
            if (a) ++st.retries;
            const uint64_t t0 = us();
            outcome = iteration(s, i, a, *w, x);
            x.e2e = us() - t0;
        }
        if (outcome != Outcome::Ok) {
            ++st.failures;
            Serial.printf("[BENCH] S%u iterasi %u GAGAL\n", s, i);
            continue;
        }
        st.samples[st.count++] = x;
        report("ITER {\"s\":%u,\"i\":%u,\"sender_us\":%llu,\"receiver_us\":%llu,\"e2e_us\":%llu,\"up\":%u,\"down\":%u}",
               s, i, x.sender, x.receiver, x.e2e, static_cast<unsigned>(x.up), static_cast<unsigned>(x.down));
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    st.stack = STACK - uxTaskGetStackHighWaterMark(nullptr);
    if (w) {
        delete w->channel;
        delete w->packet;
        free(w->kem);
        free(w->workspace);
        delete w;
    }
    xTaskNotifyGive(main_task);
    vTaskDelete(nullptr);
}

template <typename F> Range range(const Stats& st, F value) {
    Range r = {0, 1e300, 0};
    for (unsigned i = 0; i < st.count; ++i) {
        const double v = value(st.samples[i]);
        r.avg += v;
        r.min = v < r.min ? v : r.min;
        r.max = v > r.max ? v : r.max;
    }
    if (st.count) r.avg /= st.count; else r.min = 0;
    return r;
}

void summarize(uint8_t s) {
    const Stats& st = stats[s];
    const Range snd = range(st, [](const Sample& x) { return double(x.sender); });
    const Range rcv = range(st, [](const Sample& x) { return double(x.receiver); });
    const Range e2e = range(st, [](const Sample& x) { return x.e2e / 1000.0; });
    const Range net = range(st, [](const Sample& x) { return (double(x.e2e) - x.sender - x.receiver) / 1000.0; });
    const Sample& first = st.samples[0];
    report("SUMMARY {\"s\":%u,\"name\":\"%s\",\"n\":%u,\"retries\":%u,\"failures\":%u,"
           "\"sender_us\":[%.1f,%.1f,%.1f],\"receiver_us\":[%.1f,%.1f,%.1f],\"e2e_ms\":[%.1f,%.1f,%.1f],"
           "\"net_ms\":%.1f,\"plain\":%u,\"up\":%u,\"down\":%u,\"heap\":%u,\"stack\":%u,\"heap_start\":%u}",
           s, NAMES[s], st.count, st.retries, st.failures, snd.avg, snd.min, snd.max, rcv.avg, rcv.min, rcv.max,
           e2e.avg, e2e.min, e2e.max, net.avg, s == 5 ? 0u : static_cast<unsigned>(PLAINTEXT_SIZE),
           st.count ? static_cast<unsigned>(first.up) : 0u, st.count ? static_cast<unsigned>(first.down) : 0u,
           static_cast<unsigned>(st.heap), static_cast<unsigned>(st.stack), static_cast<unsigned>(heap_start));
}

void tables() {
    Serial.println("\n===== HASIL BENCHMARK S0-S6 (jam simulator Wokwi) =====");
    Serial.println("\n3.1 Waktu komputasi (us): mode | n | pengirim rata2 | min-maks | penerima rata2 | min-maks | total");
    for (uint8_t s = 1; s < SCENARIOS; ++s) {
        const Stats& st = stats[s];
        const Range snd = range(st, [](const Sample& x) { return double(x.sender); });
        const Range rcv = range(st, [](const Sample& x) { return double(x.receiver); });
        Serial.printf("%s | %u | %.1f | %.0f - %.0f | %.1f | %.0f - %.0f | %.1f\n", NAMES[s], st.count, snd.avg,
                      snd.min, snd.max, rcv.avg, rcv.min, rcv.max, snd.avg + rcv.avg);
    }
    Serial.println("\n3.2 Latency & overhead: mode | plaintext B | paket kirim B | paket balik B | overhead B (%) | jaringan ms | end-to-end ms (min-maks)");
    for (uint8_t s = 0; s < SCENARIOS; ++s) {
        const Stats& st = stats[s];
        if (!st.count) continue;
        const Range e2e = range(st, [](const Sample& x) { return x.e2e / 1000.0; });
        const Range net = range(st, [](const Sample& x) { return (double(x.e2e) - x.sender - x.receiver) / 1000.0; });
        const size_t plain = s == 5 ? 0 : PLAINTEXT_SIZE;
        const long extra = static_cast<long>(st.samples[0].up) - static_cast<long>(plain);
        Serial.printf("%s | %u | %u | %u | %+ld (%.1f%%) | %.1f | %.1f (%.1f - %.1f)\n", NAMES[s], static_cast<unsigned>(plain),
                      static_cast<unsigned>(st.samples[0].up), static_cast<unsigned>(st.samples[0].down), extra,
                      plain ? 100.0 * extra / plain : 0.0, net.avg, e2e.avg, e2e.min, e2e.max);
    }
    Serial.printf("\n3.3 RAM & energi (heap bebas awal %u B; daya estimasi %.1f V x %.0f mA = %.1f mW): mode | heap B | stack puncak B | RAM total B | %% heap | energi kripto mJ\n",
                  static_cast<unsigned>(heap_start), VOLT, MILLIAMP, VOLT * MILLIAMP);
    for (uint8_t s = 0; s < SCENARIOS; ++s) {
        const Stats& st = stats[s];
        const Range snd = range(st, [](const Sample& x) { return double(x.sender); });
        const size_t ram = st.heap + st.stack;
        Serial.printf("%s | %u | %u | %u | %.2f | %.3f\n", NAMES[s], static_cast<unsigned>(st.heap),
                      static_cast<unsigned>(st.stack), static_cast<unsigned>(ram), 100.0 * ram / heap_start,
                      VOLT * MILLIAMP * snd.avg / 1e6);
    }
    Serial.println("\n===== SELESAI =====");
}

void setup() {
    Serial.begin(115200);
    Serial.println("\n== Benchmark S0-S6 SiPATRI: PENGIRIM (Node Ranjang 01) ==");
    std::memcpy(identity.secret, BED_SECRET, sizeof(identity.secret));
    std::memcpy(identity.public_key, BED_PUBLIC, sizeof(identity.public_key));
    std::memcpy(identity.peer, STATION_PUBLIC, sizeof(identity.peer));
    main_task = xTaskGetCurrentTaskHandle();
    if (!start("bench-pengirim", DOWN_TOPIC, UP_TOPIC)) {
        Serial.println("[BENCH] jaringan gagal dimulai");
        return;
    }
    while (!online) delay(100);
    Serial.println("[BENCH] menunggu penerima (proyek bench-penerima)...");
    for (uint16_t n = 0; !exchange(PING, 0, 0, n, nullptr, 0, PING_TIMEOUT_MS, nullptr); ++n) {}
    heap_start = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    report("START {\"iterations\":%u,\"payload\":%u,\"heap_start\":%u}", ITERATIONS,
           static_cast<unsigned>(PLAINTEXT_SIZE), static_cast<unsigned>(heap_start));
    for (uint8_t s = 0; s < SCENARIOS; ++s) {
        Serial.printf("[BENCH] === %s ===\n", NAMES[s]);
        // Core 1 hanya menjalankan benchmark (loop() tidak bekerja); jaringan di core 0.
        if (xTaskCreatePinnedToCore(run, "bench-mode", STACK, reinterpret_cast<void*>(static_cast<uintptr_t>(s)), 1,
                                    nullptr, 1) != pdPASS) {
            Serial.println("[BENCH] task skenario gagal dibuat");
            return;
        }
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        summarize(s);
    }
    tables();
    report("DONE");
}

void loop() { vTaskDelay(portMAX_DELAY); }
