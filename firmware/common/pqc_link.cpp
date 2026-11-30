#include "pqc_link.h"
#include <Arduino.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include <esp_timer.h>
#include <esp_idf_version.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <cstring>
#include <new>

namespace pqc_link {
namespace {
namespace ps = pqc::session;
constexpr uint64_t RETRY_MS = 8000;          // resend the pending M1/M3 unchanged
constexpr uint64_t KEY_RETRY_MS = 45000;     // M3 resends before a fresh M1 (server may have restarted)
constexpr uint64_t SILENCE_MS = 30000;       // client re-handshakes after this long without data
constexpr uint64_t RENEW_REQUEST_MS = 5000;  // server repeats renew_session at most this often
constexpr char RENEW[] = "{\"renew_session\":true}";

enum class Command : uint8_t { Frame, Text, Connected, Disconnected };
struct Input {
    Command command;
    uint8_t link;
    uint32_t generation;
    ps::Packet packet;  // Frame: received bytes; Text: plaintext to encrypt
};
struct Output {
    uint8_t link;
    uint32_t generation;
    ps::Packet packet;
};
struct State {
    Link config;
    ps::Channel* channel;
    bool pending;   // client handshake in progress
    bool sent_key;  // client already answered M2 with M3
    uint64_t handshake_at, retry_at, key_at, heard_at, renew_at;
    ps::Packet last_in;   // last frame given to the channel (worker task only)
    uint64_t last_in_at;  // when it was handled
    volatile bool up;
};

State states[MAX_LINKS];
size_t link_count = 0;
QueueHandle_t inputs = nullptr, outputs = nullptr, updates = nullptr;
WiFiClient tcp;
PubSubClient mqtt(tcp);
const char* broker_host = nullptr;
const char* device_name = nullptr;
uint16_t broker_port = 1883;
volatile uint32_t generation = 0;  // written only by the network task

uint64_t now() { return esp_timer_get_time() / 1000; }

const char* frame_name(const uint8_t* data, size_t size) {
    if (size < 5) return "?";
    switch (data[4]) {
        case 1: return "M1 ClientHello";
        case 2: return "M2 ServerHello";
        case 3: return "M3 ClientKey";
        case 4: return "M4 ServerFinish";
        case 5: return "DATA terenkripsi";
        default: return "?";
    }
}

void hex16(const uint8_t* id, char out[33]) {
    for (unsigned i = 0; i < 16; ++i) snprintf(out + 2*i, 3, "%02x", id[i]);
}

void notify(uint8_t link, UpdateKind kind, const uint8_t* text = nullptr, size_t length = 0) {
    static Update update;  // worker task only
    update.link = link;
    update.kind = kind;
    update.length = length;
    if (length) std::memcpy(update.text, text, length);
    update.text[length] = 0;
    xQueueSend(updates, &update, 0);  // a stalled loop() loses updates, never blocks crypto
    pqc::erase(update.text, sizeof(update.text));
}

void publish(uint8_t link, uint32_t gen, const ps::Packet& packet) {
    if (!packet.size) return;
    static Output out;  // worker task only
    out.link = link;
    out.generation = gen;
    out.packet.size = packet.size;
    std::memcpy(out.packet.data, packet.data, packet.size);
    xQueueSend(outputs, &out, portMAX_DELAY);
}

void lose(State& s, uint8_t i, const char* why) {
    if (!s.up) return;
    s.up = false;
    Serial.printf("[PQC] %s: sesi berakhir (%s)\n", s.config.name, why);
    notify(i, UpdateKind::Lost);
}

void start_handshake(State& s, uint8_t i, uint32_t gen) {
    static ps::Packet hello;
    s.pending = s.channel->begin(now(), hello);
    s.handshake_at = s.retry_at = now();
    s.sent_key = false;
    if (s.pending) {
        Serial.printf("[PQC] %s: memulai handshake ML-KEM-512 + FN-DSA-512\n", s.config.name);
        publish(i, gen, hello);
    }
}

void receive(State& s, uint8_t i, uint32_t gen, const ps::Packet& frame) {
    static ps::Packet reply;
    uint8_t plain[pqc::MAX_MESSAGE];
    size_t length = 0;
    const uint64_t t = now();
    // Resent M1/M3 pile up in the queue while a slow peer is still signing. A client needs
    // one copy of each answer; a server answers a resend again (that recovers a lost M2/M4),
    // but not copies that arrive right after it answered: each would cost a 1.5 KB publish.
    const bool duplicate = frame.size == s.last_in.size && !std::memcmp(frame.data, s.last_in.data, frame.size);
    if (duplicate && (s.config.role == ps::Role::Client || t - s.last_in_at < RETRY_MS / 2)) {
        Serial.printf("[PQC] %s: %s duplikat, sudah ditangani\n", s.config.name, frame_name(frame.data, frame.size));
        return;
    }
    s.last_in = frame;
    const ps::Event event = s.channel->receive(frame.data, frame.size, t, reply, plain, length);
    const unsigned long took = static_cast<unsigned long>(now() - t);
    switch (event) {
        case ps::Event::Rejected:
            Serial.printf("[PQC] %s: %s DITOLAK (pin/tanda tangan/tag/replay/fase tidak sah)\n",
                          s.config.name, frame_name(frame.data, frame.size));
            break;
        case ps::Event::Send:
            if (s.config.role == ps::Role::Client) {
                s.retry_at = s.key_at = now();
                s.sent_key = true;
                Serial.printf("[PQC] %s: tanda tangan server sah; M3 = ML-KEM encaps + tanda tangan FN-DSA (%lu ms)\n",
                              s.config.name, took);
            } else if (duplicate) {
                Serial.printf("[PQC] %s: %s ulang -> jawaban yang sama dikirim lagi\n", s.config.name,
                              frame_name(frame.data, frame.size));
            } else {
                Serial.printf("[PQC] %s: M2 = kunci ML-KEM baru + tanda tangan FN-DSA (%lu ms)\n", s.config.name, took);
            }
            publish(i, gen, reply);
            break;
        case ps::Event::Established: {
            publish(i, gen, reply);  // server: M4; client: nothing
            char sid[33];
            hex16(s.channel->id(), sid);
            Serial.printf("[PQC] %s: SESI TERAUTENTIKASI dua arah, session_id=%s\n", s.config.name, sid);
            s.pending = false;
            s.up = true;
            s.heard_at = t;
            s.renew_at = 0;
            notify(i, UpdateKind::Established);
            break;
        }
        case ps::Event::Plaintext:
            s.heard_at = t;
            if (length == sizeof(RENEW) - 1 && !std::memcmp(plain, RENEW, length)) {
                if (s.config.role == ps::Role::Client && !s.pending) start_handshake(s, i, gen);
            } else {
                notify(i, UpdateKind::Message, plain, length);
            }
            break;
    }
    s.last_in_at = now();  // after the answer: signing may have taken seconds
    pqc::erase(plain, sizeof(plain));
}

void maintain(State& s, uint8_t i, uint32_t gen) {
    const uint64_t t = now();
    s.channel->tick(t);
    if (s.up && !s.channel->active()) lose(s, i, "umur kunci habis");
    if (s.config.role == ps::Role::Client) {
        if (s.pending) {
            static ps::Packet again;
            if (t - s.handshake_at >= ps::HANDSHAKE_MS) {
                start_handshake(s, i, gen);
            } else if (t - s.retry_at >= RETRY_MS) {
                // Resend the exact pending bytes; never a new nonce for the same step. The
                // peer may be slow (another simulator tab, FN-DSA signing) rather than gone,
                // and a fresh M1 would throw its work away. M1 is resent until the deadline;
                // M3 for KEY_RETRY_MS, since a restarted server has lost its pending state.
                if ((!s.sent_key || t - s.key_at < KEY_RETRY_MS) && s.channel->retry(t, again)) {
                    s.retry_at = t;
                    publish(i, gen, again);
                } else {
                    start_handshake(s, i, gen);
                }
            }
        } else if (!s.channel->active() || s.channel->renewal_due(t) || t - s.heard_at >= SILENCE_MS) {
            start_handshake(s, i, gen);  // keeps the old key until the new session is confirmed
        }
    } else if (s.channel->active() && s.channel->renewal_due(t) && t - s.renew_at >= RENEW_REQUEST_MS) {
        static ps::Packet request;
        if (s.channel->encrypt(reinterpret_cast<const uint8_t*>(RENEW), sizeof(RENEW) - 1, t, request)) {
            s.renew_at = t;
            publish(i, gen, request);
        }
    }
}

void worker(void*) {
    static Input in;
    uint32_t current = 0;
    bool online = false;
    for (;;) {
        if (xQueueReceive(inputs, &in, pdMS_TO_TICKS(20)) == pdTRUE) {
            if (in.command == Command::Connected || in.command == Command::Disconnected) {
                current = in.generation;
                online = in.command == Command::Connected;
                for (size_t i = 0; i < link_count; ++i) {
                    State& s = states[i];
                    lose(s, i, "MQTT tersambung ulang");
                    s.channel->reset();  // erase every key on a transport change
                    s.pending = false;
                    s.last_in.size = 0;
                    if (online && s.config.role == ps::Role::Client) start_handshake(s, i, current);
                }
            } else if (online && in.generation == current && in.link < link_count) {
                State& s = states[in.link];
                if (in.command == Command::Frame) {
                    receive(s, in.link, current, in.packet);
                } else {
                    static ps::Packet sealed;
                    if (s.channel->encrypt(in.packet.data, in.packet.size, now(), sealed)) publish(in.link, current, sealed);
                    pqc::erase(in.packet.data, in.packet.size);
                }
            }
        }
        if (!online) continue;
        for (size_t i = 0; i < link_count; ++i) maintain(states[i], i, current);
    }
}

void on_message(char* topic, uint8_t* data, unsigned int size) {
    for (size_t i = 0; i < link_count; ++i) {
        if (std::strcmp(topic, states[i].config.inbound)) continue;
        Serial.printf("[MQTT] <- %-34s %-16s %4u B\n", topic, frame_name(data, size), size);
        if (size < 5 || size > ps::MAX_PACKET) return;
        static Input in;  // runs inside mqtt.loop() on the network task
        in.command = Command::Frame;
        in.link = i;
        in.generation = generation;
        in.packet.size = size;
        std::memcpy(in.packet.data, data, size);
        if (xQueueSend(inputs, &in, 0) != pdTRUE) Serial.println("[MQTT] antrean kripto penuh; frame dibuang");
        return;
    }
}

void signal(Command command) {
    static Input in;  // network task only
    in.command = command;
    in.generation = generation;
    in.packet.size = 0;
    xQueueSend(inputs, &in, portMAX_DELAY);
}

void network(void*) {
    WiFi.mode(WIFI_STA);
    WiFi.begin("Wokwi-GUEST", "", 6);
    mqtt.setServer(broker_host, broker_port);
    mqtt.setCallback(on_message);
    // FN-DSA signing takes seconds on the simulated ESP32; keep the broker from timing out.
    mqtt.setKeepAlive(120);
    // PubSubClient busy-waits (no yield) for the rest of a packet up to this timeout.
    mqtt.setSocketTimeout(2);
    bool connected = false;
    uint64_t attempt = 0, wifi_since = now(), wifi_log = now();
    bool wifi_up = false;
    unsigned connect_failures = 0;
    Serial.println("[WIFI] menyambung ke Wokwi-GUEST...");
    static Output out;
    for (;;) {
        if (connected && (WiFi.status() != WL_CONNECTED || !mqtt.connected())) {
            connected = false;
            mqtt.disconnect();
            ++generation;
            xQueueReset(outputs);
            signal(Command::Disconnected);
            Serial.println("[MQTT] terputus; semua kunci sesi dihapus");
        }
        if (WiFi.status() != WL_CONNECTED) {
            if (wifi_up) {
                Serial.println("[WIFI] terputus");
                wifi_since = now();
            }
            wifi_up = false;
            // The driver retries by itself (auto-reconnect). Restarting association early
            // aborts a slow attempt: the Wokwi gateway can need 10-20 simulated seconds.
            if (now() - wifi_log >= 10000) {
                wifi_log = now();
                Serial.printf("[WIFI] menunggu Wokwi-GUEST (%lu s)\n", static_cast<unsigned long>((now() - wifi_since) / 1000));
            }
            if (now() - wifi_since >= 60000) {
                wifi_since = now();
                Serial.println("[WIFI] mencoba ulang dari awal");
                WiFi.disconnect();
                WiFi.begin("Wokwi-GUEST", "", 6);
            }
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        if (!wifi_up) {
            wifi_up = true;
            Serial.printf("[WIFI] tersambung, IP %s\n", WiFi.localIP().toString().c_str());
        }
        if (!mqtt.connected()) {
            if (attempt && now() - attempt < 5000) { vTaskDelay(pdMS_TO_TICKS(20)); continue; }
            attempt = now();
            char id[40];
            snprintf(id, sizeof(id), "infus-%s-%08lx", device_name, static_cast<unsigned long>(esp_random()));
            if (!mqtt.connect(id)) {
                Serial.printf("[MQTT] gagal tersambung ke %s:%u (state=%d)\n", broker_host, broker_port, mqtt.state());
                // Wokwi's gateway can lose one board's TCP path while Wi-Fi still reports
                // "connected"; a fresh association restores it.
                if (++connect_failures >= 3) {
                    connect_failures = 0;
                    Serial.println("[WIFI] MQTT gagal 3x; Wi-Fi disambung ulang");
                    WiFi.disconnect();
                    WiFi.begin("Wokwi-GUEST", "", 6);
                    wifi_since = now();
                }
                continue;
            }
            connect_failures = 0;
            bool subscribed = true;
            for (size_t i = 0; i < link_count; ++i) subscribed = subscribed && mqtt.subscribe(states[i].config.inbound, 0);
            if (!subscribed) { mqtt.disconnect(); continue; }
            connected = true;
            ++generation;
            xQueueReset(outputs);
            Serial.printf("[MQTT] tersambung ke %s:%u sebagai %s (TCP, tanpa TLS/login)\n", broker_host, broker_port, id);
            for (size_t i = 0; i < link_count; ++i) Serial.printf("[MQTT] subscribe %s\n", states[i].config.inbound);
            signal(Command::Connected);
        }
        mqtt.loop();
        while (xQueueReceive(outputs, &out, 0) == pdTRUE) {
            if (out.generation != generation) continue;
            const char* topic = states[out.link].config.outbound;
            if (!mqtt.publish(topic, out.packet.data, out.packet.size, false)) {
                // A partial write leaves the MQTT stream unusable: reconnect, keys are reset.
                Serial.printf("[MQTT] publish %u B ke %s gagal\n", static_cast<unsigned>(out.packet.size), topic);
                mqtt.disconnect();
                break;
            }
            Serial.printf("[MQTT] -> %-34s %-16s %4u B\n", topic, frame_name(out.packet.data, out.packet.size),
                          static_cast<unsigned>(out.packet.size));
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}
}  // namespace

bool begin(const char* device, const char* broker, uint16_t port, const Link* links, size_t count) {
    if (!count || count > MAX_LINKS || link_count) return false;
    device_name = device;
    broker_host = broker;
    broker_port = port;
    // Each Channel holds ~39 KB (FN-DSA workspace, ML-KEM secret, transcript): allocate
    // before Wi-Fi fragments the heap.
    for (size_t i = 0; i < count; ++i) {
        states[i] = State{};
        states[i].config = links[i];
        states[i].channel = new (std::nothrow) ps::Channel(links[i].role, *links[i].identity);
        if (!states[i].channel) return false;
    }
    link_count = count;
    inputs = xQueueCreate(6, sizeof(Input));
    outputs = xQueueCreate(6, sizeof(Output));
    updates = xQueueCreate(8, sizeof(Update));
    if (!inputs || !outputs || !updates || !mqtt.setBufferSize(2048)) return false;
    // The worker must run above the idle task: at idle priority, round-robin with IDLE0
    // (which waits for the next tick) made one FN-DSA signature take ~11 s instead of ~3.6 s.
    // The network task runs above the worker so MQTT keeps flowing during a signature.
    // A signature or PubSubClient's busy-wait therefore holds core 0 for seconds; IDLE0
    // cannot feed the ESP-IDF task watchdog then, so the idle tasks are taken off its watch
    // list. (Arduino's disableCore0WDT() makes IDF 5 log an error on every idle tick.)
    // Core 1 keeps loop(): sensors and local alarms are never delayed.
#if ESP_IDF_VERSION_MAJOR >= 5
    const esp_task_wdt_config_t watchdog = {5000, 0, true};  // timeout, idle_core_mask, panic
    esp_task_wdt_reconfigure(&watchdog);
#else
    disableCore0WDT();
#endif
    return xTaskCreatePinnedToCore(worker, "pqc-worker", 32768, nullptr, 1, nullptr, 0) == pdPASS &&
           xTaskCreatePinnedToCore(network, "pqc-mqtt", 8192, nullptr, 2, nullptr, 0) == pdPASS;
}

bool send(uint8_t link, const char* text) {
    const size_t length = std::strlen(text);
    if (link >= link_count || !length || length > MAX_TEXT || !states[link].up) return false;
    static Input in;  // loop() task only
    in.command = Command::Text;
    in.link = link;
    in.generation = generation;
    in.packet.size = length;
    std::memcpy(in.packet.data, text, length);
    const bool queued = xQueueSend(inputs, &in, 0) == pdTRUE;
    pqc::erase(in.packet.data, length);
    return queued;
}

bool poll(Update& update) { return updates && xQueueReceive(updates, &update, 0) == pdTRUE; }

bool established(uint8_t link) { return link < link_count && states[link].up; }
}  // namespace pqc_link
