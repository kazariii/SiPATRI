// Nurse Station: server PQC untuk Node Ranjang 01 dan untuk dashboard web.
// Menampilkan status di LCD 20x4, membunyikan alarm pusat, mengirim perintah
// terautentikasi (TANGANI, KLEM) ke ranjang, dan meneruskan status ke dashboard.
#include <Arduino.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include <cstdlib>
#include <cstring>
#include "pqc.h"  // protokol LK3/1 + transport MQTT (pqc_link)
#include "identity.h"

constexpr uint8_t ACK_BUTTON = 32, CLAMP_BUTTON = 33;  // ke GND
constexpr uint8_t ALARM_LED = 25, BUZZER = 26;
constexpr uint8_t BED = 0, DASHBOARD = 1;              // indeks link PQC
constexpr uint32_t STATUS_MS = 2000, STALE_MS = 10000;

const char BED_UP[] = TOPIC_PREFIX "/ranjang01/up";
const char BED_DOWN[] = TOPIC_PREFIX "/ranjang01/down";
const char DASH_UP[] = TOPIC_PREFIX "/dashboard/up";
const char DASH_DOWN[] = TOPIC_PREFIX "/dashboard/down";

LiquidCrystal_I2C lcd(0x27, 20, 4);
ESP32PWM buzzer;
pqc::session::Identity bed_identity, dashboard_identity;
pqc_link::Link links[2];

struct BedState {
    bool seen = false;
    uint32_t at = 0;
    unsigned long seq = 0;
    float ml = 0, mlh = 0, tilt = 0;
    bool fall = false, call = false, clamp = false, low = false, fast = false, pos = false, bag = false;
} bed;
bool muted = false, buzzing = false;
unsigned command_id = 0;
uint32_t last_status = 0, last_lcd = 0;
bool ack_was_down = false, clamp_was_down = false;

float number(const char* text, const char* key) {
    const char* p = std::strstr(text, key);
    return p ? std::atof(p + std::strlen(key)) : 0;
}

bool alarm_active() { return bed.fall || bed.call || bed.low || bed.fast; }

void on_telemetry(const char* text) {
    const bool previously = alarm_active();
    const bool old_fall = bed.fall, old_call = bed.call, old_low = bed.low, old_fast = bed.fast;
    bed.seen = true;
    bed.at = millis();
    bed.seq = static_cast<unsigned long>(number(text, "\"seq\":"));
    bed.ml = number(text, "\"ml\":");
    bed.mlh = number(text, "\"mlh\":");
    bed.tilt = number(text, "\"tilt\":");
    bed.fall = number(text, "\"fall\":") != 0;
    bed.call = number(text, "\"call\":") != 0;
    bed.clamp = number(text, "\"clamp\":") != 0;
    bed.low = number(text, "\"low\":") != 0;
    bed.fast = number(text, "\"fast\":") != 0;
    bed.pos = number(text, "\"pos\":") != 0;
    bed.bag = number(text, "\"bag\":") != 0;
    // Alarm baru (tepi naik) membatalkan mode bisu.
    if ((bed.fall && !old_fall) || (bed.call && !old_call) || (bed.low && !old_low) || (bed.fast && !old_fast)) muted = false;
    if (alarm_active() && !previously) Serial.println("[STASIUN] ALARM dari Ranjang 01");

    char ack[32];
    snprintf(ack, sizeof(ack), "{\"ack\":%lu}", bed.seq);
    pqc_link::send(BED, ack);                 // ranjang tahu telemetrinya diterima
    if (pqc_link::established(DASHBOARD)) pqc_link::send(DASHBOARD, text);  // diteruskan, dienkripsi ulang
}

void command(const char* name, int on) {
    char text[64];
    ++command_id;
    if (on < 0) snprintf(text, sizeof(text), "{\"cmd\":\"%s\",\"id\":%u}", name, command_id);
    else snprintf(text, sizeof(text), "{\"cmd\":\"%s\",\"on\":%d,\"id\":%u}", name, on, command_id);
    const bool sent = pqc_link::send(BED, text);
    Serial.printf("[STASIUN] perintah #%u %s ke Ranjang 01: %s\n", command_id, sent ? "dikirim" : "GAGAL (sesi belum aktif)", text);
    if (sent && pqc_link::established(DASHBOARD)) {
        char note[96];
        if (on < 0) snprintf(note, sizeof(note), "{\"t\":\"cmd\",\"cmd\":\"%s\",\"id\":%u}", name, command_id);
        else snprintf(note, sizeof(note), "{\"t\":\"cmd\",\"cmd\":\"%s\",\"on\":%d,\"id\":%u}", name, on, command_id);
        pqc_link::send(DASHBOARD, note);
    }
}

bool pressed(uint8_t pin, bool& was_down) {
    const bool down = digitalRead(pin) == LOW;
    const bool edge = down && !was_down;
    was_down = down;
    return edge;
}

void draw() {
    char row[4][21];
    const bool fresh = bed.seen && millis() - bed.at < STALE_MS;
    if (!fresh) {
        snprintf(row[0], 21, "Ranjang 01: %s", bed.seen ? "TERLAMBAT" : "menunggu");
        snprintf(row[1], 21, "%-20s", "");
    } else {
        snprintf(row[0], 21, "R01 %4.0fmL %5.0fmL/j", bed.ml, bed.mlh);
        snprintf(row[1], 21, "Klem:%-5s Miring:%3.0f", bed.clamp ? "TUTUP" : "BUKA", bed.tilt);
    }
    if (!fresh) snprintf(row[2], 21, "%-20s", "");
    else if (bed.fall) snprintf(row[2], 21, "%-20s", "!! PASIEN JATUH !!");
    else if (bed.fast) snprintf(row[2], 21, "%-20s", "!! ALIRAN BERLEBIH");
    else if (bed.call) snprintf(row[2], 21, "%-20s", "! PANGGILAN PASIEN");
    else if (bed.low) snprintf(row[2], 21, "%-20s", "! INFUS HAMPIR HABIS");
    else if (!bed.bag) snprintf(row[2], 21, "%-20s", "Kantong belum ada");
    else if (bed.pos) snprintf(row[2], 21, "%-20s", "Pasien posisi duduk");
    else snprintf(row[2], 21, "%-20s", "Status normal");
    snprintf(row[3], 21, "PQC R:%s D:%s %s", pqc_link::established(BED) ? "OK" : "--",
             pqc_link::established(DASHBOARD) ? "OK" : "--", muted ? "BISU" : "    ");
    static char shown[4][21] = {};
    for (uint8_t i = 0; i < 4; ++i) {
        if (!std::strcmp(shown[i], row[i])) continue;  // I2C LCD writes are slow: only changed rows
        std::memcpy(shown[i], row[i], sizeof(row[i]));
        lcd.setCursor(0, i);
        lcd.printf("%-20s", row[i]);
    }
}

void setup() {
    Serial.begin(115200);
    Serial.println("\n== Nurse Station: server PQC ranjang + dashboard ==");
    pinMode(ACK_BUTTON, INPUT_PULLUP);
    pinMode(CLAMP_BUTTON, INPUT_PULLUP);
    pinMode(ALARM_LED, OUTPUT);
    ESP32PWM::allocateTimer(0);
    buzzer.attachPin(BUZZER, 1500, 10);
    buzzer.writeScaled(0.0f);
    Wire.begin(21, 22);
    lcd.init();
    lcd.backlight();
    lcd.print("Nurse Station PQC");

    std::memcpy(bed_identity.secret, STATION_SECRET, sizeof(bed_identity.secret));
    std::memcpy(bed_identity.public_key, STATION_PUBLIC, sizeof(bed_identity.public_key));
    std::memcpy(bed_identity.peer, BED_PUBLIC, sizeof(bed_identity.peer));
    dashboard_identity = bed_identity;
    std::memcpy(dashboard_identity.peer, DASHBOARD_PUBLIC, sizeof(dashboard_identity.peer));
    links[BED] = {"ranjang01", pqc::session::Role::Server, BED_UP, BED_DOWN, &bed_identity};
    links[DASHBOARD] = {"dashboard", pqc::session::Role::Server, DASH_UP, DASH_DOWN, &dashboard_identity};
    if (!pqc_link::begin("stasiun", BROKER_HOST, 1883, links, 2)) Serial.println("[STASIUN] jaringan PQC gagal dimulai");
}

void loop() {
    const uint32_t now = millis();
    pqc_link::Update update;
    while (pqc_link::poll(update)) {
        if (update.kind == pqc_link::UpdateKind::Message && update.link == BED) {
            if (!std::strncmp(update.text, "{\"t\":\"tel\"", 10)) on_telemetry(update.text);
        } else if (update.kind == pqc_link::UpdateKind::Message) {
            Serial.printf("[STASIUN] pesan dashboard diabaikan: %s\n", update.text);
        }
        pqc::erase(update.text, sizeof(update.text));
    }
    if (pressed(ACK_BUTTON, ack_was_down)) {
        muted = true;
        command("ack", -1);
    }
    if (pressed(CLAMP_BUTTON, clamp_was_down)) command("clamp", bed.clamp ? 0 : 1);

    const bool fresh = bed.seen && now - bed.at < STALE_MS;
    const bool sound = fresh && alarm_active() && !muted;
    digitalWrite(ALARM_LED, fresh && alarm_active() ? HIGH : LOW);
    if (sound != buzzing) {
        buzzing = sound;
        buzzer.writeScaled(sound ? 0.5f : 0.0f);
    }
    if (now - last_status >= STATUS_MS) {
        last_status = now;
        if (pqc_link::established(DASHBOARD)) {
            char status[96];
            snprintf(status, sizeof(status), "{\"t\":\"st\",\"bed_link\":%d,\"bed_age\":%lu,\"buzzer\":%d,\"muted\":%d}",
                     pqc_link::established(BED), bed.seen ? static_cast<unsigned long>((now - bed.at) / 1000) : 999UL,
                     buzzing, muted);
            pqc_link::send(DASHBOARD, status);
        }
    }
    if (now - last_lcd >= 500) {
        last_lcd = now;
        draw();
    }
    delay(5);
}
