// Node Ranjang 01: pemantauan infus (HX711 + load cell) dan deteksi jatuh (MPU6050).
// Klien PQC terhadap Nurse Station lewat broker MQTT publik. Alarm lokal dan klem
// otomatis tetap bekerja tanpa jaringan. Ambang di bawah adalah pengaturan demo,
// bukan standar klinis.
#include <Arduino.h>
#include <Wire.h>
#include <HX711.h>
#include <ESP32Servo.h>
#include <cmath>
#include <cstdio>
#include <cstring>
#include "pqc.h"  // protokol LK3/1 + transport MQTT (pqc_link)
#include "identity.h"

constexpr uint8_t HX711_DT = 5, HX711_SCK = 4;   // load cell kantong infus
constexpr uint8_t CALL_BUTTON = 32;              // tombol panggil perawat (ke GND)
constexpr uint8_t SERVO_PIN = 18;                // klem infus (roller clamp)
constexpr uint8_t ALARM_LED = 25, BUZZER = 26;
constexpr uint8_t MPU_ADDRESS = 0x68;

constexpr float RAW_PER_GRAM = 0.42f;      // Wokwi HX711 "5kg": 0..2100 mentah untuk 0..5 kg
constexpr float EMPTY_BAG_G = 30.0f;       // massa kantong infus kosong
constexpr float BAG_PRESENT_G = 15.0f;     // di bawah ini kantong dianggap tidak terpasang
constexpr float LOW_ML = 50.0f;            // infus hampir habis
constexpr float FREE_FLOW_ML_H = 500.0f;   // aliran berlebih: klem ditutup otomatis
constexpr float IMPACT_G = 1.8f, FREE_FALL_G = 0.3f, UPRIGHT_DEG = 60.0f;
constexpr uint32_t SAMPLE_MS = 2000;
constexpr size_t WINDOW = 31;              // 31 sampel x 2 s = jendela laju 60 s
constexpr uint8_t STATION = 0;             // indeks link PQC

const char UP_TOPIC[] = TOPIC_PREFIX "/ranjang01/up";
const char DOWN_TOPIC[] = TOPIC_PREFIX "/ranjang01/down";

HX711 scale;
Servo clamp;
ESP32PWM buzzer;
pqc::session::Identity identity;
pqc_link::Link links[1];

struct Reading { uint32_t at; float grams; };
Reading history[WINDOW];
size_t history_count = 0;

bool mpu_ready = false;
bool fall = false, call = false, clamp_closed = false;
bool bag = false, low_volume = false, free_flow = false, upright = false;
float volume_ml = 0, rate_ml_h = 0, g_total = 1, tilt_deg = 0;
uint32_t sequence = 0, last_sample = 0;
bool alarm_output = false;

void set_clamp(bool closed, const char* reason) {
    if (closed == clamp_closed) return;
    clamp_closed = closed;
    clamp.write(closed ? 90 : 0);
    Serial.printf("[RANJANG] klem %s (%s)\n", closed ? "DITUTUP" : "DIBUKA", reason);
}

bool mpu_write(uint8_t reg, uint8_t value) {
    Wire.beginTransmission(MPU_ADDRESS);
    Wire.write(reg);
    Wire.write(value);
    return Wire.endTransmission() == 0;
}

bool read_motion() {
    if (!mpu_ready) return false;
    Wire.beginTransmission(MPU_ADDRESS);
    Wire.write(0x3B);  // ACCEL_XOUT_H
    if (Wire.endTransmission(false) != 0 || Wire.requestFrom(int(MPU_ADDRESS), 6) != 6) return false;
    float axis[3];
    for (float& a : axis) {
        const int high = Wire.read(), low = Wire.read();  // urutan baca harus eksplisit
        const int16_t raw = int16_t(high << 8 | low);
        a = raw / 8192.0f;  // rentang +-4 g
    }
    g_total = std::sqrt(axis[0]*axis[0] + axis[1]*axis[1] + axis[2]*axis[2]);
    tilt_deg = g_total > 0.05f ? std::acos(std::fmax(-1.0f, std::fmin(1.0f, axis[2] / g_total))) * 57.2958f : 0;
    upright = tilt_deg >= UPRIGHT_DEG;
    if (!fall && (g_total >= IMPACT_G || g_total <= FREE_FALL_G)) {
        fall = true;  // terkunci sampai perawat menekan TANGANI di Nurse Station
        Serial.printf("[RANJANG] JATUH terdeteksi: |a|=%.2f g\n", g_total);
    }
    return true;
}

bool read_infusion(uint32_t now) {
    if (!scale.wait_ready_timeout(200)) return false;
    const float grams = scale.read() / RAW_PER_GRAM;
    bag = grams >= BAG_PRESENT_G;  // slider HX711 di 0 kg = kantong belum digantung
    volume_ml = bag ? std::fmax(0.0f, grams - EMPTY_BAG_G) : 0;
    if (history_count && grams > history[history_count - 1].grams + 5.0f) history_count = 0;  // kantong diganti
    if (history_count == WINDOW) {
        std::memmove(history, history + 1, sizeof(Reading) * (WINDOW - 1));
        --history_count;
    }
    history[history_count++] = {now, grams};
    const Reading& oldest = history[0];
    const float seconds = (now - oldest.at) / 1000.0f;
    // Dibatasi agar telemetri tetap muat di satu frame 160 byte.
    rate_ml_h = seconds >= 10 ? std::fmin(99999.0f, std::fmax(0.0f, (oldest.grams - grams) / seconds * 3600.0f)) : 0;
    low_volume = bag && volume_ml < LOW_ML;
    const bool was_fast = free_flow;
    free_flow = bag && rate_ml_h > FREE_FLOW_ML_H;
    if (free_flow && !was_fast) {
        Serial.printf("[RANJANG] ALIRAN BERLEBIH %.0f mL/jam\n", rate_ml_h);
        set_clamp(true, "pengaman lokal aliran berlebih");  // tanpa menunggu jaringan
    }
    return true;
}

void update_alarm() {
    const bool active = fall || free_flow;  // buzzer: kejadian mendesak
    digitalWrite(ALARM_LED, active || call || low_volume || !bag ? HIGH : LOW);
    if (active != alarm_output) {
        alarm_output = active;
        buzzer.writeScaled(active ? 0.5f : 0.0f);
    }
}

void handle_command(const char* text, size_t length) {
    unsigned id = 0, counter = 0;
    int on = 0, used = 0;
    if (std::sscanf(text, "{\"ack\":%u}%n", &counter, &used) == 1 && size_t(used) == length) {
        // Stasiun menerima telemetri #counter; kehadirannya juga menjaga sesi tetap hidup.
    } else if (std::sscanf(text, "{\"cmd\":\"clamp\",\"on\":%d,\"id\":%u}%n", &on, &id, &used) == 2 &&
               size_t(used) == length && (on == 0 || on == 1)) {
        Serial.printf("[RANJANG] perintah #%u terautentikasi dari Nurse Station: klem %s\n", id, on ? "tutup" : "buka");
        set_clamp(on == 1, "perintah Nurse Station");
    } else if (std::sscanf(text, "{\"cmd\":\"ack\",\"id\":%u}%n", &id, &used) == 1 && size_t(used) == length) {
        Serial.printf("[RANJANG] perintah #%u: alarm ditangani perawat\n", id);
        fall = call = false;
    } else {
        Serial.printf("[RANJANG] pesan tidak dikenal diabaikan: %s\n", text);
    }
}

void setup() {
    Serial.begin(115200);
    Serial.println("\n== Node Ranjang 01: infus + deteksi jatuh, MQTT-PQC ==");
    pinMode(CALL_BUTTON, INPUT_PULLUP);
    pinMode(ALARM_LED, OUTPUT);
    ESP32PWM::allocateTimer(0);
    ESP32PWM::allocateTimer(1);
    buzzer.attachPin(BUZZER, 2000, 10);
    buzzer.writeScaled(0.0f);
    clamp.setPeriodHertz(50);
    clamp.attach(SERVO_PIN, 500, 2400);
    clamp.write(0);
    scale.begin(HX711_DT, HX711_SCK);
    Wire.begin(21, 22);
    mpu_ready = mpu_write(0x6B, 0x00) && mpu_write(0x1C, 0x08);  // bangun, rentang +-4 g
    if (!mpu_ready) Serial.println("[RANJANG] MPU6050 tidak terdeteksi di I2C 0x68");

    std::memcpy(identity.secret, BED_SECRET, sizeof(identity.secret));
    std::memcpy(identity.public_key, BED_PUBLIC, sizeof(identity.public_key));
    std::memcpy(identity.peer, STATION_PUBLIC, sizeof(identity.peer));
    links[0] = {"ranjang01", pqc::session::Role::Client, DOWN_TOPIC, UP_TOPIC, &identity};
    if (!pqc_link::begin("ranjang01", BROKER_HOST, 1883, links, 1)) {
        Serial.println("[RANJANG] jaringan PQC gagal dimulai; alarm lokal tetap berjalan");
    }
}

void loop() {
    const uint32_t now = millis();
    if (digitalRead(CALL_BUTTON) == LOW && !call) {
        call = true;
        Serial.println("[RANJANG] tombol PANGGIL PERAWAT ditekan");
    }
    if (now - last_sample >= SAMPLE_MS) {
        last_sample = now;
        const bool motion = read_motion();
        const bool infusion = read_infusion(now);
        if (!infusion) Serial.println("[RANJANG] HX711 tidak siap; sampel dilewati");
        if (infusion && pqc_link::established(STATION)) {
            char text[pqc_link::MAX_TEXT + 1];
            snprintf(text, sizeof(text),
                     "{\"t\":\"tel\",\"bed\":\"01\",\"seq\":%lu,\"ml\":%.1f,\"mlh\":%.0f,\"tilt\":%.0f,\"g\":%.2f,"
                     "\"fall\":%d,\"call\":%d,\"clamp\":%d,\"low\":%d,\"fast\":%d,\"pos\":%d,\"imu\":%d,\"bag\":%d}",
                     static_cast<unsigned long>(++sequence), volume_ml, rate_ml_h, tilt_deg, g_total,
                     fall, call, clamp_closed, low_volume, free_flow, upright, motion, bag);
            if (pqc_link::send(STATION, text)) Serial.printf("[RANJANG] telemetri #%lu: %s\n", static_cast<unsigned long>(sequence), text);
        }
    }
    update_alarm();
    pqc_link::Update update;
    while (pqc_link::poll(update)) {
        if (update.kind == pqc_link::UpdateKind::Message) handle_command(update.text, update.length);
        pqc::erase(update.text, sizeof(update.text));
    }
    delay(5);
}
