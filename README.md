# SiPATRI — Sistem Pemantauan Infus dan Jatuh Terenkripsi

Pemantauan infus dan deteksi jatuh pasien lewat MQTT antar-ESP32 dengan kriptografi pasca-kuantum.

Dua ESP32 di **Wokwi web** saling berkomunikasi lewat broker MQTT publik `broker.emqx.io`. Seluruh payload dilindungi protokol sesi LK3/1: **ML-KEM-512** untuk pertukaran kunci, **FN-DSA-512** untuk autentikasi dua arah, dan **ChaCha20-Poly1305** untuk enkripsi data. Dashboard berupa halaman web statis yang menjalankan kode kripto yang sama dalam WebAssembly, jadi tidak perlu server sendiri.

```mermaid
flowchart LR
  R["ESP32 Node Ranjang 01<br/>HX711 + load cell (kantong infus)<br/>MPU6050 (jatuh/posisi)<br/>tombol panggil, servo klem, buzzer"]
  S["ESP32 Nurse Station<br/>LCD 20x4, buzzer, LED<br/>tombol TANGANI & KLEM"]
  D["Dashboard web (browser)<br/>PQC WebAssembly"]
  R -- "ranjang01/up: telemetri terenkripsi" --> S
  S -- "ranjang01/down: ACK + perintah klem/tangani" --> R
  S -- "dashboard/down: status diteruskan" --> D
  D -- "dashboard/up: handshake" --> S
```

Setiap panah melewati `broker.emqx.io` (TCP 1883 untuk ESP32, WSS 8084 untuk browser). Broker publik tidak memiliki login maupun ACL, sehingga siapa pun dapat membaca atau mengirim ke topik. Kerahasiaan, integritas, autentikasi, dan anti-replay sepenuhnya berasal dari protokol sesi, bukan dari broker.

## Kasus

| Kejadian | Sensor | Reaksi lokal di ranjang | Reaksi Nurse Station |
|---|---|---|---|
| Infus hampir habis (< 50 mL) | HX711: massa kantong → volume | LED | LCD, LED, buzzer |
| Aliran berlebih / free-flow (> 500 mL/jam) | HX711: penurunan massa per menit | **Klem ditutup otomatis**, buzzer | LCD, buzzer |
| Pasien jatuh (benturan ≥ 1,8 g atau jatuh bebas ≤ 0,3 g) | MPU6050 | buzzer, alarm terkunci | LCD, buzzer |
| Pasien duduk/bangun (miring ≥ 60°) | MPU6050 | – | LCD |
| Pasien menekan tombol panggil | tombol | LED, alarm terkunci | LCD, buzzer |

Perawat menekan **TANGANI** untuk membisukan buzzer stasiun dan menghapus alarm jatuh/panggilan di ranjang, atau **KLEM** untuk menutup/membuka klem infus dari jauh. Kedua perintah hanya diterapkan jika datang dalam frame terenkripsi yang lolos verifikasi. Perintah palsu atau hasil replay dari broker publik akan ditolak. Ambang di atas adalah nilai demonstrasi, bukan standar klinis.

## Menjalankan

Proyek sudah siap dijalankan, tanpa setup:

| Bagian | Link |
|---|---|
| Nurse Station (ESP32, Wokwi) | <https://wokwi.com/projects/482097071980702721> |
| Node Ranjang 01 (ESP32, Wokwi) | <https://wokwi.com/projects/482097322367118337> |
| Dashboard | <https://kazariii.github.io/SiPATRI/> |

1. Buka kedua proyek Wokwi di jendela browser terpisah. Start Nurse Station dulu, lalu Node Ranjang setelah stasiun menampilkan `[WIFI] tersambung`.
2. Buka dashboard. Dashboard langsung tersambung ke Nurse Station tanpa berkas tambahan.

Urutan lengkap, skenario demo, dan cara menunjukkan keamanan di broker publik ada di **[docs/demo-infus.md](docs/demo-infus.md)**.

### Benchmark S0–S6

Pengukuran performa memakai dua ESP32 terpisah dengan kode kripto yang sama:

| Bagian | Link |
|---|---|
| Penerima (peran Nurse Station) | <https://wokwi.com/projects/482101622135436289> |
| Pengirim (peran Node Ranjang) | <https://wokwi.com/projects/482101667587035137> |

Start penerima dulu, lalu pengirim. Pengirim menjalankan 31 iterasi per skenario lalu mencetak tabel ringkasan di serial monitor. Hasil yang sama juga dikirim ke topik `<prefix>/bench/result`.

## Struktur

| Lokasi | Isi |
|---|---|
| `firmware/ranjang/`, `firmware/stasiun/` | Sketch, `diagram.json`, dan `libraries.txt` untuk tiap board |
| `firmware/bench/` | Firmware benchmark S0–S6 (pengirim dan penerima) |
| `firmware/common/pqc_link.*` | Transport MQTT bersama: satu klien MQTT, satu worker kripto, banyak sesi |
| `firmware/lib/pqc-proof/src/` | Protokol LK3/1 (`pqc_session`) dan primitif portabel (`pqc_crypto`) untuk ESP32, PC, dan WebAssembly |
| `firmware/lib/c-fn-dsa`, `firmware/lib/mlkem-native` | Sumber vendor FN-DSA dan ML-KEM (terkunci di `tools/pqc/sources.lock.json`) |
| `wokwi/` | Berkas yang dipasang di proyek Wokwi, hasil `tools/wokwi/bundle.py`; `identity.h` diabaikan Git |
| `dashboard/` | Dashboard statis: `index.html`, `app.js`, `pqc.js`, `pqc.wasm`, `vendor/mqtt.esm.js` |
| `tools/pqc_build.py` | Build library native, uji, dan `dashboard/pqc.wasm` dengan zig (tanpa OpenSSL) |
| `tests/` | Uji sesi, uji keamanan pertukaran kunci, vektor kripto, dan uji WebAssembly |
| `docs/protokol-sesi-pqc.md` | Format wire, lifecycle, dan transport |

## Verifikasi

```sh
python -m pip install ziglang==0.17.1 cryptography platformio
python tools/pqc_build.py --test               # sesi, keamanan KE (Uji 6-9), vektor RFC vs pyca/cryptography; lalu pqc.wasm
node --test tests/dashboard_pqc.test.mjs        # handshake dan data di WebAssembly
python tools/wokwi/bundle.py --check            # kompilasi berkas tempel dengan core Arduino-ESP32 3.3.12 (core yang dipakai Wokwi)
```

## Batasan

- FN-DSA masih **prospektif** (belum FIPS 206 final), dan protokol LK3/1 belum diaudit secara independen.
- Kunci identitas demo ditempel ke proyek Wokwi, dan proyek Wokwi gratis dapat dilihat publik. Kunci dashboard juga sengaja dipublikasikan bersama halaman dashboard, sehingga siapa pun dapat membaca data yang diteruskan stasiun ke dashboard. Semua kunci ini hanya untuk demo.
- Nurse Station hanya memegang satu sesi dashboard. Jika dashboard dibuka beberapa orang sekaligus, sesinya bergantian saling menggantikan.
- Waktu dan RNG berasal dari simulator. Hasil ukur di Wokwi: satu langkah tanda tangan FN-DSA (M2 di stasiun, M3 di ranjang) memakan 5,5–5,9 detik simulasi, sehingga handshake ESP↔ESP selesai dalam ±12–15 detik simulasi.
- MQTT QoS 0 di broker publik: pesan dapat hilang dan broker dapat dibanjiri. Protokol menolak pesan palsu, tetapi tidak menjamin ketersediaan.
- Metadata (topik, ukuran, waktu) tetap terlihat siapa pun di broker.
