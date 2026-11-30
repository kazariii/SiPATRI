# Panduan demo SiPATRI

Semua berjalan di browser, tanpa instalasi apa pun: dua proyek ESP32 di wokwi.com yang sudah siap dijalankan, dan satu halaman dashboard.

| Bagian | Link |
|---|---|
| Nurse Station (ESP32) | <https://wokwi.com/projects/482097071980702721> |
| Node Ranjang 01 (ESP32) | <https://wokwi.com/projects/482097322367118337> |
| Dashboard | <https://kazariii.github.io/SiPATRI/> |

Dashboard langsung tersambung tanpa berkas tambahan, karena kunci demonya ikut dipublikasikan bersama halaman.

## 1. Jalankan simulasi

1. Buka kedua link Wokwi di **jendela browser terpisah**, bukan tab, lalu letakkan berdampingan. Browser memperlambat tab yang tidak terlihat sampai simulasi hampir berhenti, dan broker akan memutus koneksi ESP32 yang terlalu lambat.
2. Laptop harus memakai **hotspot**, karena jaringan kampus memblokir Wi-Fi simulasi Wokwi.
3. Tekan Start di **Nurse Station** terlebih dahulu. Tunggu sampai serial monitor menampilkan `[WIFI] tersambung`, baru tekan Start di **Node Ranjang**. Menyalakan keduanya bersamaan sering membuat gateway Wi-Fi Wokwi tertahan.

   Kompilasi pertama di build server Wokwi memakan 1–5 menit karena pustaka kripto `pqc_lib.c` besar. Jika muncul *build timeout*, tekan Start lagi.
4. Serial monitor stasiun akan menampilkan:
   ```text
   [WIFI] tersambung, IP 10.10.0.2
   [MQTT] tersambung ke broker.emqx.io:1883 sebagai infus-stasiun-… (TCP, tanpa TLS/login)
   [MQTT] <- infus-…/ranjang01/up        M1 ClientHello     69 B
   [PQC] ranjang01: M2 = kunci ML-KEM baru + tanda tangan FN-DSA (5881 ms)
   [MQTT] -> infus-…/ranjang01/down      M2 ServerHello   1519 B
   [MQTT] <- infus-…/ranjang01/up        M3 ClientKey     1455 B
   [PQC] ranjang01: SESI TERAUTENTIKASI dua arah, session_id=…
   [MQTT] -> infus-…/ranjang01/down      M4 ServerFinish    37 B
   [MQTT] <- infus-…/ranjang01/up        DATA terenkripsi  207 B
   ```
   Di ranjang akan muncul `telemetri #n: {...}` setiap 2 detik. Pada data yang sama, isi topik di broker hanya berupa frame `DATA` 207 byte yang terenkripsi.

Baris `duplikat, sudah ditangani` dan `antrean kripto penuh` normal muncul selama tanda tangan FN-DSA berlangsung. Pengirim mengulang M1/M3 dengan byte yang persis sama sampai dijawab.

## 2. Dashboard

1. Buka <https://kazariii.github.io/SiPATRI/>.
2. Tunggu pill **Sesi PQC aktif** menyala. Ini terjadi setelah stasiun menandatangani M2 untuk dashboard (±6 detik simulasi).

Kunci dashboard (`dashboard/dashboard-key.json`) sengaja dipublikasikan, sehingga siapa pun yang membuka halaman dapat membaca data yang diteruskan stasiun. Perintah ke ranjang tetap aman: stasiun mengabaikan semua pesan dari dashboard, dan perintah TANGANI/KLEM berjalan di sesi ranjang yang kuncinya berbeda.

Nurse Station hanya memegang satu sesi dashboard. Jika beberapa orang membuka dashboard bersamaan, sesi terakhir yang terbentuk menggantikan sesi sebelumnya. Dashboard yang tergeser akan melakukan handshake ulang setelah 60 detik tanpa data, lalu menggeser dashboard lain. Untuk presentasi, cukup satu orang membuka dashboard dan membagikan layarnya.

Dashboard menampilkan:

- sisa infus, laju aliran, kemiringan, status klem, alarm, dan grafik 10 menit;
- **Alur komunikasi MQTT**: penghitung frame per topik yang berkedip saat ada pesan;
- **Lalu lintas MQTT**: setiap frame di `infus-…/#` beserta tipe (M1–M4/DATA) dan ukurannya. Frame milik sesi ranjang ↔ stasiun tampil sebagai "terenkripsi", karena dashboard tidak memegang kunci sesi tersebut. Frame untuk dashboard tampil sebagai "dibuka: {…}".

Dashboard diterbitkan otomatis dari folder `dashboard/` oleh workflow `.github/workflows/pages.yml` setiap ada push ke `main`. Untuk menjalankannya secara lokal: `python -m http.server 8000 -d dashboard`, lalu buka <http://localhost:8000>.

## 3. Skenario demo

| Aksi di Wokwi | Yang terjadi |
|---|---|
| Ranjang: klik HX711, geser beban ke **0,50 kg** | 470 mL; alarm "kantong belum digantung" hilang |
| Turunkan beban sedikit demi sedikit (±5 g per menit) | Laju ±300 mL/jam tampil di LCD stasiun dan dashboard. Penurunan 10 g per menit (600 mL/jam) sudah dianggap aliran berlebih |
| Turunkan beban cepat (0,50 → 0,30 kg dalam ±15 detik) | **Aliran berlebih**: servo klem ranjang menutup sendiri tanpa menunggu jaringan; buzzer ranjang dan stasiun berbunyi |
| Turunkan beban ke < 0,08 kg | **Infus hampir habis** |
| Ranjang: klik MPU6050, set `accelZ` ke **2.5** g lalu kembali ke 1 | **Pasien jatuh** (terkunci sampai ditangani) |
| Set `accelX` 1, `accelZ` 0 (tubuh miring 90°) | "Pasien posisi duduk" |
| Ranjang: tekan tombol biru **Panggil** | Panggilan pasien |
| Stasiun: tekan **TANGANI** | Buzzer stasiun bisu; jatuh/panggilan di ranjang dihapus (`perintah #n terautentikasi`) |
| Stasiun: tekan **KLEM** | Klem ranjang ditutup/dibuka dari jauh |

### Menunjukkan keamanan di broker publik

- Buka MQTTX atau klien MQTT lain ke `broker.emqx.io:1883` dan subscribe `infus-…/#`. Yang terlihat hanya frame biner, tanpa nilai sensor.
- Salin satu frame `DATA` dari `ranjang01/down`, lalu publish ulang ke topik yang sama (payload hex). Ranjang akan menolaknya: `DATA terenkripsi DITOLAK` karena counter replay sudah lewat, atau `duplikat, sudah ditangani` bila frame itu persis frame terakhir yang diterima. Perintah KLEM palsu juga tidak bisa dibuat tanpa kunci sesi.
- Ubah satu byte frame sebelum publish: tag Poly1305 gagal dan frame ditolak.

## Masalah umum

| Gejala | Penyebab dan tindakan |
|---|---|
| `[WIFI] menunggu Wokwi-GUEST` lebih dari 60 detik | Gateway Wi-Fi Wokwi lambat, terutama bila dua simulasi dinyalakan bersamaan atau di-restart berulang. Stop, tunggu ±10 detik, lalu Start. Jika masih gagal, muat ulang halaman proyek. Pakai hotspot |
| Persentase kecepatan simulasi < 20%, lalu `[MQTT] terputus` | Jendela tidak terlihat atau CPU penuh. Pakai jendela terpisah yang terlihat dan tutup tab berat lain. Sesi akan otomatis dibentuk ulang |
| Dashboard lama di "handshake…" | Stasiun belum berjalan atau sedang menandatangani untuk ranjang. Tunggu ±15 detik |
| `DITOLAK` setelah stasiun di-restart | Normal: kunci sesi hilang saat restart. Ranjang dan dashboard otomatis memulai handshake baru |

## Memperbarui proyek Wokwi (khusus pengembang)

Kode sumber ada di `firmware/`; berkas di kedua proyek Wokwi adalah hasil `tools/wokwi/bundle.py` (folder `wokwi/`). Setelah mengubah kode, jalankan `python tools/wokwi/bundle.py`, lalu salin berkas yang berubah dari `wokwi/stasiun/` dan `wokwi/ranjang/` ke proyek yang sesuai dan tekan **Save**. Skrip memakai ulang kunci dan prefix topik di `evidence/local/infus/`, sehingga `identity.h` dan `dashboard-key.json` tetap cocok dengan kedua proyek.
