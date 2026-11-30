# Panduan demo: Wokwi web + dashboard

Semua berjalan di browser: dua proyek ESP32 di wokwi.com dan satu halaman dashboard. Tidak ada `.bin` yang di-upload, tidak memakai Wokwi VS Code/lokal, dan tidak butuh server sendiri.

## 1. Siapkan berkas (sekali, di laptop yang memegang kunci)

```sh
python -m pip install ziglang==0.17.1
python tools/pqc_build.py --skip-wasm   # library native, dipakai untuk membuat kunci FN-DSA
python tools/wokwi/bundle.py
```

Hasil:

| Berkas | Isi | Rahasia? |
|---|---|---|
| `wokwi/ranjang/*`, `wokwi/stasiun/*` | `sketch.ino`, `diagram.json`, `libraries.txt`, `pqc.h`, `pqc.cpp`, `pqc_lib.c`, `identity.h` | Hanya `identity.h` (kunci privat board) |
| `evidence/local/infus/dashboard-key.json` | Kunci privat dashboard, prefix topik, alamat broker | Ya |
| `evidence/local/infus/*.key`, `config.json` | Sumber kunci dan prefix. Menjalankan ulang `bundle.py` memakai ulang berkas ini, tidak membuat kunci baru | Ya |

Semua berkas kecuali `identity.h` dan kunci di `evidence/local/` boleh di-commit. Bagikan `identity.h` dan `dashboard-key.json` ke anggota tim lewat jalur privat. Untuk mengganti seluruh kunci dan prefix, hapus `evidence/local/infus/` lalu jalankan ulang `bundle.py`. Setelah itu, tempel ulang `identity.h` ke kedua proyek.

## 2. Buat dua proyek di wokwi.com

Sebaiknya login dulu, supaya proyek bisa di-**Save** dan demo berikutnya cukup dengan membuka dua link.

Lakukan langkah ini dua kali: sekali untuk `wokwi/stasiun/` (Nurse Station) dan sekali untuk `wokwi/ranjang/` (Node Ranjang).

1. Buka <https://wokwi.com/projects/new/esp32>.
2. Tab **sketch.ino**: ganti seluruh isinya dengan `sketch.ino` dari folder board.
3. Tab **diagram.json**: ganti seluruh isinya dengan `diagram.json` dari folder board.
4. Klik ▾ di sebelah kanan tab **Library Manager** → **New file...**, beri nama `pqc.h`, lalu tempel isinya. Ulangi untuk `pqc.cpp`, `pqc_lib.c`, `identity.h`, dan `libraries.txt`. `pqc_lib.c` berukuran ±280 KB, jadi lebih cepat lewat ▾ → **Upload file(s)...**. Cara upload ini gratis karena hanya menambah berkas proyek, bukan library kustom.
5. Cek tab **Library Manager**: PubSubClient, ESP32Servo, dan HX711 Arduino Library (ranjang) atau LiquidCrystal I2C (stasiun) harus tercantum sesuai `libraries.txt`.
6. **Save**.

Kompilasi pertama di build server gratis Wokwi memakan 1–5 menit karena `pqc_lib.c` besar. Jika muncul *build timeout*, tekan Start lagi. Selama kode tidak berubah, kompilasi berikutnya jauh lebih cepat.

## 3. Jalankan

1. Buka setiap proyek di **jendela browser terpisah**, bukan tab, lalu letakkan berdampingan. Browser memperlambat tab yang tidak terlihat sampai simulasi hampir berhenti, dan broker akan memutus koneksi ESP32 yang terlalu lambat.
2. Laptop harus memakai **hotspot**, karena jaringan kampus memblokir Wi-Fi simulasi Wokwi.
3. Start **Nurse Station** terlebih dahulu. Tunggu sampai serial monitor menampilkan `[WIFI] tersambung`, baru Start **Node Ranjang**. Menyalakan keduanya bersamaan sering membuat gateway Wi-Fi Wokwi tertahan.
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
5. Buka dashboard (bagian 4), lalu muat `dashboard-key.json`. Pill **Sesi PQC aktif** akan menyala setelah stasiun menandatangani M2 untuk dashboard (±6 detik simulasi).

Baris `duplikat, sudah ditangani` dan `antrean kripto penuh` normal muncul selama tanda tangan FN-DSA berlangsung. Pengirim mengulang M1/M3 dengan byte yang persis sama sampai dijawab.

## 4. Dashboard

Dashboard berupa berkas statis di `dashboard/`. Pilih salah satu cara:

| Cara | Langkah | Akses |
|---|---|---|
| GitHub Pages (disarankan) | Repository → Settings → Pages → Source **GitHub Actions**. Workflow `.github/workflows/pages.yml` menerbitkan `dashboard/` setiap ada push ke `main` | `https://<akun>.github.io/<repo>/` dari mana saja |
| Netlify Drop | Seret folder `dashboard/` ke <https://app.netlify.com/drop> | URL publik instan |
| Lokal | `python -m http.server 8000 -d dashboard`, lalu buka <http://localhost:8000> | Laptop itu saja |

Halaman ini tidak memuat kunci apa pun. Setiap pengunjung harus memilih `dashboard-key.json` sendiri. Tanpa kunci itu, pengunjung tidak bisa membentuk sesi dengan Nurse Station, karena stasiun hanya menerima public key dashboard yang sudah dipin. Opsi *Ingat di browser ini* menyimpan kunci di `localStorage` browser tersebut; tekan *Lupakan kunci* untuk menghapusnya.

Dashboard menampilkan:

- sisa infus, laju aliran, kemiringan, status klem, alarm, dan grafik 10 menit;
- **Alur komunikasi MQTT**: penghitung frame per topik yang berkedip saat ada pesan;
- **Lalu lintas MQTT**: setiap frame di `infus-…/#` beserta tipe (M1–M4/DATA) dan ukurannya. Frame milik sesi ranjang ↔ stasiun tampil sebagai "terenkripsi", karena dashboard tidak memegang kunci sesi tersebut. Frame untuk dashboard tampil sebagai "dibuka: {…}".

## 5. Skenario demo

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
| Persentase kecepatan simulasi < 20%, lalu `[MQTT] terputus` | Tab tidak terlihat atau CPU penuh. Pakai jendela terpisah yang terlihat dan tutup tab berat lain. Sesi akan otomatis dibentuk ulang |
| Dashboard lama di "handshake…" | Stasiun belum berjalan atau sedang menandatangani untuk ranjang. Tunggu ±15 detik. Pastikan prefix di `dashboard-key.json` sama dengan `identity.h` |
| `DITOLAK` setelah stasiun di-restart | Normal: kunci sesi hilang saat restart. Ranjang dan dashboard otomatis memulai handshake baru |
| Build failed setelah mengubah kode | Ubah berkas di `firmware/`, jalankan `bundle.py`, lalu tempel ulang. Jangan mengedit `pqc.cpp`/`pqc_lib.c` di Wokwi |
