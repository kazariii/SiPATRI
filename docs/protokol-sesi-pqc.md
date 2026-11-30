# Protokol sesi PQC LK3 versi 1

Satu implementasi C++ [`Channel`](../firmware/lib/pqc-proof/src/pqc_session.h) dipakai di tiga tempat: ESP32 (Node Ranjang dan Nurse Station di Wokwi web), dashboard (dikompilasi ke WebAssembly), serta uji native. Primitifnya, yaitu SHA-256, HMAC/HKDF, ChaCha20, Poly1305, dan AEAD RFC 8439, ditulis sekali secara portabel di [`pqc_crypto.cpp`](../firmware/lib/pqc-proof/src/pqc_crypto.cpp). Yang berbeda per platform hanya sumber acaknya (`esp_fill_random`, `crypto.getRandomValues`, atau RNG OS). Primitif ini diuji dengan vektor RFC dan dibandingkan silang dengan pyca/cryptography (`tests/test_crypto_vectors.py`).

Profil tetap: ML-KEM-512, FN-DSA degree 512 (prospektif), HKDF-SHA256, dan ChaCha20-Poly1305 IETF. Sumber vendor terkunci di [`sources.lock.json`](../tools/pqc/sources.lock.json). Tidak ada negosiasi algoritma, TLS, ataupun fallback plaintext. Protokol ini adalah protokol lab yang belum diaudit independen, sehingga tidak diklaim sebagai standar transport aman atau implementasi final FIPS 206.

## Peran, identitas, dan topik

Ada dua sesi yang independen. Nurse Station berperan sebagai **server** pada keduanya:

| Sesi | Client | Server | Client → server | Server → client |
|---|---|---|---|---|
| Ranjang | ESP32 Node Ranjang 01 | ESP32 Nurse Station | `<prefix>/ranjang01/up` | `<prefix>/ranjang01/down` |
| Dashboard | Browser (WASM) | ESP32 Nurse Station | `<prefix>/dashboard/up` | `<prefix>/dashboard/down` |

Setiap pihak memegang secret/public FN-DSA miliknya sendiri dan public key peer yang sudah **dipin** sebelum koneksi (`identity.h` untuk ESP32, `dashboard-key.json` untuk browser; dibuat oleh `tools/wokwi/bundle.py`). Binding identitas adalah `SHA256(server_public || client_public)`. Tidak ada TOFU maupun distribusi kunci privat lewat MQTT. Karena stasiun mempin dua public key client yang berbeda, kunci ranjang tidak bisa dipakai untuk menyamar sebagai dashboard, begitu pula sebaliknya. Setiap handshake membuat pasangan ML-KEM server yang baru. Secret ML-KEM dan shared secret dibuang setelah sesi terbentuk.

Transport memakai `broker.emqx.io` tanpa login: TCP 1883 untuk ESP32 dan WSS 8084 untuk browser. Payload biner, QoS 0, `retain=false`, clean session. Prefix acak `infus-xxxxxxxx` hanya mencegah tabrakan topik dan bukan rahasia. Broker publik tidak punya ACL, sehingga siapa pun dapat publish/subscribe ke topik ini. Penolakan pesan palsu sepenuhnya bergantung pada protokol. Metadata (topik, ukuran, dan waktu) tetap terlihat. Broker atau jaringan dapat menghapus, menunda, atau membanjiri pesan, dan algoritma ini tidak menjamin ketersediaan.

Label domain tanda tangan adalah `infus/session-v1/server` untuk M2 dan `infus/session-v1/device` untuk M3. Karena labelnya berbeda, tanda tangan satu peran tidak dapat dipakai ulang sebagai tanda tangan peran lain.

## Wire format

Semua panjang tetap, tanpa struct native, padding, atau parser JSON pada handshake. Header `H(type)` terdiri atas byte `4c 4b 33 01` diikuti satu byte tipe. Semua integer wire memakai little-endian. Frame ditolak bila magic, versi, tipe, ukuran, atau fasenya tidak sesuai.

| Tipe | Isi setelah header 5 byte | Ukuran total |
|---|---|---:|
| 1 ClientHello (M1) | binding identitas 32; client nonce acak 32 | 69 |
| 2 ServerHello (M2) | server nonce acak 32; session ID acak 16; ephemeral ML-KEM public key 800; signature server 666 | 1519 |
| 3 ClientKey (M3) | KEM ciphertext 768; signature client 666; client finished tag 16 | 1455 |
| 4 ServerFinished (M4) | session ID 16; server finished tag 16 | 37 |
| 5 Data | session ID 16; counter uint64 8; length uint16 2; ciphertext slot 160; tag 16 | 207 |

`M2body` tidak mencakup signature. `M3body` hanya berisi header dan KEM ciphertext. `M3signed` mencakup signature client, tanpa finished tag.

1. Client membuat M1 baru. Server memeriksa binding kedua identitas, membuat nonce, session ID, dan keypair ML-KEM baru, lalu menandatangani `M1 || M2body`.
2. Client memverifikasi signature M2 terhadap pin server dan M1 yang masih pending. Client lalu melakukan enkapsulasi ke public key KEM di M2 dan menandatangani `M1 || M2 || M3body`.
3. Kedua pihak menghitung `T = SHA256(M1 || M2 || M3signed)`. Server memverifikasi signature client terhadap pin terlebih dahulu, baru melakukan decapsulation. KEM saja tidak mengautentikasi peer ([NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final)).
4. HKDF dengan salt berupa server nonce menurunkan dua kunci 32 byte: info `T || "c2s"` dan `T || "s2c"` ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)).
5. Client finished adalah tag AEAD atas plaintext kosong, dengan kunci c2s, nonce nol, dan AAD `T || "client-finished"`. Server baru mengaktifkan sesi setelah signature dan tag ini sah, lalu mengirim M4 dengan tag s2c dan AAD `T || "server-finished"`. Client mengaktifkan sesi setelah tag M4 sah.

## Data, nonce, dan replay

Nonce Data adalah `zero[4] || counter_le64`, dengan counter mulai dari 1 di setiap arah. Nonce 0 hanya dipakai untuk finished. AAD terdiri atas header Data 31 byte diikuti T. Plaintext berukuran 1–160 byte dan sisa slot harus nol. Counter tidak pernah wrap, dan counter pengirim tidak dikembalikan meskipun pengiriman gagal ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html)). Penerima menolak session ID asing, counter 0, counter duplikat atau lebih kecil, ukuran atau padding yang tidak kanonis, serta tag yang tidak sah. Counter penerima hanya diperbarui **setelah** AEAD berhasil. Karena QoS 0 bisa kehilangan pesan, counter boleh melompat.

Pesan aplikasi berupa JSON di dalam Data:

| Arah | Contoh |
|---|---|
| Ranjang → Stasiun | `{"t":"tel","bed":"01","seq":17,"ml":432.5,"mlh":120,"tilt":5,"g":1.00,"fall":0,"call":0,"clamp":0,"low":0,"fast":0,"pos":0,"imu":1,"bag":1}` (maks. 152 byte) |
| Stasiun → Ranjang | `{"ack":17}`, `{"cmd":"clamp","on":1,"id":3}`, `{"cmd":"ack","id":4}` |
| Stasiun → Dashboard | telemetri ranjang diteruskan apa adanya (dienkripsi ulang dengan kunci sesi dashboard), `{"t":"st",…}`, `{"t":"cmd",…}` |

Ranjang menerapkan `clamp`/`ack` hanya dari plaintext hasil `Channel::receive`, artinya sudah lolos autentikasi dan pemeriksaan replay. Formatnya pun harus persis cocok. Alarm lokal dan penutupan klem saat aliran berlebih tetap berjalan tanpa jaringan.

## Lifecycle dan pemulihan

- Handshake yang masih pending kedaluwarsa setelah 120 detik. Sesi aktif berumur paling lama 300 detik. Pada detik ke-180, client memulai rekey, atau server mengirim `{"renew_session":true}` di dalam Data terenkripsi setiap ≥5 detik sampai rekey terjadi. Kunci lama tetap berlaku sampai sesi baru terkonfirmasi.
- Client mengirim ulang **byte yang persis sama** setiap 8 detik (`Channel::retry`, tanpa nonce baru). M1 diulang sampai batas 120 detik, karena peer mungkin hanya lambat (tanda tangan FN-DSA ±5,5 detik di Wokwi, atau tab simulator yang tertinggal), dan M1 baru justru akan membuang hasil kerjanya. M3 diulang selama 45 detik; setelah itu client mengirim M1 baru, karena server yang restart sudah kehilangan state pending-nya.
- Server menjawab M1 duplikat dengan M2 yang sama (tanpa kunci baru) dan M3 duplikat dengan M4 yang tersimpan. Dengan cara ini M2/M4 yang hilang bisa dipulihkan. Salinan yang menumpuk di antrean selagi server menandatangani dibuang jika datang < 4 detik setelah jawaban. Client mengabaikan salinan jawaban yang identik.
- Jika client tidak menerima Data selama 30 detik (ESP32) atau 60 detik (dashboard; jam dinding), ia memulai handshake baru. Stasiun mengirim ACK untuk setiap telemetri dan status ke dashboard setiap 2 detik.
- Saat MQTT terputus, semua kunci dihapus. Frame dari generasi koneksi lama dibuang.

## Penjadwalan di ESP32

`pqc_link` memakai satu klien MQTT (PubSubClient) dan satu task worker yang memiliki semua `Channel`, sehingga tanda tangan tidak pernah berjalan di callback jaringan. Antrean input (6 frame) bersifat terbatas: frame yang melebihi kapasitas dibuang, lalu dipulihkan oleh mekanisme retry. Kedua task berjalan di core 0:

| Task | Prioritas | Alasan |
|---|---:|---|
| `pqc-mqtt` | 2 | Tetap melayani MQTT (keepalive, publish) selama tanda tangan berlangsung |
| `pqc-worker` | 1 | Di atas idle. Pada prioritas idle, round-robin dengan IDLE0 membuat satu tanda tangan memakan ±11 detik, bukan ±5,5 detik |
| `loop()` | 1 (core 1) | Sensor, alarm lokal, LCD, dan tombol tidak terganggu kripto |

Selama tanda tangan berlangsung dan selama PubSubClient busy-wait (dibatasi socket timeout 2 detik), core 0 tidak menyisakan waktu untuk IDLE0. Karena itu, task watchdog dikonfigurasi ulang agar tidak memantau task idle.

## Batasan

Randomness ESP32 diambil setelah Wi-Fi aktif. Waktu dan keberhasilan di Wokwi adalah hasil simulator, bukan bukti entropy RNG papan fisik, ketahanan side-channel, atau kecepatan hardware. Implementasi ChaCha20/Poly1305 portabel ini ditulis untuk konstan-waktu, tetapi belum dianalisis side-channel. Kunci demo di proyek Wokwi publik tidak boleh dipakai di luar demo. Kunci dashboard juga sengaja dipublikasikan bersama halaman dashboard, sehingga kerahasiaan data stasiun → dashboard tidak berlaku pada demo ini; sesi ranjang ↔ stasiun tidak terpengaruh.
