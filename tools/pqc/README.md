# Sumber vendor ML-KEM dan FN-DSA

`firmware/lib/mlkem-native` (v2.0.0) dan `firmware/lib/c-fn-dsa` (FN-DSA prospektif, belum FIPS 206 final) adalah salinan upstream yang dikunci per commit. `sources.lock.json` mencatat commit dan SHA-256 setiap berkas, dan lisensi upstream ikut disalin. Build tidak pernah mengambil branch upstream yang bisa berubah.

Untuk memeriksa salinan lokal:

```sh
node tools/pqc/verify_sources.mjs
```

`vendor.mjs` hanya dipakai maintainer untuk mengimpor ulang checkout yang commit-nya sudah tepat di `evidence/local/pqc-sources/<nama>`. Skrip menolak revisi lain.

Primitif simetris (SHA-256, HMAC/HKDF, ChaCha20, Poly1305, AEAD) tidak lagi diambil dari Mbed TLS. Semuanya ditulis portabel di `firmware/lib/pqc-proof/src/pqc_crypto.cpp`, sehingga kode yang sama bisa dikompilasi oleh Wokwi web (core Arduino apa pun), native, dan WebAssembly. Kebenarannya diperiksa oleh `tests/test_crypto_vectors.py` (vektor RFC 8439/FIPS 180 dan perbandingan silang dengan pyca/cryptography).
