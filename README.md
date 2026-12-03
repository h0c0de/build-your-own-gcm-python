# Build Your Own AES-GCM (SP 800-38D)

AES-128-GCM dari nol dengan Python — mode AEAD di balik TLS 1.3,
IPsec, dan WPA3 — di atas AES-128 build 20 seri ini: GCTR dengan
inc32, GHASH polinomial di GF(2^128) dengan urutan bit refleksi
GCM, dan pembentukan J0 untuk IV 96-bit maupun sembarang.

Bagian dari seri *build-your-own-x* (build ke-51).

## Isi

- `gcmku.py` — implementasinya: `kali_gf`, `ghash`, `hitung_j0`,
  `enkripsi`, `dekripsi`.
- `aes.py`, `galois.py` — AES-128 warisan build 20, di-vendor.
- `uji_bersama.py` — enam Kasus Uji resmi makalah GCM.
- `uji_irisan1.py` — medan, GHASH, dan J0 vs nilai antara spek.
- `uji_irisan2.py` — enam kasus resmi byte-exact dua arah.
- `uji_irisan3.py` — diferensial PyCryptodome + penolakan ubahan.
- `CATATAN.md` — konsep inti dan temuan.
- `RENCANA.md` — rencana irisan dan pagar selesai.

## Bukti

- **35 cek, semua lulus** — termasuk keenam Kasus Uji AES-128
  makalah GCM (McGrew & Viega) byte-exact, nilai antara H/GHASH/J0
  yang cocok dengan cetakan spek, dan 40 kasus acak identik
  dengan PyCryptodome di kedua arah.

## Menjalankan uji

```
python3 uji_irisan1.py
python3 uji_irisan2.py
# irisan 3 butuh pycryptodome:
<python-dengan-pycryptodome> uji_irisan3.py
```

Kode belajar — bukan waktu-konstan dan hanya AES-128. Jangan
memakai untuk data nyata; memakai nonce yang sama dua kali pada
satu kunci membocorkan kunci autentikasi GCM.
