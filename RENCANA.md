# Rencana — Build 51: AES-GCM (SP 800-38D)

Seri build-your-own-x, build ke-51. Panduan = SP 800-38D dan
makalah GCM McGrew & Viega (kasus uji Appendix B). Di atas AES-128
build 20 (di-vendor): mode kontrasepsi GCTR dengan inc32, GHASH
di GF(2^128) dengan urutan bit refleksi GCM, J0 untuk IV 96-bit
maupun IV sembarang (lewat GHASH), tag 128-bit penuh.

## Irisan

1. **Medan & GHASH** — perkalian GF(2^128) Algoritma 1, GHASH;
   jangkar H dan nilai GHASH kasus resmi + J0 non-96-bit.
2. **Enam kasus resmi** — Kasus Uji 1–6 makalah GCM (AES-128)
   byte-exact enkripsi dan dekripsi.
3. **Diferensial wasit** — kasus acak vs PyCryptodome (IV
   bermacam panjang, AAD, panjang ganjil) + penolakan ubahan
   pada C/A/T.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 35 cek (12+18+5), semua lulus
