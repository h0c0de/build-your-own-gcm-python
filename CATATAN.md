# Catatan — Build 51: AES-GCM

## Konsep inti

- **GHASH bukan hash kriptografis** — ia hash universal
  polinomial: keluaran = evaluasi polinomial blok-blok data di
  titik rahasia H. Keamanannya datang dari H yang rahasia dan
  tag yang menutupi GHASH dengan E_K(J0); mengganti satu bit data
  mengubah tag secara tak terprediksi tanpa H.
- **Urutan bit GCM terbalik dari intuisi big-endian biasa:**
  bit pertama blok adalah koefisien x^0, jadi "geser kanan" pada
  representasi integer adalah "kali x", dan elemen identitasnya
  adalah 1 di bit TERATAS (0x8000...). Hampir semua bug GCM
  pertama tinggal di sini.
- **J0 adalah engsel mode counter:** enkripsi mulai dari
  inc32(J0) supaya E_K(J0) sendiri tidak pernah menjadi aliran
  kunci data — ia dicadangkan untuk menutupi tag. IV non-96-bit
  di-GHASH menjadi J0, itulah satu-satunya peran GHASH kedua.
- **Nonce berulang = bencana ganda:** aliran CTR yang sama
  membocorkan XOR dua plaintext, dan dua tag memberi persamaan
  polinomial yang dapat dipecahkan untuk H — sesudah itu semua
  tag dapat dipalsukan. GCM menghukum pengulangan nonce lebih
  keras daripada mode lain.

## Temuan

- Ekstraksi kasus dari PDF spek dua kolom adalah pelajaran
  tersendiri batch ini: tata letak appendix menyilangkan dua
  kasus per halaman. Rantai bukti yang dipakai: nilai dibaca dari
  teks PDF -> setiap tuple (K, P, A, IV, C, T) diverifikasi
  terhadap PyCryptodome SEBELUM diterima sebagai jangkar; satu
  tuple (kasus 4) tertangkap membawa 4 byte tag menyusup ke C,
  dan kasus 6 terbukti memiliki AAD (varian tanpa AAD gagal di
  tag) — keduanya diputuskan oleh wasit, bukan tebakan.
- Nilai "Y0" pertama yang kuambil untuk kasus 5/6 ternyata nilai
  antara GHASH pembentuk J0 yang dicetak spek SEBELUM Y0; bukti
  koreksinya struktural: nilai hitunganku untuk kasus 6
  (3bab7578...9864) muncul di cetakan sebagai basis deret
  penghitung Y0..Y4 yang naik tepat inc32 (...9864 -> ...9868).
- Tag dihitung atas ciphertext, bukan plaintext (encrypt-then-
  MAC): dekripsi di sini memeriksa tag SEBELUM menghitung satu
  byte pun plain keluar — urutan itu bagian dari keamanan AEAD,
  bukan gaya.

## Di luar lingkup

- AES-192/256 — AES build 20 seri ini hanya 128; kasus resmi
  7–18 (kunci 192/256) tidak dijalankan.
- Tag terpotong (< 128 bit) dan GMAC mandiri.
- Waktu-konstan: perkalian bit-demi-bit di sini memang lambat
  dan bercabang pada bit masukan — murni alat belajar.
