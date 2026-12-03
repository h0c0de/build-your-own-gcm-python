"""Kasus Uji 1-6 AES-128 dari Appendix B makalah GCM
(McGrew & Viega, gcm-revised-spec) — diekstrak dari PDF spek;
setiap tuple diverifikasi silang terhadap PyCryptodome sebelum
diterima (rantai bukti di CATATAN.md)."""

K0 = bytes(16)
K1 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
H_K0 = bytes.fromhex("66e94bd4ef8a2c3b884cfa59ca342b2e")
H_K1 = bytes.fromhex("b83b533708bf535d0aa6e52980d53b78")
P64 = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
P60 = P64[:60]
A20 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
IV_KOSONG = bytes(12)
IV12 = bytes.fromhex("cafebabefacedbaddecaf888")
IV8 = bytes.fromhex("cafebabefacedbad")
IV64 = bytes.fromhex(
    "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
    "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b")

# (K, P, A, IV, C, T)
KASUS = [
    (K0, b"", b"", IV_KOSONG, b"",
     bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a")),
    (K0, bytes(16), b"", IV_KOSONG,
     bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"),
     bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")),
    (K1, P64, b"", IV12,
     bytes.fromhex(
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329"
         "aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d"
         "58e091473f5985"),
     bytes.fromhex("4d5c2af327cd64a62cf35abd2ba6fab4")),
    (K1, P60, A20, IV12,
     bytes.fromhex(
         "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329"
         "aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d"
         "58e091"),
     bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")),
    (K1, P60, A20, IV8,
     bytes.fromhex(
         "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b"
         "6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c2"
         "3f4598"),
     bytes.fromhex("3612d2e79e3b0785561be14aaca2fccb")),
    (K1, P60, A20, IV64,
     bytes.fromhex(
         "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cc"
         "a7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034"
         "c34aee5"),
     bytes.fromhex("619cc5aefffe0bfa462af43c1699d050")),
]

# Nilai antara tercetak (Kasus 2, 3, 5, 6).
GHASH_K2 = bytes.fromhex("f38cbb1ad69223dcc3457ae5b6b0f885")
GHASH_K3 = bytes.fromhex("7f1b32b81b820d02614f8895ac1d4eac")
J0_K5 = bytes.fromhex("c43a83c4c4badec4354ca984db252f7d")
J0_K6 = bytes.fromhex("3bab75780a31c059f83d2a44752f9864")
