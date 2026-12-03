"""Irisan 1: perkalian GF(2^128), GHASH, dan J0 — jangkar dari
nilai antara tercetak makalah GCM."""
import aes
import gcmku
from gcmku import ghash, hitung_j0, kali_gf
from uji_bersama import (GHASH_K2, GHASH_K3, H_K0, H_K1, IV8, IV12,
                         IV64, J0_K5, J0_K6, K0, K1)

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# H = E_K(0^128) untuk kedua kunci kasus.
for kunci, h_exp in ((K0, H_K0), (K1, H_K1)):
    w = aes.ekspansi_kunci(kunci)
    cek(aes.enkripsi_blok(bytes(16), w) == h_exp,
        f"H cocok untuk kunci {kunci.hex()[:8]}...")

# Sifat medan: identitas dan nol.
x = 0x1234567890ABCDEF1234567890ABCDEF
satu = 1 << 127          # elemen identitas dalam urutan bit GCM
cek(kali_gf(x, satu) == x and kali_gf(satu, x) == x,
    "identitas perkalian = bit pertama (x^0)")
cek(kali_gf(x, 0) == 0, "kali nol = nol")
a, b, c = (0xF1234567890ABCDEF1234567890ABCDE,
           0x0FEDCBA0987654321FEDCBA098765432,
           0x55AA55AA55AA55AA55AA55AA55AA55AA)
cek(kali_gf(a, b) == kali_gf(b, a), "komutatif")
cek(kali_gf(kali_gf(a, b), c) == kali_gf(a, kali_gf(b, c)),
    "asosiatif")
cek(kali_gf(a, b ^ c) == kali_gf(a, b) ^ kali_gf(a, c),
    "distributif atas XOR")

# GHASH kasus 2: A kosong, C satu blok nol terenkripsi.
c2 = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
masuk = c2 + (0).to_bytes(8, "big") + (128).to_bytes(8, "big")
cek(ghash(H_K0, masuk) == GHASH_K2, "GHASH kasus 2 cocok")

# GHASH kasus 3: C 64 byte, len(A)=0, len(C)=512 bit.
c3 = bytes.fromhex(
    "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
masuk3 = c3 + (0).to_bytes(8, "big") + (512).to_bytes(8, "big")
cek(ghash(H_K1, masuk3) == GHASH_K3, "GHASH kasus 3 cocok")

# J0: 96-bit langsung; 8-byte dan 64-byte IV lewat GHASH.
cek(hitung_j0(H_K1, IV12) == IV12 + b"\0\0\0\1", "J0 IV 96-bit")
cek(hitung_j0(H_K1, IV8) == J0_K5, "J0 kasus 5 (IV 8 byte)")
cek(hitung_j0(H_K1, IV64) == J0_K6, "J0 kasus 6 (IV 64 byte)")

print(f"IRISAN 1 LULUS: {lulus} cek")
