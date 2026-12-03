"""Irisan 3: diferensial vs PyCryptodome (wasit) untuk kasus
acak — IV bermacam panjang, AAD, panjang ganjil — dan penolakan
ubahan satu bit pada C, A, dan T. Dijalankan dengan python venv
wasit (pycryptodome)."""
import random

from Crypto.Cipher import AES

import gcmku

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


acak = random.Random(0x6_51)
kasus = 0
for putaran in range(40):
    kunci = bytes(acak.getrandbits(8) for _ in range(16))
    iv = bytes(acak.getrandbits(8)
               for _ in range(acak.choice([8, 12, 12, 12, 16, 60])))
    plain = bytes(acak.getrandbits(8)
                  for _ in range(acak.choice(
                      [0, 1, 15, 16, 17, 60, 100, 255])))
    aad = bytes(acak.getrandbits(8)
                for _ in range(acak.choice([0, 1, 20, 33])))
    cku, tku = gcmku.enkripsi(kunci, iv, plain, aad)
    wasit = AES.new(kunci, AES.MODE_GCM, nonce=iv)
    if aad:
        wasit.update(aad)
    c_w, t_w = wasit.encrypt_and_digest(plain)
    assert (cku, tku) == (c_w, t_w), f"kasus acak {putaran}"
    kasus += 1
    # arah sebaliknya: wasit membuka punyaku dan sebaliknya
    buka = AES.new(kunci, AES.MODE_GCM, nonce=iv)
    if aad:
        buka.update(aad)
    assert buka.decrypt_and_verify(cku, tku) == plain
    assert gcmku.dekripsi(kunci, iv, c_w, t_w, aad) == plain
cek(True, f"{kasus} kasus acak identik PyCryptodome dua arah")

# Ubaran satu bit selalu ditolak.
kunci, iv = bytes(range(16)), bytes(range(12))
plain, aad = b"pesan rahasia negara", b"konteks"
c, t = gcmku.enkripsi(kunci, iv, plain, aad)
for nama, cc, tt, aa in (
        ("ciphertext", bytes([c[0] ^ 1]) + c[1:], t, aad),
        ("tag", c, bytes([t[0] ^ 1]) + t[1:], aad),
        ("aad", c, t, b"konteks!")):
    try:
        gcmku.dekripsi(kunci, iv, cc, tt, aa)
        cek(False, f"ubahan {nama} harus ditolak")
    except gcmku.GalatGCM:
        cek(True, f"ubahan satu bit pada {nama} ditolak")
try:
    gcmku.enkripsi(bytes(24), iv, plain)
    cek(False, "kunci 24 byte harus ditolak build ini")
except gcmku.GalatGCM:
    cek(True, "kunci non-128 ditolak (lingkup AES-128)")

print(f"IRISAN 3 LULUS: {lulus} cek")
