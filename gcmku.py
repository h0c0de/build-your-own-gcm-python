"""AES-128-GCM (NIST SP 800-38D) dari nol — build 51 seri
build-your-own-x, di atas AES-128 build 20 (di-vendor).

GCM = dua mesin yang berbagi satu kunci:
  * GCTR — AES dalam mode counter (inc32 pada 32 bit terbawah)
    untuk kerahasiaan;
  * GHASH — hash universal polinomial di GF(2^128) untuk
    keaslian, dikunci oleh H = E_K(0^128).

Urutan bit GCM adalah jebakan klasiknya: blok diperlakukan
sebagai polinomial dengan bit PERTAMA sebagai koefisien x^0,
dan perkalian memakai polinomial tak tereduksi
x^128 + x^7 + x^2 + x + 1 lewat konstanta R = 11100001 || 0^120
(Algoritma 1 SP 800-38D).

Kode belajar: bukan waktu-konstan, jangan pakai untuk data nyata.
"""

import hmac as _hmac

import aes

__all__ = ["GalatGCM", "kali_gf", "ghash", "hitung_j0",
           "enkripsi", "dekripsi"]

_R = 0xE1 << 120


class GalatGCM(ValueError):
    """Tag tidak cocok atau parameter di luar SP 800-38D."""


def _ke_int(blok):
    return int.from_bytes(blok, "big")


def _ke_blok(n):
    return n.to_bytes(16, "big")


def kali_gf(x, y):
    """Perkalian GF(2^128) SP 800-38D Algoritma 1 (x, y int)."""
    z = 0
    v = y
    for i in range(128):
        if (x >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return z


def ghash(h, data):
    """GHASH_H(data); data harus kelipatan 16 byte. h bytes16."""
    if len(data) % 16:
        raise GalatGCM("masukan GHASH harus kelipatan 16 byte")
    hint = _ke_int(h)
    y = 0
    for i in range(0, len(data), 16):
        y = kali_gf(y ^ _ke_int(data[i:i + 16]), hint)
    return _ke_blok(y)


def _pad16(data):
    sisa = -len(data) % 16
    return data + b"\0" * sisa


def _ghash_aad_c(h, aad, cipher):
    masuk = (_pad16(aad) + _pad16(cipher)
             + (len(aad) * 8).to_bytes(8, "big")
             + (len(cipher) * 8).to_bytes(8, "big"))
    return ghash(h, masuk)


def hitung_j0(h, iv):
    """J0: IV 96-bit -> IV || 0^31 || 1; selain itu GHASH atas
    IV yang diratakan + blok panjang."""
    if len(iv) == 12:
        return iv + b"\0\0\0\1"
    masuk = _pad16(iv) + b"\0" * 8 + (len(iv) * 8).to_bytes(8, "big")
    return ghash(h, masuk)


def _inc32(blok):
    n = _ke_int(blok)
    bawah = (n + 1) & 0xFFFFFFFF
    return _ke_blok((n & ~0xFFFFFFFF) | bawah)


def _gctr(w, icb, data):
    keluar = bytearray()
    cb = icb
    for i in range(0, len(data), 16):
        kunci_alir = aes.enkripsi_blok(cb, w)
        potong = data[i:i + 16]
        keluar.extend(a ^ b for a, b in zip(potong, kunci_alir))
        cb = _inc32(cb)
    return bytes(keluar)


def _siapkan(kunci):
    if len(kunci) != 16:
        raise GalatGCM("build ini AES-128 saja (kunci 16 byte)")
    w = aes.ekspansi_kunci(kunci)
    h = aes.enkripsi_blok(b"\0" * 16, w)
    return w, h


def enkripsi(kunci, iv, plain, aad=b""):
    """-> (cipher, tag16)."""
    if not iv:
        raise GalatGCM("IV tidak boleh kosong")
    w, h = _siapkan(kunci)
    j0 = hitung_j0(h, iv)
    cipher = _gctr(w, _inc32(j0), plain)
    s = _ghash_aad_c(h, aad, cipher)
    tag = _gctr(w, j0, s)
    return cipher, tag


def dekripsi(kunci, iv, cipher, tag, aad=b""):
    """-> plain; GalatGCM bila tag tidak cocok (diperiksa SEBELUM
    plain dihitung keluar)."""
    if len(tag) != 16:
        raise GalatGCM("tag harus 16 byte")
    w, h = _siapkan(kunci)
    j0 = hitung_j0(h, iv)
    s = _ghash_aad_c(h, aad, cipher)
    harapan = _gctr(w, j0, s)
    if not _hmac.compare_digest(harapan, tag):
        raise GalatGCM("tag tidak cocok")
    return _gctr(w, _inc32(j0), cipher)
