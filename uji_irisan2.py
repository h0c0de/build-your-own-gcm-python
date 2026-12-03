"""Irisan 2: enam Kasus Uji resmi makalah GCM byte-exact,
enkripsi dan dekripsi."""
import gcmku
from uji_bersama import KASUS

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


for i, (k, p, a, iv, c_exp, t_exp) in enumerate(KASUS, 1):
    c, t = gcmku.enkripsi(k, iv, p, a)
    cek(c == c_exp, f"kasus {i}: ciphertext byte-exact")
    cek(t == t_exp, f"kasus {i}: tag byte-exact")
    cek(gcmku.dekripsi(k, iv, c, t, a) == p,
        f"kasus {i}: dekripsi kembali ke plain")

print(f"IRISAN 2 LULUS: {lulus} cek")
