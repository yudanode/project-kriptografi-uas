#!/usr/bin/env python3
"""
Secure Data Exchange: Pengiriman Rekapitulasi Suara dari TPS ke Panitia Pemilihan
Mata Kuliah : Kriptografi dan Keamanan Informasi

Tiga jaminan keamanan:
  1. Kerahasiaan  -> AES-256-CBC (kunci AES dibungkus RSA-OAEP / hybrid encryption)
  2. Integritas   -> SHA-256 (hash dari data rekap)
  3. Keaslian dan -> Tanda tangan digital RSA-PSS (hash ditandatangani dengan
     anti-penyangkalan  private key TPS, diverifikasi dengan public key TPS)

Tambahan: nonce + waktu kirim di dalam data (anti replay attack).

Cara pakai:
    pip install cryptography
    python secure_data_exchange.py
"""

import base64
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ---------------------------------------------------------------------------
# Konfigurasi
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(BASE_DIR, "keys")
PAKET_DIR = os.path.join(BASE_DIR, "paket")
NONCE_FILE = os.path.join(BASE_DIR, "nonce_terpakai.json")

ID_REGEX = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


# ---------------------------------------------------------------------------
# Utilitas umum
# ---------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def potong(teks: str, n: int = 56) -> str:
    return teks if len(teks) <= n else teks[:n] + "..."


def garis(char: str = "=", n: int = 68) -> None:
    print(char * n)


def judul(teks: str) -> None:
    print()
    garis()
    print(teks)
    garis()


# ---------------------------------------------------------------------------
# Manajemen kunci RSA
# ---------------------------------------------------------------------------
def path_private(nama: str) -> str:
    return os.path.join(KEY_DIR, f"{nama}_private.pem")


def path_public(nama: str) -> str:
    return os.path.join(KEY_DIR, f"{nama}_public.pem")


def buat_dan_simpan_kunci(nama: str) -> None:
    """Buat pasangan kunci RSA-2048 lalu simpan sebagai file PEM."""
    os.makedirs(KEY_DIR, exist_ok=True)
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(path_private(nama), "wb") as f:
        f.write(
            priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    with open(path_public(nama), "wb") as f:
        f.write(
            priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )


def pastikan_kunci(nama: str) -> bool:
    """Buat kunci kalau belum ada. Return True jika baru dibuat."""
    if os.path.exists(path_private(nama)) and os.path.exists(path_public(nama)):
        return False
    buat_dan_simpan_kunci(nama)
    return True


def kunci_terdaftar(nama: str) -> bool:
    return os.path.exists(path_public(nama))


def muat_private(nama: str):
    with open(path_private(nama), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def muat_public(nama: str):
    with open(path_public(nama), "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ---------------------------------------------------------------------------
# Primitif kriptografi
# ---------------------------------------------------------------------------
def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def aes_enkripsi(plaintext: bytes, kunci: bytes):
    """AES-256-CBC dengan IV acak dan padding PKCS7. Return (iv, ciphertext)."""
    iv = os.urandom(16)
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(kunci), modes.CBC(iv)).encryptor()
    return iv, enc.update(padded) + enc.finalize()


def aes_dekripsi(ciphertext: bytes, kunci: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(kunci), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def tanda_tangan(private_key, digest: bytes) -> bytes:
    """Tanda tangani hash SHA-256 dengan RSA-PSS."""
    return private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))


def verifikasi_tanda_tangan(public_key, signature: bytes, digest: bytes) -> None:
    """Raise InvalidSignature jika tanda tangan tidak cocok."""
    public_key.verify(signature, digest, PSS, utils.Prehashed(hashes.SHA256()))


# ---------------------------------------------------------------------------
# Data rekap
# ---------------------------------------------------------------------------
def rekap_contoh() -> dict:
    return {
        "id_tps": "TPS-001",
        "nama_tps": "TPS 001 Kelurahan Contoh",
        "alamat_tps": "Jl. Merdeka No. 10",
        "kelurahan_desa": "Contoh",
        "jumlah_dpt": 300,
        "suara_sah": 250,
        "suara_tidak_sah": 10,
        "perolehan_kandidat": {"1": 100, "2": 90, "3": 60},
    }


def validasi_rekap(rekap: dict):
    """Return None jika valid, atau string pesan kesalahan."""
    try:
        if not ID_REGEX.match(str(rekap["id_tps"])):
            return "ID TPS hanya boleh huruf, angka, '-' dan '_' (maks 32 karakter)"
        dpt = int(rekap["jumlah_dpt"])
        sah = int(rekap["suara_sah"])
        tidak_sah = int(rekap["suara_tidak_sah"])
        kandidat = {k: int(v) for k, v in rekap["perolehan_kandidat"].items()}
    except (KeyError, TypeError, ValueError, AttributeError):
        return "Format data rekap tidak lengkap atau tidak valid"

    if min([dpt, sah, tidak_sah] + list(kandidat.values())) < 0:
        return "Angka suara tidak boleh negatif"
    if sum(kandidat.values()) != sah:
        return (
            f"Total perolehan kandidat ({sum(kandidat.values())}) "
            f"tidak sama dengan Suara Sah ({sah})"
        )
    if sah + tidak_sah > dpt:
        return f"Suara sah + tidak sah ({sah + tidak_sah}) melebihi Jumlah DPT ({dpt})"
    return None


def tampilkan_rekap(rekap: dict) -> None:
    print(f"    ID TPS           : {rekap['id_tps']}")
    print(f"    Nama TPS         : {rekap['nama_tps']}")
    print(f"    Alamat TPS       : {rekap['alamat_tps']}")
    print(f"    Kelurahan/Desa   : {rekap['kelurahan_desa']}")
    print(f"    Jumlah DPT       : {rekap['jumlah_dpt']}")
    print(f"    Suara Sah        : {rekap['suara_sah']}")
    print(f"    Suara Tidak Sah  : {rekap['suara_tidak_sah']}")
    for k, v in rekap["perolehan_kandidat"].items():
        print(f"    Kandidat {k:<9}: {v}")


def buat_payload(rekap: dict, nonce: str = None) -> bytes:
    """Data yang akan dienkripsi dan ditandatangani (JSON kanonik, UTF-8)."""
    isi = {
        "rekap": rekap,
        "nonce": nonce or secrets.token_hex(8),
        "waktu_kirim": datetime.now().isoformat(timespec="seconds"),
    }
    return json.dumps(isi, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------------------
# Sisi pengirim (TPS)
# ---------------------------------------------------------------------------
def bangun_paket(payload: bytes, id_tps: str, pub_panitia, ttd: bytes, hash_hex: str) -> dict:
    """Enkripsi hybrid: data -> AES-256-CBC, kunci AES -> RSA-OAEP (public key panitia)."""
    kunci_aes = os.urandom(32)
    iv, ciphertext = aes_enkripsi(payload, kunci_aes)
    kunci_terbungkus = pub_panitia.encrypt(kunci_aes, OAEP)
    return {
        "id_tps": id_tps,
        "algoritma": {
            "enkripsi_data": "AES-256-CBC (PKCS7)",
            "enkripsi_kunci": "RSA-2048 OAEP (SHA-256)",
            "hash": "SHA-256",
            "tanda_tangan": "RSA-2048 PSS (SHA-256)",
        },
        "kunci_aes_terenkripsi": b64e(kunci_terbungkus),
        "iv": b64e(iv),
        "data_terenkripsi": b64e(ciphertext),
        "hash_sha256": hash_hex,
        "tanda_tangan": b64e(ttd),
    }


def kirim_rekap(rekap: dict, tampil: bool = True) -> dict:
    """Proses lengkap di sisi TPS: hash -> tanda tangan -> enkripsi -> paket."""
    id_tps = rekap["id_tps"]
    if pastikan_kunci("panitia") and tampil:
        print("  (kunci panitia belum ada, dibuat otomatis)")
    if pastikan_kunci(id_tps) and tampil:
        print(f"  (kunci {id_tps} belum ada, TPS didaftarkan dan kunci dibuat otomatis)")

    priv_tps = muat_private(id_tps)
    pub_panitia = muat_public("panitia")

    payload = buat_payload(rekap)
    digest = sha256(payload)
    ttd = tanda_tangan(priv_tps, digest)
    paket = bangun_paket(payload, id_tps, pub_panitia, ttd, digest.hex())

    if tampil:
        print(f"  [1] Data rekap dijadikan JSON ({len(payload)} byte)")
        print(f"  [2] Hash SHA-256          : {digest.hex()}")
        print(f"  [3] Tanda tangan RSA-PSS  : {potong(paket['tanda_tangan'])}")
        print(f"      (ditandatangani dengan private key {id_tps})")
        print(f"  [4] Data dienkripsi AES-256-CBC, ciphertext: {potong(paket['data_terenkripsi'])}")
        print("  [5] Kunci AES dibungkus RSA-OAEP dengan public key panitia")
    return paket


def simpan_paket(paket: dict) -> str:
    os.makedirs(PAKET_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(PAKET_DIR, f"paket_{paket['id_tps']}_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(paket, f, indent=2)
    return path


# ---------------------------------------------------------------------------
# Sisi penerima (panitia)
# ---------------------------------------------------------------------------
def muat_nonce() -> set:
    if not os.path.exists(NONCE_FILE):
        return set()
    try:
        with open(NONCE_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    except (ValueError, OSError):
        return set()


def simpan_nonce(daftar: set) -> None:
    with open(NONCE_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(daftar), f)


def reset_nonce() -> None:
    if os.path.exists(NONCE_FILE):
        os.remove(NONCE_FILE)


def terima_paket(paket: dict, tampil_data: bool = True):
    """
    Proses verifikasi di sisi panitia. Return (diterima: bool, rekap atau None).
    Urutan: cek TPS -> dekripsi -> cek hash -> cek tanda tangan -> cek isi -> cek replay.
    """

    def ok(teks: str) -> None:
        print(f"  [OK]     {teks}")

    def tolak(teks: str):
        print(f"  [GAGAL]  {teks}")
        print("  >>> HASIL: PAKET DITOLAK")
        return False, None

    # Baca struktur paket
    try:
        id_tps = paket["id_tps"]
        if not isinstance(id_tps, str) or not ID_REGEX.match(id_tps):
            return tolak("ID TPS pada paket tidak valid")
        hash_paket = str(paket["hash_sha256"])
        kunci_terbungkus = b64d(paket["kunci_aes_terenkripsi"])
        iv = b64d(paket["iv"])
        ciphertext = b64d(paket["data_terenkripsi"])
        ttd = b64d(paket["tanda_tangan"])
    except (KeyError, TypeError, ValueError):
        return tolak("Struktur paket rusak atau tidak lengkap")

    # 1. TPS harus terdaftar (punya public key di registry panitia)
    if not kunci_terdaftar(id_tps):
        return tolak(f"{id_tps} tidak terdaftar: public key tidak ditemukan")
    ok(f"{id_tps} terdaftar, public key ditemukan")
    pub_tps = muat_public(id_tps)

    # 2. Buka kunci AES dengan private key panitia
    try:
        kunci_aes = muat_private("panitia").decrypt(kunci_terbungkus, OAEP)
    except ValueError:
        return tolak("Kunci AES tidak dapat dibuka dengan private key panitia")
    ok("Kunci AES berhasil dibuka (RSA-OAEP, private key panitia)")

    # 3. Dekripsi data
    try:
        plaintext = aes_dekripsi(ciphertext, kunci_aes, iv)
    except ValueError:
        return tolak("Dekripsi AES gagal: ciphertext atau IV rusak/dimanipulasi")
    ok("Data berhasil didekripsi (AES-256-CBC)")

    # 4. Integritas: hitung ulang SHA-256 lalu bandingkan dengan hash di paket
    digest = sha256(plaintext)
    if not hmac.compare_digest(digest.hex().encode(), hash_paket.lower().encode()):
        print(f"           hash di paket   : {potong(hash_paket, 64)}")
        print(f"           hash dihitung   : {digest.hex()}")
        return tolak("Hash SHA-256 tidak cocok: data berubah selama pengiriman")
    ok(f"Hash SHA-256 cocok ({potong(digest.hex(), 24)})")

    # 5. Keaslian: verifikasi tanda tangan dengan public key TPS
    try:
        verifikasi_tanda_tangan(pub_tps, ttd, digest)
    except InvalidSignature:
        return tolak(f"Tanda tangan digital TIDAK valid: bukan dari {id_tps} yang berwenang")
    ok(f"Tanda tangan digital valid, terbukti dari {id_tps}")

    # 6. Baca isi data
    try:
        isi = json.loads(plaintext.decode("utf-8"))
        rekap = isi["rekap"]
        nonce = isi["nonce"]
    except (ValueError, KeyError, TypeError):
        return tolak("Isi data tidak dapat dibaca")

    if rekap.get("id_tps") != id_tps:
        return tolak("ID TPS di dalam data tidak sama dengan ID TPS pengirim")
    kesalahan = validasi_rekap(rekap)
    if kesalahan:
        return tolak(f"Data tidak konsisten: {kesalahan}")
    ok("Isi data konsisten (total kandidat = suara sah, suara <= DPT)")

    # 7. Anti replay: nonce hanya boleh dipakai sekali
    terpakai = muat_nonce()
    if nonce in terpakai:
        return tolak("Nonce sudah pernah dipakai: terdeteksi replay (kiriman ulang paket lama)")
    terpakai.add(nonce)
    simpan_nonce(terpakai)
    ok("Nonce baru, bukan replay")

    print("  >>> HASIL: PAKET VALID, REKAP DITERIMA")
    if tampil_data:
        print("  Isi rekapitulasi:")
        tampilkan_rekap(rekap)
    return True, rekap


# ---------------------------------------------------------------------------
# Demo skenario serangan (otomatis)
# ---------------------------------------------------------------------------
def demo() -> None:
    reset_nonce()
    pastikan_kunci("panitia")
    pastikan_kunci("TPS-001")
    pub_panitia = muat_public("panitia")
    hasil = []

    def skenario(no, nama, diharapkan_diterima, paket, keterangan=None):
        judul(f"SKENARIO {no}: {nama}")
        if keterangan:
            print(f"  {keterangan}")
        diterima, _ = terima_paket(paket, tampil_data=(no == 1))
        hasil.append((no, nama, diharapkan_diterima, diterima))

    rekap = rekap_contoh()

    # 1. Normal
    paket_asli = kirim_rekap(rekap, tampil=False)
    skenario(1, "Pengiriman normal", True, paket_asli)

    # 2. Replay paket yang sama
    skenario(
        2, "Replay: paket yang sama dikirim ulang", False, copy.deepcopy(paket_asli),
        "Penyerang menyadap paket sah lalu mengirimkannya lagi.",
    )

    # 3. Ciphertext dimodifikasi
    p3 = kirim_rekap(rekap, tampil=False)
    ct = bytearray(b64d(p3["data_terenkripsi"]))
    ct[0] ^= 0x01
    p3["data_terenkripsi"] = b64e(bytes(ct))
    skenario(
        3, "Ciphertext dimodifikasi di tengah jalan", False, p3,
        "Satu bit pada ciphertext diubah.",
    )

    # 4. Field hash diganti
    p4 = kirim_rekap(rekap, tampil=False)
    p4["hash_sha256"] = sha256(b"hash palsu").hex()
    skenario(
        4, "Nilai hash di paket diganti", False, p4,
        "Penyerang mengganti nilai hash pada paket.",
    )

    # 5. Data diubah + hash baru + tanda tangan lama (inti pentingnya tanda tangan)
    p_sah = kirim_rekap(rekap, tampil=False)
    rekap_palsu = copy.deepcopy(rekap)
    rekap_palsu["perolehan_kandidat"] = {"1": 10, "2": 90, "3": 150}
    payload_palsu = buat_payload(rekap_palsu)
    p5 = bangun_paket(
        payload_palsu, "TPS-001", pub_panitia,
        b64d(p_sah["tanda_tangan"]), sha256(payload_palsu).hex(),
    )
    skenario(
        5, "Suara diubah, hash dihitung ulang, tanda tangan lama dipakai", False, p5,
        "Penyerang punya public key panitia sehingga bisa mengenkripsi data palsu\n"
        "  dan menghitung hash baru, tetapi tidak punya private key TPS-001.",
    )

    # 6. Penyerang menandatangani dengan kunci sendiri, mengaku TPS-001
    kunci_penyerang = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    payload6 = buat_payload(rekap_palsu)
    d6 = sha256(payload6)
    p6 = bangun_paket(payload6, "TPS-001", pub_panitia, tanda_tangan(kunci_penyerang, d6), d6.hex())
    skenario(
        6, "Penyerang mengaku TPS-001 dengan tanda tangan kunci sendiri", False, p6,
        "Hash cocok dan data utuh, tetapi tanda tangan dibuat dengan kunci yang bukan milik TPS-001.",
    )

    # 7. TPS tidak terdaftar
    rekap_x = copy.deepcopy(rekap_palsu)
    rekap_x["id_tps"] = "TPS-999"
    payload7 = buat_payload(rekap_x)
    d7 = sha256(payload7)
    p7 = bangun_paket(payload7, "TPS-999", pub_panitia, tanda_tangan(kunci_penyerang, d7), d7.hex())
    skenario(7, "Pengirim tidak terdaftar (TPS-999)", False, p7)

    # Ringkasan
    judul("RINGKASAN DEMO")
    print(f"  {'No':<3} {'Skenario':<60} {'Hasil':<10} {'Sesuai'}")
    semua_sesuai = True
    for no, nama, harap, aktual in hasil:
        sesuai = harap == aktual
        semua_sesuai &= sesuai
        status = "DITERIMA" if aktual else "DITOLAK"
        print(f"  {no:<3} {potong(nama, 58):<60} {status:<10} {'YA' if sesuai else 'TIDAK'}")
    print()
    print("  Semua skenario berjalan sesuai harapan." if semua_sesuai
          else "  Ada skenario yang tidak sesuai harapan, periksa kode.")
    reset_nonce()


# ---------------------------------------------------------------------------
# Antarmuka terminal
# ---------------------------------------------------------------------------
def input_teks(label: str, default: str) -> str:
    nilai = input(f"  {label} [{default}]: ").strip()
    return nilai or default


def input_angka(label: str, default: int) -> int:
    while True:
        nilai = input(f"  {label} [{default}]: ").strip()
        if not nilai:
            return default
        try:
            angka = int(nilai)
            if angka < 0:
                raise ValueError
            return angka
        except ValueError:
            print("    Masukkan bilangan bulat >= 0.")


def input_rekap() -> dict:
    print("  Tekan Enter untuk memakai nilai contoh dalam tanda [ ].")
    d = rekap_contoh()
    rekap = {
        "id_tps": input_teks("ID TPS", d["id_tps"]),
        "nama_tps": input_teks("Nama TPS", d["nama_tps"]),
        "alamat_tps": input_teks("Alamat TPS", d["alamat_tps"]),
        "kelurahan_desa": input_teks("Kelurahan/Desa", d["kelurahan_desa"]),
        "jumlah_dpt": input_angka("Jumlah DPT", d["jumlah_dpt"]),
        "suara_sah": input_angka("Suara Sah", d["suara_sah"]),
        "suara_tidak_sah": input_angka("Suara Tidak Sah", d["suara_tidak_sah"]),
    }
    n = input_angka("Jumlah kandidat", 3)
    contoh = list(d["perolehan_kandidat"].values())
    kandidat = {}
    for i in range(1, n + 1):
        default = contoh[i - 1] if i <= len(contoh) else 0
        kandidat[str(i)] = input_angka(f"Perolehan suara kandidat {i}", default)
    rekap["perolehan_kandidat"] = kandidat
    return rekap


def menu_kirim() -> None:
    judul("TPS: BUAT REKAP, TANDA TANGANI, ENKRIPSI, KIRIM")
    rekap = input_rekap()
    kesalahan = validasi_rekap(rekap)
    if kesalahan:
        print(f"\n  Data tidak valid: {kesalahan}")
        return
    print()
    paket = kirim_rekap(rekap)
    path = simpan_paket(paket)
    print(f"\n  Paket disimpan di: {path}")


def menu_terima() -> None:
    judul("PANITIA: TERIMA DAN VERIFIKASI PAKET")
    os.makedirs(PAKET_DIR, exist_ok=True)
    daftar = sorted(f for f in os.listdir(PAKET_DIR) if f.endswith(".json"))
    if not daftar:
        print("  Belum ada paket. Jalankan menu 1 (TPS kirim rekap) dulu.")
        return
    for i, nama in enumerate(daftar, 1):
        print(f"  {i}. {nama}")
    pilihan = input("  Pilih nomor paket: ").strip()
    if not pilihan.isdigit() or not (1 <= int(pilihan) <= len(daftar)):
        print("  Pilihan tidak valid.")
        return
    path = os.path.join(PAKET_DIR, daftar[int(pilihan) - 1])
    try:
        with open(path, "r", encoding="utf-8") as f:
            paket = json.load(f)
    except (ValueError, OSError):
        print("  File paket tidak dapat dibaca.")
        return
    print()
    terima_paket(paket)


def menu_simulasi_ubah() -> None:
    """Ubah isi file paket secara manual, lalu verifikasi (untuk demo ke dosen)."""
    judul("SIMULASI: UBAH PAKET LALU VERIFIKASI")
    os.makedirs(PAKET_DIR, exist_ok=True)
    daftar = sorted(f for f in os.listdir(PAKET_DIR) if f.endswith(".json"))
    if not daftar:
        print("  Belum ada paket. Jalankan menu 1 dulu.")
        return
    for i, nama in enumerate(daftar, 1):
        print(f"  {i}. {nama}")
    pilihan = input("  Pilih nomor paket: ").strip()
    if not pilihan.isdigit() or not (1 <= int(pilihan) <= len(daftar)):
        print("  Pilihan tidak valid.")
        return
    with open(os.path.join(PAKET_DIR, daftar[int(pilihan) - 1]), "r", encoding="utf-8") as f:
        paket = json.load(f)
    ct = bytearray(b64d(paket["data_terenkripsi"]))
    ct[0] ^= 0x01
    paket["data_terenkripsi"] = b64e(bytes(ct))
    print("  Satu bit ciphertext diubah (paket asli di disk tidak ikut berubah).\n")
    terima_paket(paket)


def menu_kunci() -> None:
    judul("KUNCI: DAFTARKAN TPS / BUAT ULANG KUNCI")
    print("  Kunci panitia dibuat otomatis jika belum ada.")
    nama = input_teks("ID TPS yang didaftarkan", "TPS-001")
    if not ID_REGEX.match(nama):
        print("  ID hanya boleh huruf, angka, '-' dan '_'.")
        return
    if pastikan_kunci("panitia"):
        print("  Kunci panitia dibuat.")
    if kunci_terdaftar(nama):
        if input(f"  Kunci {nama} sudah ada. Buat ulang? (y/N): ").strip().lower() != "y":
            print("  Dibatalkan.")
            return
    buat_dan_simpan_kunci(nama)
    print(f"  Kunci {nama} dibuat di folder: {KEY_DIR}")


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    while True:
        judul("SECURE DATA EXCHANGE: REKAP SUARA TPS KE PANITIA\n AES-256 | SHA-256 | Tanda Tangan Digital RSA")
        print("  1. TPS   : buat rekap, tanda tangani, enkripsi, kirim")
        print("  2. Panitia: terima dan verifikasi paket")
        print("  3. Simulasi: ubah paket (ciphertext dimanipulasi) lalu verifikasi")
        print("  4. Demo otomatis 7 skenario (normal dan serangan)")
        print("  5. Daftarkan TPS / buat ulang kunci RSA")
        print("  0. Keluar")
        pilih = input("\n  Pilih menu: ").strip()
        if pilih == "1":
            menu_kirim()
        elif pilih == "2":
            menu_terima()
        elif pilih == "3":
            menu_simulasi_ubah()
        elif pilih == "4":
            demo()
        elif pilih == "5":
            menu_kunci()
        elif pilih == "0":
            print("  Selesai.")
            break
        else:
            print("  Menu tidak dikenal.")


if __name__ == "__main__":
    main()