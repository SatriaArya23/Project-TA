#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Worker validasi & impor berkas model Dual-IF yang diunggah administrator melalui dashboard.

Dijalankan oleh layanan `nids-model.path` -> `nids-model.service` sebagai pengguna non-root `nids`
(terisolasi di lingkungan /opt/nids-deteksi/venv yang memiliki scikit-learn, joblib & cloudpickle).

Format yang didukung:
  - Serialisasi langsung: .joblib, .pkl, .pickle, .sav, .cpkl, .cloudpickle
  - Berkas terkompresi : .joblib.gz, .pkl.gz, .pickle.gz, .sav.gz, .gz, .bz2, .xz, .lzma
  - Arsip bundel       : .zip, .tar.gz, .tgz (berisi 1 berkas model utama; bebas path-traversal & zip-bomb)

Langkah verifikasi sebelum mendaftarkan model ke katalog bersama:
  1. Cek keamanan nama berkas, ekstensi sah, & ukuran (maks 50 MB; hasil dekompresi maks 200 MB).
  2. Hitung SHA-256 berkas unggahan asli dan cocokkan dengan SHA-256 yang dimasukkan admin (bila diisi).
  3. Ekstrak/dekompresi aman bila perlu, lalu muat paket Dual-IF & tangkap peringatan kompatibilitas scikit-learn.
  4. Validasi struktur dict FlowGuard Dual-IF ('A' = 68 fitur aliran, 'C' = 7 fitur agregasi) & ambang finite.
  5. Jalankan smoke-test inferensi pada 2 aliran uji untuk memastikan model dapat menilai tanpa galat.
  6. Simpan ke katalog sebagai berkas `.joblib` standar lalu hapus berkas sementara.
"""
import argparse
import bz2
import gzip
import hashlib
import hmac
import lzma
import math
import os
import pickle
import posixpath
import re
import stat
import sys
import tarfile
import tempfile
import warnings
import zipfile

import joblib
import sklearn

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nids import audit_bersama                           # noqa: E402
from nids import katalog_model                           # noqa: E402
from nids.agregasi import FITUR_AGREGASI                 # noqa: E402
from nids.aliran import FITUR                            # noqa: E402
from nids.model import ModelDeteksi                      # noqa: E402


_POTONG_IO = 64 * 1024
_SAMPAH_ARSIP = {".ds_store", "thumbs.db"}
_ARSIP_KANDIDAT_OK = set(katalog_model.EKSTENSI_MODEL_RAW + katalog_model.EKSTENSI_MODEL_KOMPRESI)


def _cek_batas_byte(total, batas):
    if total > batas:
        raise ValueError(
            "Decompressed file contents exceed the %d MB safety limit." % (batas // (1024 * 1024))
        )


def _salin_terbatas(sumber_f, path_tujuan, batas_total, sudah_terpakai=0):
    total = sudah_terpakai
    with open(path_tujuan, "wb") as out:
        while True:
            pot = sumber_f.read(_POTONG_IO)
            if not pot:
                break
            total += len(pot)
            _cek_batas_byte(total, batas_total)
            out.write(pot)
    return total


def _nama_entri_arsip_aman(nama):
    norm = (nama or "").replace("\\", "/").strip()
    if not norm or "\x00" in norm or norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        raise ValueError("Archive contains an unsafe path (%s)." % (nama or "")[:80])
    parts = [p for p in posixpath.normpath(norm).split("/") if p not in ("", ".")]
    if ".." in parts:
        raise ValueError("Archive contains unsafe path traversal (%s)." % (nama or "")[:80])
    return parts


def _abaikan_entri_arsip(parts):
    if not parts:
        return True
    if any(p == "__MACOSX" for p in parts):
        return True
    base = parts[-1]
    return base.lower() in _SAMPAH_ARSIP or base.startswith("._")


def _dekompresi_stream(path_src, ext, tmpdir, batas_total):
    if ext.endswith(".gz"):
        opener = gzip.open
    elif ext == ".bz2":
        opener = bz2.open
    elif ext in (".xz", ".lzma"):
        opener = lzma.open
    else:
        raise ValueError("Skema kompresi tidak dikenal: %s" % ext)

    sisa_ext = ext[:-3] if ext.endswith(".gz") and len(ext) > 3 else ""
    dst = os.path.join(tmpdir, "unpacked%s" % (sisa_ext or ".bin"))
    with opener(path_src, "rb") as src_f:
        _salin_terbatas(src_f, dst, batas_total)
    return dst


def _ekstrak_satu_model_dari_zip(path_zip, tmpdir, batas_total):
    kandidat = []
    with zipfile.ZipFile(path_zip, "r") as zf:
        total_klaim = 0
        for info in zf.infolist():
            parts = _nama_entri_arsip_aman(info.filename)
            if info.is_dir() or _abaikan_entri_arsip(parts):
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if stat.S_ISLNK(mode):
                raise ValueError("ZIP archive contains a symlink, which is rejected for security.")
            total_klaim += max(0, info.file_size)
            _cek_batas_byte(total_klaim, batas_total)
            ext_kand = katalog_model.ekstensi_model_sah(parts[-1])
            if ext_kand in _ARSIP_KANDIDAT_OK:
                kandidat.append((info, parts[-1], ext_kand))

        if not kandidat:
            raise ValueError("ZIP archive does not contain a supported model file (.joblib, .pkl, .pickle, .sav, .cpkl).")
        if len(kandidat) > 1:
            nama_list = ", ".join(b for _, b, _ in kandidat[:4])
            raise ValueError("ZIP archive contains multiple model files (%s). Include exactly one primary model file." % nama_list)

        info, _, ext_kand = kandidat[0]
        dst = os.path.join(tmpdir, "from_zip%s" % ext_kand)
        with zf.open(info, "r") as src_f:
            _salin_terbatas(src_f, dst, batas_total)
        return dst, ext_kand


def _ekstrak_satu_model_dari_tar(path_tar, tmpdir, batas_total):
    kandidat = []
    with tarfile.open(path_tar, "r:gz") as tf:
        total_klaim = 0
        for member in tf.getmembers():
            parts = _nama_entri_arsip_aman(member.name)
            if member.issym() or member.islnk():
                raise ValueError("TAR archive contains a symlink/hardlink, which is rejected for security.")
            if member.isdir() or _abaikan_entri_arsip(parts):
                continue
            if not member.isreg():
                raise ValueError("TAR archive contains an unsupported entry type (%s)." % parts[-1])
            total_klaim += max(0, member.size)
            _cek_batas_byte(total_klaim, batas_total)
            ext_kand = katalog_model.ekstensi_model_sah(parts[-1])
            if ext_kand in _ARSIP_KANDIDAT_OK:
                kandidat.append((member, parts[-1], ext_kand))

        if not kandidat:
            raise ValueError("TAR.GZ archive does not contain a supported model file (.joblib, .pkl, .pickle, .sav, .cpkl).")
        if len(kandidat) > 1:
            nama_list = ", ".join(b for _, b, _ in kandidat[:4])
            raise ValueError("TAR.GZ archive contains multiple model files (%s). Include exactly one primary model file." % nama_list)

        member, _, ext_kand = kandidat[0]
        dst = os.path.join(tmpdir, "from_tar%s" % ext_kand)
        src_f = tf.extractfile(member)
        if src_f is None:
            raise ValueError("Failed to read model entry from TAR.GZ archive.")
        with src_f:
            _salin_terbatas(src_f, dst, batas_total)
        return dst, ext_kand


def _deserialisasi_raw(path_raw):
    err_utama = None
    try:
        return joblib.load(path_raw)
    except Exception as e:
        err_utama = e

    # Fallback eksplisit bila berkas merupakan pickle/cloudpickle murni yang tidak ditangani joblib.load
    for loader in (pickle.load,):
        try:
            with open(path_raw, "rb") as f:
                return loader(f)
        except Exception:
            pass
    try:
        import cloudpickle
        with open(path_raw, "rb") as f:
            return cloudpickle.load(f)
    except Exception:
        pass
    raise err_utama


def _muat_paket_model(path_masuk, ext, tmpdir):
    """Ekstrak/dekompresi aman bila perlu lalu muat paket Dual-IF beserta cek versi scikit-learn."""
    batas = katalog_model.MAKS_UKURAN_DEKOMPRESI
    path_muat = path_masuk
    ext_aktif = ext

    if ext_aktif == ".zip":
        path_muat, ext_aktif = _ekstrak_satu_model_dari_zip(path_muat, tmpdir, batas)
    elif ext_aktif in (".tar.gz", ".tgz"):
        path_muat, ext_aktif = _ekstrak_satu_model_dari_tar(path_muat, tmpdir, batas)

    if ext_aktif in katalog_model.EKSTENSI_MODEL_KOMPRESI:
        path_muat = _dekompresi_stream(path_muat, ext_aktif, tmpdir, batas)

    paket = _deserialisasi_raw(path_muat)
    if not isinstance(paket, dict) or "A" not in paket or "C" not in paket:
        if hasattr(paket, "fit") or hasattr(paket, "score_samples") or hasattr(paket, "n_features_in_"):
            n_fitur = getattr(paket, "n_features_in_", "?")
            raise ValueError(
                "Incompatible model schema: uploaded standalone %s (%s features); "
                "FlowGuard requires a Dual-IF network model package (68 flow features + 7 aggregation features)."
                % (type(paket).__name__, n_fitur)
            )
        raise ValueError(
            "Incompatible model schema: file is not a FlowGuard Dual-IF package "
            "(expected submodels 'A' with 68 flow features and 'C' with 7 aggregation features)."
        )
    if not isinstance(paket.get("A"), dict) or not isinstance(paket.get("C"), dict):
        raise ValueError("Incompatible model schema: submodels 'A' and 'C' must contain model, scaler, features, and threshold.")

    versi = paket.get("versi_sklearn")
    if versi and versi != sklearn.__version__:
        warnings.warn(
            "Model dilatih dengan scikit-learn %s, sekarang %s. Latih ulang model di mesin ini "
            "(latih_model.py) agar hasilnya terjamin sama." % (versi, sklearn.__version__)
        )
    return paket, ModelDeteksi(paket)


def _sha256_berkas(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            pot = f.read(1 << 20)
            if not pot:
                break
            h.update(pot)
    return h.hexdigest()


def _aliran_smoke(nilai):
    d = {
        "Waktu Selesai": 1_761_800_000_000_000,
        "_mulai_us": 1_761_799_999_000_000,
        "Flow Duration": 1_000_000,
        "Source IP": "203.0.113.10",
        "Source Port": 40000,
        "Destination IP": "192.0.2.10",
        "Destination Port": 443,
        "Protocol": 6,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 2,
    }
    for k in FITUR:
        d[k] = float(nilai)
    for k in FITUR_AGREGASI:
        d[k] = float(nilai)
    return d


def validasi_dan_impor(folder=katalog_model.DIR_BAWAAN, path_audit=audit_bersama.PATH_BAWAAN):
    """Proses satu tugas pada `impor_antrean.json` (bila ada). Kembalikan status dict atau None."""
    tugas = katalog_model.baca_antrean_impor(folder)
    if not tugas:
        return None

    t_id = tugas.get("id") or katalog_model.versi_baru()
    berkas_nama = tugas.get("berkas_masuk") or ""
    path_masuk = None

    def gagal(pesan):
        st = {
            "id": t_id,
            "status": "gagal",
            "nama": tugas.get("nama") or berkas_nama,
            "oleh": tugas.get("oleh") or "",
            "waktu_utc": katalog_model.sekarang_utc(),
            "pesan": pesan,
        }
        katalog_model.tulis_status_impor(folder, st)
        katalog_model.hapus_antrean_impor(folder)
        audit_bersama.tulis(path_audit, "MODEL_IMPOR_GAGAL", aktor=tugas.get("oleh") or "worker",
                            nama=berkas_nama[:80], kode=400, ket=pesan)
        if path_masuk and os.path.exists(path_masuk):
            try:
                os.unlink(path_masuk)
            except OSError:
                pass
        return st

    try:
        nama_aman = katalog_model.nama_berkas_aman(berkas_nama)
        path_masuk = os.path.join(katalog_model.dir_masuk(folder), nama_aman)
    except ValueError as e:
        return gagal(str(e))

    katalog_model.tulis_status_impor(folder, {
        "id": t_id,
        "status": "memproses",
        "nama": tugas.get("nama") or nama_aman,
        "oleh": tugas.get("oleh") or "",
        "waktu_utc": katalog_model.sekarang_utc(),
        "pesan": "Validating model schema and running inference smoke-test…",
    })

    if not os.path.isfile(path_masuk):
        return gagal("Uploaded model file was not found in the import queue.")
    ext = katalog_model.ekstensi_model_sah(nama_aman)
    if not ext:
        return gagal("Unsupported model format. Allowed: %s." % katalog_model.LABEL_FORMAT_MODEL)
    ukuran = os.path.getsize(path_masuk)
    if ukuran <= 0 or ukuran > katalog_model.MAKS_UKURAN_MODEL:
        return gagal("Invalid file size (maximum %d MB)." % (katalog_model.MAKS_UKURAN_MODEL // (1024 * 1024)))

    sha_aktual = _sha256_berkas(path_masuk)
    sha_harap = (tugas.get("sha_diharapkan") or "").strip().lower()
    if sha_harap and not hmac.compare_digest(sha_aktual, sha_harap):
        return gagal("SHA-256 checksum mismatch (expected %s…, got %s…)." % (sha_harap[:12], sha_aktual[:12]))

    peringatan = []
    with tempfile.TemporaryDirectory(prefix="flowguard-impor-") as tmpdir:
        try:
            with warnings.catch_warnings(record=True) as wlog:
                warnings.simplefilter("always")
                paket, model = _muat_paket_model(path_masuk, ext, tmpdir)
                for w in wlog:
                    peringatan.append(str(w.message))
        except ValueError as e:
            return gagal(str(e))
        except Exception as e:
            return gagal("Failed to load model file (%s): %s" % (ext, e))

        # Validasi struktur fitur & ambang
        if list(model.A.fitur) != list(FITUR):
            return gagal("IF-Flow feature list mismatch (%d features; expected 68 standard flow features)." % len(model.A.fitur))
        if list(model.C.fitur) != list(FITUR_AGREGASI):
            return gagal("IF-Agg feature list mismatch (%d features; expected 7 aggregation features)." % len(model.C.fitur))
        if not (math.isfinite(model.A.ambang) and math.isfinite(model.C.ambang)):
            return gagal("Model threshold score is invalid (NaN/Inf).")

        # Smoke-test inferensi nyata
        try:
            hasil = model.nilai([_aliran_smoke(1.0), _aliran_smoke(500.0)])
            if len(hasil) != 2:
                return gagal("Inference smoke-test returned an unexpected result count.")
            for sa, sc, oleh in hasil:
                if not (math.isfinite(sa) and math.isfinite(sc)) or oleh not in ("", "A", "C", "A+C"):
                    return gagal("Inference smoke-test produced invalid scores or flags.")
        except Exception as e:
            return gagal("Inference smoke-test failed on server scikit-learn: %s" % e)

        # Pastikan versi unik di katalog bila sama dengan versi lama
        ringkas = model.ringkas()
        kat_lama = katalog_model.baca(folder)
        if katalog_model.cari(kat_lama, ringkas.get("versi")) is not None:
            ringkas["versi"] = katalog_model.versi_baru()
        ringkas["sha256"] = sha_aktual
        ringkas["format_unggah"] = ext.lstrip(".")
        ringkas["alasan"] = tugas.get("alasan") or "diunggah lewat dashboard"
        if peringatan:
            ringkas["peringatan_impor"] = peringatan[:3]

        # Normalisasikan non-.joblib (mis. .pkl, .pickle, .sav, .gz, .zip, .tar.gz) ke .joblib standar
        sumber_katalog = path_masuk
        if ext != ".joblib":
            sumber_katalog = os.path.join(tmpdir, "normalized.joblib")
            joblib.dump(paket, sumber_katalog, compress=3)

        nama_profil = tugas.get("nama") or ringkas.get("nama") or katalog_model.NAMA_MODEL_BAWAAN
        entri = katalog_model.daftar_dari_file(
            folder, sumber_katalog, ringkas, nama=nama_profil,
            versi_label=tugas.get("versi_label") or "",
            oleh=tugas.get("oleh") or "admin", aktifkan=bool(tugas.get("aktifkan")),
        )

    try:
        os.unlink(path_masuk)
    except OSError:
        pass
    katalog_model.hapus_antrean_impor(folder)

    pesan_ok = "Model %s (%s) passed validation and was added to the catalog%s." % (
        entri["nama"], entri["versi"], " and activated immediately" if tugas.get("aktifkan") else ""
    )
    st = {
        "id": t_id,
        "status": "berhasil",
        "versi": entri["versi"],
        "nama": entri["nama"],
        "sha256": sha_aktual,
        "peringatan": peringatan[:3],
        "oleh": tugas.get("oleh") or "",
        "waktu_utc": katalog_model.sekarang_utc(),
        "pesan": pesan_ok,
    }
    katalog_model.tulis_status_impor(folder, st)
    audit_bersama.tulis(path_audit, "MODEL_IMPOR_OK", aktor=tugas.get("oleh") or "worker",
                        nama=entri.get("berkas"), sha=sha_aktual, kode=200, ket=pesan_ok)
    return st


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--folder", default=katalog_model.DIR_BAWAAN)
    ap.add_argument("--audit-eksternal", default=audit_bersama.PATH_BAWAAN)
    a = ap.parse_args()
    st = validasi_dan_impor(a.folder, path_audit=a.audit_eksternal)
    if st:
        print("[%s] %s" % (st["status"], st["pesan"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
