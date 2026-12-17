# -*- coding: utf-8 -*-
"""
Katalog & pengendali model deteksi bersama (Model Registry + Hot-Reload).

* Disimpan di folder bersama (/var/lib/nids-bersama/model/):
    katalog.json         daftar versi model, label profil, ambang/contamination, dan mode aktif
    <berkas>.joblib      berkas hutan Isolation Forest + scaler terstandarisasi (dibagi versi turunan ambang)
* Dashboard web (user `tanids`) dapat:
    - mengubah mode deteksi aktif: Dual-IF ('A+C'), IF-Flow saja ('A'), atau IF-Agg saja ('C');
    - membuat versi turunan dengan ambang/contamination baru (dihitung dari `kuantil` dalam katalog.json);
    - mengaktifkan / rollback ke versi model mana pun di katalog;
    - memberi label profil (mis. "Baseline Normal", "Profil Hari Ramai") dan menghapus versi non-aktif;
    - mengunggah paket model scikit-learn Dual-IF dalam format `.joblib`, `.pkl`, `.pickle`, `.sav`, `.cpkl`,
      `.cloudpickle`, `.gz`/`.bz2`/`.xz`/`.lzma`, atau arsip `.zip`/`.tar.gz`/`.tgz`.
* Modul deteksi (`nids-deteksi`, user `nids`) memantau `mtime` katalog.json setiap beberapa detik dan
  menerapkan perubahan secara *hot-reload* tanpa perlu restart dan tanpa kehilangan paket.

Hanya memakai pustaka standar + `nids.umpan_balik` (tanpa numpy/joblib/scikit-learn),
sehingga aman diimpor oleh dashboard Flask maupun modul deteksi.
"""
import contextlib
import json
import os
import re
import shutil
import tempfile
import time
from datetime import datetime, timezone

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows (unit test lokal)
    fcntl = None

from .umpan_balik import BATAS_CONTAMINATION, ambang_dari_kontaminasi, kontaminasi_dari_skor

DIR_BAWAAN = "/var/lib/nids-bersama/model"
KATALOG_NAMA = "katalog.json"
ANTREAN_IMPOR_NAMA = "impor_antrean.json"
STATUS_IMPOR_NAMA = "impor_status.json"
MASUK_DIR_NAMA = "masuk"
MAKS_UKURAN_MODEL = 50 * 1024 * 1024     # 50 MB unggahan mentah
MAKS_UKURAN_DEKOMPRESI = 200 * 1024 * 1024   # 200 MB batas ekstraksi arsip/kompresi (anti zip-bomb)
EKSTENSI_MODEL_RAW = (".joblib", ".pkl", ".pickle", ".sav", ".cpkl", ".cloudpickle")
EKSTENSI_MODEL_KOMPRESI = (".joblib.gz", ".pkl.gz", ".pickle.gz", ".sav.gz", ".gz", ".bz2", ".xz", ".lzma")
EKSTENSI_MODEL_ARSIP = (".zip", ".tar.gz", ".tgz")
EKSTENSI_MODEL_VALID = EKSTENSI_MODEL_RAW + EKSTENSI_MODEL_KOMPRESI + EKSTENSI_MODEL_ARSIP
_EKSTENSI_URUT = tuple(sorted(EKSTENSI_MODEL_VALID, key=len, reverse=True))
LABEL_FORMAT_MODEL = ", ".join(EKSTENSI_MODEL_VALID)

MODE_OPSI = [
    ("A+C", "Dual-IF (IF-Flow + IF-Agg)", "68 fitur aliran + 7 fitur agregasi"),
    ("A", "IF-Flow saja", "68 fitur per aliran"),
    ("C", "IF-Agg saja", "7 fitur agregasi (300 dtk)"),
]
MODE_VALID = tuple(k for k, _, _ in MODE_OPSI)
MODE_LABEL = {"A+C": "Dual-IF", "A": "IF-Flow saja", "C": "IF-Agg saja"}

BATAS_CONTAMINATION_MIN = {"A": 0.0001, "C": 0.0005}
BATAS_CONTAMINATION_MAKS = dict(BATAS_CONTAMINATION)     # A <= 0.01 (1%), C <= 0.05 (5%)
NAMA_MODEL_BAWAAN = "FlowGuard Dual-IF"
_NAMA_AMAN = re.compile(r"^[A-Za-z0-9._-]+$")
_VERSI_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,23}$")
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)$", re.IGNORECASE)
_ID_MENTAH_RE = re.compile(r"^m\d{8}-\d{6}(?:-\d+)?$")


def sekarang_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ekstensi_model_sah(nama):
    """Kembalikan ekstensi model yang didukung (huruf kecil, pencocokan terpanjang dulu) atau None."""
    rendah = os.path.basename((nama or "").strip()).lower()
    if not rendah:
        return None
    for ext in _EKSTENSI_URUT:
        if rendah.endswith(ext) and len(rendah) > len(ext):
            return ext
    return None


def versi_baru():
    return datetime.now(timezone.utc).strftime("m%Y%m%d-%H%M%S-%f")[:-3]


def normalisasi_versi_label(teks):
    """Validasi & rapikan label versi semantik (mis. '2.0' -> 'v2.0', 'v1.1' -> 'v1.1')."""
    t = (teks or "").strip()[:24]
    if not t:
        return ""
    if not _VERSI_LABEL_RE.match(t):
        raise ValueError("Invalid version format. Use letters, digits, dots, or hyphens (e.g. v1.0, v2.1).")
    if t[0].isdigit():
        t = "v" + t
    return t


def _parse_semver(label):
    m = _SEMVER_RE.match((label or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def _nama_bersih(nama, versi=""):
    n = (nama or "").strip()[:80]
    if not n or n == versi or _ID_MENTAH_RE.match(n) or n.lower() == "asuna dual-if":
        return NAMA_MODEL_BAWAAN
    return n


def _naik_versi_minor(versi_label):
    """Naikkan versi minor pada evolusi in-place model yang sama (v1.0 -> v1.1, v2.3 -> v2.4)."""
    p = _parse_semver(versi_label)
    if p is not None:
        return "v%d.%d" % (p[0], p[1] + 1)
    t = (versi_label or "").strip()
    m = re.match(r"^(.*?)(\d+)$", t)
    if m:
        return "%s%d" % (m.group(1), int(m.group(2)) + 1)
    return "v1.1"


def _catat_evolusi(entri, dari, ke, jenis, ringkas, oleh="", ub_id=None):
    """Tambahkan catatan jejak evolusi (upgrade in-place) pada model."""
    log = list(entri.get("riwayat_evolusi") or [])
    item = {
        "dari": dari or "v1.0",
        "ke": ke,
        "jenis": jenis,
        "ringkas": (ringkas or "").strip()[:200],
        "oleh": (oleh or "").strip()[:64],
        "waktu_utc": sekarang_utc(),
    }
    if ub_id is not None:
        item["ub_id"] = ub_id
    log.insert(0, item)
    entri["riwayat_evolusi"] = log[:100]


def _versi_label_berikut(model_list, induk_entri=None):
    """Hitung versi semantik berikutnya: vX.0 untuk model baru, vX.(Y+1) untuk turunan/adaptasi."""
    parsed = [_parse_semver(m.get("versi_label")) for m in (model_list or [])]
    parsed = [p for p in parsed if p is not None]
    if induk_entri is not None:
        p_ind = _parse_semver(induk_entri.get("versi_label"))
        maj = p_ind[0] if p_ind else (max((x[0] for x in parsed), default=1))
        min_maks = max((x[1] for x in parsed if x[0] == maj), default=(p_ind[1] if p_ind else 0))
        return "v%d.%d" % (maj, min_maks + 1)
    maj_maks = max((x[0] for x in parsed), default=0)
    return "v%d.0" % (maj_maks + 1)


def _lengkapi_label_tampil(model_list):
    """Lengkapi `versi_label` (v1.0, v1.1, v2.0, ...) dan `nama` manusiawi untuk model lama tanpa memutus ID internal."""
    if not model_list:
        return
    # Iterasi dari tertua -> terbaru agar penomoran deterministik
    by_id = {}
    hutan_major = {}
    major_terakhir = 0
    minor_per_major = {}
    for m in reversed(model_list):
        v = m.get("versi", "")
        m["nama"] = _nama_bersih(m.get("nama"), v)
        vl = (m.get("versi_label") or "").strip()
        if vl:
            p = _parse_semver(vl)
            if p:
                major_terakhir = max(major_terakhir, p[0])
                minor_per_major[p[0]] = max(minor_per_major.get(p[0], 0), p[1])
                hutan_major.setdefault(m.get("hutan") or v, p[0])
        else:
            induk = by_id.get(m.get("induk"))
            hutan = m.get("hutan") or v
            if induk is not None:
                p_ind = _parse_semver(induk.get("versi_label"))
                maj = p_ind[0] if p_ind else hutan_major.get(hutan, max(1, major_terakhir))
                mn = minor_per_major.get(maj, 0) + 1
                minor_per_major[maj] = mn
                m["versi_label"] = "v%d.%d" % (maj, mn)
            elif hutan in hutan_major:
                maj = hutan_major[hutan]
                mn = minor_per_major.get(maj, 0) + 1
                minor_per_major[maj] = mn
                m["versi_label"] = "v%d.%d" % (maj, mn)
            else:
                major_terakhir += 1
                hutan_major[hutan] = major_terakhir
                minor_per_major[major_terakhir] = 0
                m["versi_label"] = "v%d.0" % major_terakhir
        by_id[v] = m


def path_katalog(folder=DIR_BAWAAN):
    return os.path.join(folder, KATALOG_NAMA)


def path_antrean_impor(folder=DIR_BAWAAN):
    return os.path.join(folder, ANTREAN_IMPOR_NAMA)


def path_status_impor(folder=DIR_BAWAAN):
    return os.path.join(folder, STATUS_IMPOR_NAMA)


def dir_masuk(folder=DIR_BAWAAN):
    return os.path.join(folder, MASUK_DIR_NAMA)


def _simpan_json(folder, path_tujuan, data, prefix=".tmp-"):
    os.makedirs(folder, exist_ok=True)
    fd, sementara = tempfile.mkstemp(prefix=prefix, dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        try:
            os.chmod(sementara, 0o660)
        except OSError:
            pass
        os.replace(sementara, path_tujuan)
    except BaseException:
        if os.path.exists(sementara):
            os.unlink(sementara)
        raise


def baca_status_impor(folder=DIR_BAWAAN):
    try:
        with open(path_status_impor(folder), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (FileNotFoundError, ValueError, OSError):
        return None


def tulis_status_impor(folder, status):
    with _kunci(folder):
        _simpan_json(folder, path_status_impor(folder), status, prefix=".impstat-")


def hapus_status_impor(folder=DIR_BAWAAN):
    with _kunci(folder):
        p = path_status_impor(folder)
        try:
            os.unlink(p)
            return True
        except FileNotFoundError:
            return False


def baca_antrean_impor(folder=DIR_BAWAAN):
    try:
        with open(path_antrean_impor(folder), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (FileNotFoundError, ValueError, OSError):
        return None


def hapus_antrean_impor(folder=DIR_BAWAAN):
    p = path_antrean_impor(folder)
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass


def antre_impor(folder, nama_berkas_masuk, sha256, nama="", alasan="", oleh="",
                sha_diharapkan="", aktifkan=False, versi_label=""):
    """Daftarkan tugas validasi & impor berkas model yang baru diunggah oleh admin."""
    nama_berkas_masuk = nama_berkas_aman(nama_berkas_masuk)
    sha_harap = (sha_diharapkan or "").strip().lower()
    if sha_harap and not re.match(r"^[0-9a-f]{64}$", sha_harap):
        raise ValueError("Format SHA-256 tidak valid (harus 64 karakter heksadesimal).")
    vl = normalisasi_versi_label(versi_label) if versi_label else ""
    tugas = {
        "id": versi_baru(),
        "berkas_masuk": nama_berkas_masuk,
        "sha256": (sha256 or "").strip().lower(),
        "sha_diharapkan": sha_harap,
        "nama": (nama or "").strip()[:80],
        "versi_label": vl,
        "alasan": (alasan or "").strip()[:200] or "diunggah lewat dashboard",
        "oleh": oleh,
        "aktifkan": bool(aktifkan),
        "diminta_utc": sekarang_utc(),
    }
    status = {
        "id": tugas["id"],
        "status": "menunggu",
        "nama": tugas["nama"] or nama_berkas_masuk,
        "sha256": tugas["sha256"],
        "oleh": oleh,
        "waktu_utc": tugas["diminta_utc"],
        "pesan": "Queued for automatic validation by nids-model…",
    }
    with _kunci(folder):
        _simpan_json(folder, path_status_impor(folder), status, prefix=".impstat-")
        _simpan_json(folder, path_antrean_impor(folder), tugas, prefix=".impant-")
    return tugas


def _katalog_kosong():
    return {"aktif": None, "mode": "A+C", "revisi": 0, "diperbarui_utc": None, "diperbarui_oleh": "", "model": []}


@contextlib.contextmanager
def _kunci(folder):
    if fcntl is None:
        yield
        return
    os.makedirs(folder, exist_ok=True)
    lock_path = os.path.join(folder, ".katalog.lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o660)
    try:
        try:
            os.fchmod(fd, 0o660)
        except OSError:
            pass
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _baca_tanpa_kunci(folder):
    p = path_katalog(folder)
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return _katalog_kosong()
    if not isinstance(data, dict):
        return _katalog_kosong()
    hasil = _katalog_kosong()
    hasil.update(data)
    if hasil.get("mode") not in MODE_VALID:
        hasil["mode"] = "A+C"
    hasil["model"] = [m for m in (hasil.get("model") or []) if isinstance(m, dict) and m.get("versi")]
    _lengkapi_label_tampil(hasil["model"])
    hasil["revisi"] = int(hasil.get("revisi") or 0)
    return hasil


def _simpan_tanpa_kunci(folder, data):
    os.makedirs(folder, exist_ok=True)
    p = path_katalog(folder)
    fd, sementara = tempfile.mkstemp(prefix=".katalog-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, ensure_ascii=False)
        try:
            os.chmod(sementara, 0o660)
        except OSError:
            pass
        os.replace(sementara, p)
    except BaseException:
        if os.path.exists(sementara):
            os.unlink(sementara)
        raise


def baca(folder=DIR_BAWAAN):
    with _kunci(folder):
        return _baca_tanpa_kunci(folder)


def cari(data, versi):
    for m in data.get("model", []):
        if m.get("versi") == versi:
            return m
    return None


def nama_berkas_aman(nama):
    if not nama or "/" in nama or "\\" in nama or ".." in nama or not _NAMA_AMAN.match(nama):
        raise ValueError("Nama berkas model tidak valid.")
    return nama


def path_berkas_model(folder, entri):
    berkas = nama_berkas_aman(entri.get("berkas", ""))
    return os.path.join(folder, berkas)


def _salin_joblib(sumber, tujuan):
    folder = os.path.dirname(os.path.abspath(tujuan))
    os.makedirs(folder, exist_ok=True)
    fd, sementara = tempfile.mkstemp(prefix=".model-", dir=folder)
    os.close(fd)
    try:
        shutil.copy2(sumber, sementara)
        try:
            os.chmod(sementara, 0o640)
        except OSError:
            pass
        os.replace(sementara, tujuan)
    except BaseException:
        if os.path.exists(sementara):
            os.unlink(sementara)
        raise


def _entri_dari_ringkas(ringkas, berkas, nama=None, oleh="sistem"):
    entri = json.loads(json.dumps(ringkas, default=str))
    versi = entri.get("versi") or versi_baru()
    entri["versi"] = versi
    entri["berkas"] = berkas
    entri["nama"] = (nama or entri.get("nama") or "").strip()[:80]
    entri["dibuat_utc"] = entri.get("dilatih_utc") or sekarang_utc()
    entri["oleh"] = entri.get("oleh") or oleh
    entri.setdefault("hutan", versi)
    return entri


def daftar_dari_file(folder, path_joblib, ringkas_info, nama=None, oleh="sistem", aktifkan=False, versi_label=""):
    """Daftarkan berkas .joblib ke katalog bersama (menyalin ke folder bersama bila belum ada)."""
    versi = ringkas_info.get("versi") or versi_baru()
    berkas = nama_berkas_aman("%s.joblib" % versi)
    tujuan = os.path.join(folder, berkas)
    vl_req = normalisasi_versi_label(versi_label) if versi_label else ""
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        if os.path.abspath(path_joblib) != os.path.abspath(tujuan) and not os.path.exists(tujuan):
            _salin_joblib(path_joblib, tujuan)
        ada = cari(data, versi)
        if ada is None:
            entri = _entri_dari_ringkas(ringkas_info, berkas, nama=nama or NAMA_MODEL_BAWAAN, oleh=oleh)
            entri["versi_label"] = vl_req or normalisasi_versi_label(entri.get("versi_label") or "") or _versi_label_berikut(data["model"])
            data["model"].insert(0, entri)
        else:
            entri = ada
            if nama:
                entri["nama"] = nama.strip()[:80]
            if vl_req:
                entri["versi_label"] = vl_req
            if not entri.get("berkas"):
                entri["berkas"] = berkas
        if aktifkan or not data.get("aktif"):
            data["aktif"] = entri["versi"]
            data["revisi"] += 1
            data["diperbarui_utc"] = sekarang_utc()
            data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return entri


def pastikan_awal(folder, path_joblib, ringkas_info):
    """Dipanggil modul deteksi saat mulai: pastikan model awal terdaftar, lalu kembalikan
    (data_katalog, entri_aktif) agar pilihan model/mode/ambang admin tetap berlaku saat restart."""
    daftar_dari_file(folder, path_joblib, ringkas_info, nama=ringkas_info.get("nama") or NAMA_MODEL_BAWAAN,
                     oleh="sistem", aktifkan=False)
    data = baca(folder)
    entri = cari(data, data.get("aktif"))
    if entri is None or not os.path.exists(path_berkas_model(folder, entri)):
        entri = cari(data, ringkas_info.get("versi"))
    return data, entri


def atur_mode(folder, mode, oleh=""):
    """Ubah mode deteksi aktif ('A+C', 'A', atau 'C')."""
    if mode not in MODE_VALID:
        raise ValueError("Mode deteksi tidak dikenal (pilih Dual-IF, IF-Flow saja, atau IF-Agg saja).")
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        if not data["model"]:
            raise ValueError("Belum ada model di katalog.")
        data["mode"] = mode
        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return data


def aktifkan(folder, versi, oleh=""):
    """Aktifkan (atau rollback ke) versi model yang sudah tersimpan di katalog."""
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        entri = cari(data, versi)
        if entri is None:
            raise ValueError("Versi model %s tidak ditemukan di katalog." % versi)
        p = path_berkas_model(folder, entri)
        if not os.path.exists(p):
            raise ValueError("Berkas model %s tidak ditemukan di server." % entri.get("berkas"))
        data["aktif"] = entri["versi"]
        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return entri


def ubah_nama(folder, versi, nama, versi_label=None, oleh=""):
    """Ubah nama profil & opsional label versi semantik (mis. v1.1, v2.0) sebuah model di katalog."""
    nama = (nama or "").strip()[:80]
    if not nama:
        raise ValueError("Model name cannot be empty.")
    vl = normalisasi_versi_label(versi_label) if versi_label is not None and str(versi_label).strip() else None
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        entri = cari(data, versi)
        if entri is None:
            raise ValueError("Versi model %s tidak ditemukan di katalog." % versi)
        entri["nama"] = nama
        if vl is not None:
            entri["versi_label"] = vl
        if data.get("aktif") == versi:
            data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return entri


def _validasi_contamination(nama_sub, nilai):
    c = float(nilai)
    lo, hi = BATAS_CONTAMINATION_MIN[nama_sub], BATAS_CONTAMINATION_MAKS[nama_sub]
    label = "IF-Flow" if nama_sub == "A" else "IF-Agg"
    if c < lo or c > hi:
        raise ValueError("Contamination %s harus antara %.2f%% dan %.2f%%." % (label, lo * 100, hi * 100))
    return c


def buat_turunan_ambang(folder, versi_sumber=None, contamination_a=None, contamination_c=None,
                        ambang_a=None, ambang_c=None, nama="", alasan="", oleh="", aktifkan_langsung=True):
    """Perbarui ambang/contamination model secara in-place (evolusi versi minor v1.0 -> v1.1 pada model yang sama)
    tanpa melatih ulang pohon dan tanpa menggandakan baris model di katalog."""
    if all(x is None for x in (contamination_a, contamination_c, ambang_a, ambang_c)):
        raise ValueError("Isi minimal satu nilai contamination atau ambang baru.")
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        if not data["model"]:
            raise ValueError("Belum ada model di katalog.")
        sumber_versi = versi_sumber or data.get("aktif") or data["model"][0]["versi"]
        sumber = cari(data, sumber_versi)
        if sumber is None:
            raise ValueError("Versi model sumber %s tidak ditemukan." % sumber_versi)
        if not os.path.exists(path_berkas_model(folder, sumber)):
            raise ValueError("Berkas model induk %s tidak ditemukan di server." % sumber.get("berkas"))

        riwayat = list(sumber.get("riwayat_ambang") or [])
        perubahan_sub = {}
        rincian_log = []
        berubah = False

        spec = [("A", contamination_a, ambang_a), ("C", contamination_c, ambang_c)]
        for kode, c_req, t_req in spec:
            if c_req is None and t_req is None:
                continue
            sub = dict(sumber.get(kode) or {})
            kuantil = sub.get("kuantil")
            ambang_lama = float(sub["ambang"])
            if t_req is not None:
                t_baru = float(t_req)
                if kuantil:
                    c_baru = kontaminasi_dari_skor(kuantil, t_baru)
                    _validasi_contamination(kode, c_baru)
                else:
                    c_baru = sub.get("contamination")
            else:
                c_baru = _validasi_contamination(kode, c_req)
                if not kuantil:
                    raise ValueError("Model induk tidak memiliki data sebaran skor (kuantil) untuk %s." % kode)
                t_baru = float(ambang_dari_kontaminasi(kuantil, c_baru))
            if abs(t_baru - ambang_lama) > 1e-12 or sub.get("contamination") != c_baru:
                berubah = True
                riwayat.append({"model": kode, "dari": ambang_lama, "ke": t_baru, "contamination": c_baru})
                sub["ambang"] = t_baru
                sub["contamination"] = c_baru
                perubahan_sub[kode] = sub
                rincian_log.append("%s %.4f->%.4f" % ("IF-Flow" if kode == "A" else "IF-Agg", ambang_lama, t_baru))

        if not berubah:
            raise ValueError("Nilai ambang dan contamination sama dengan model aktif saat ini.")

        versi_lama = sumber.get("versi_label") or "v1.0"
        versi_selanjutnya = _naik_versi_minor(versi_lama)
        for kode, sub in perubahan_sub.items():
            sumber[kode] = sub
        sumber["riwayat_ambang"] = riwayat
        sumber["versi_label"] = versi_selanjutnya
        sumber["diperbarui_utc"] = sekarang_utc()
        sumber["oleh"] = oleh
        alasan_teks = (alasan or "").strip()[:200] or ("threshold adjustment (%s)" % ", ".join(rincian_log))
        sumber["alasan"] = alasan_teks
        if (nama or "").strip():
            sumber["nama"] = nama.strip()[:80]
        else:
            sumber["nama"] = _nama_bersih(sumber.get("nama"), sumber["versi"])
        _catat_evolusi(sumber, versi_lama, versi_selanjutnya, "ambang", alasan_teks, oleh=oleh)

        if aktifkan_langsung:
            data["aktif"] = sumber["versi"]
        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return sumber


def tambah_adaptasi(folder, aturan, versi_sumber=None, contamination_a=None, contamination_c=None,
                    ambang_a=None, ambang_c=None, nama="", alasan="", oleh=""):
    """Tambahkan aturan adaptasi online (dan opsional penyesuaian ambang) LANGSUNG ke model aktif (evolusi in-place:
    v1.0 -> v1.1 -> v1.2), lalu aktifkan hot-reload tanpa restart dan tanpa menggandakan baris katalog."""
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        if not data["model"]:
            raise ValueError("Belum ada model di katalog.")
        sumber_versi = versi_sumber or data.get("aktif") or data["model"][0]["versi"]
        sumber = cari(data, sumber_versi)
        if sumber is None:
            raise ValueError("Versi model sumber %s tidak ditemukan." % sumber_versi)
        if not os.path.exists(path_berkas_model(folder, sumber)):
            raise ValueError("Berkas model induk %s tidak ditemukan di server." % sumber.get("berkas"))

        # Validasi perubahan ambang lebih dulu sebelum memodifikasi entri
        riwayat = list(sumber.get("riwayat_ambang") or [])
        perubahan_sub = {}
        for kode, c_req, t_req in (("A", contamination_a, ambang_a), ("C", contamination_c, ambang_c)):
            if c_req is None and t_req is None:
                continue
            sub = dict(sumber.get(kode) or {})
            kuantil = sub.get("kuantil")
            ambang_lama = float(sub["ambang"])
            if t_req is not None:
                t_baru = float(t_req)
                c_baru = kontaminasi_dari_skor(kuantil, t_baru) if kuantil else sub.get("contamination")
                if c_baru is not None:
                    _validasi_contamination(kode, c_baru)
            else:
                c_baru = _validasi_contamination(kode, c_req)
                if not kuantil:
                    raise ValueError("Model induk tidak memiliki data sebaran skor (kuantil) untuk %s." % kode)
                t_baru = float(ambang_dari_kontaminasi(kuantil, c_baru))
            if abs(t_baru - ambang_lama) > 1e-12:
                riwayat.append({"model": kode, "dari": ambang_lama, "ke": t_baru, "contamination": c_baru})
                sub["ambang"] = t_baru
                sub["contamination"] = c_baru
                perubahan_sub[kode] = sub

        versi_lama = sumber.get("versi_label") or "v1.0"
        versi_selanjutnya = _naik_versi_minor(versi_lama)
        is_anom = aturan.get("label") == "anomali"
        label_teks = "anomaly" if is_anom else "normal"
        alasan_teks = (alasan or "").strip()[:200] or ("adapt %s (%s)" % (label_teks, aturan.get("src_ip") or "-"))

        for kode, sub in perubahan_sub.items():
            sumber[kode] = sub
        sumber["riwayat_ambang"] = riwayat

        daftar_ad = [dict(a) for a in (sumber.get("adaptasi") or [])
                     if not (a.get("ub_id") and aturan.get("ub_id") and a["ub_id"] == aturan["ub_id"])]
        daftar_ad.insert(0, dict(aturan))
        sumber["adaptasi"] = daftar_ad
        sumber["versi_label"] = versi_selanjutnya
        sumber["alasan"] = alasan_teks
        sumber["diperbarui_utc"] = sekarang_utc()
        sumber["oleh"] = oleh
        if (nama or "").strip():
            sumber["nama"] = nama.strip()[:80]
        else:
            sumber["nama"] = _nama_bersih(sumber.get("nama"), sumber["versi"])
        _catat_evolusi(
            sumber, versi_lama, versi_selanjutnya,
            "adaptasi_anomali" if is_anom else "adaptasi_normal",
            alasan_teks, oleh=oleh, ub_id=aturan.get("ub_id"),
        )

        data["aktif"] = sumber["versi"]
        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return sumber


def hapus_adaptasi(folder, id_aturan, oleh=""):
    """Hapus satu aturan adaptasi langsung dari model aktif (in-place) dan naikkan versi minor."""
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        if not data["model"]:
            raise ValueError("Belum ada model di katalog.")
        sumber = cari(data, data.get("aktif")) or data["model"][0]
        lama = list(sumber.get("adaptasi") or [])
        dihapus = next((a for a in lama if a.get("id") == id_aturan), None)
        if dihapus is None:
            return None
        sisa = [a for a in lama if a.get("id") != id_aturan]
        versi_lama = sumber.get("versi_label") or "v1.0"
        versi_selanjutnya = _naik_versi_minor(versi_lama)
        ket_hapus = "removed %s rule (%s)" % (
            "anomaly" if dihapus.get("label") == "anomali" else "normal",
            dihapus.get("src_ip") or id_aturan,
        )
        sumber["adaptasi"] = sisa
        sumber["versi_label"] = versi_selanjutnya
        sumber["alasan"] = ket_hapus
        sumber["diperbarui_utc"] = sekarang_utc()
        sumber["oleh"] = oleh
        _catat_evolusi(sumber, versi_lama, versi_selanjutnya, "hapus_adaptasi", ket_hapus, oleh=oleh)

        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return sumber


def konsolidasi_turunan(folder=DIR_BAWAAN, oleh="sistem"):
    """Gabungkan entri turunan lama yang berbagi berkas `.joblib` sama menjadi satu model berevolusi.

    Semua aturan adaptasi (`adaptasi`) dan riwayat penyesuaian ambang (`riwayat_ambang`) dari snapshot
    turunan tetap dipertahankan dan dicatat ke `riwayat_evolusi`, lalu model gabungan tetap menjadi satu
    entri bersih di katalog. Aman dijalankan berulang kali (idempoten).
    """
    _nama_auto = re.compile(r"^(umpan balik|review)\s*#\d+$", re.IGNORECASE)
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        models = data.get("model") or []
        if len(models) <= 1:
            return False

        grup = {}
        urutan_berkas = []
        for m in models:
            k = m.get("berkas") or m.get("hutan") or m.get("versi")
            if k not in grup:
                grup[k] = []
                urutan_berkas.append(k)
            grup[k].append(m)

        if all(len(v) == 1 for v in grup.values()):
            return False

        aktif_lama = data.get("aktif")
        hasil_baru = []
        aktif_baru = None

        for k in urutan_berkas:
            anggota = grup[k]
            if len(anggota) == 1:
                ent = anggota[0]
                hasil_baru.append(ent)
                if ent["versi"] == aktif_lama:
                    aktif_baru = ent["versi"]
                continue

            # Urutkan dari tertua (induk/dasar) -> terbaru (paling berevolusi)
            urut = list(reversed(anggota))
            dasar = next((m for m in urut if not m.get("induk")), urut[0])
            terbaru = urut[-1]
            gabung = json.loads(json.dumps(terbaru))
            gabung["versi"] = dasar["versi"]
            gabung["hutan"] = dasar.get("hutan") or dasar["versi"]
            gabung.pop("induk", None)

            # Pilih nama bersih (hindari nama sementara 'Review #8' / 'Umpan balik #7')
            nama_kandidat = [m.get("nama") or "" for m in urut]
            nama_pilihan = next(
                (n.strip() for n in reversed(nama_kandidat)
                 if n.strip() and not _nama_auto.match(n.strip()) and not _ID_MENTAH_RE.match(n.strip())),
                NAMA_MODEL_BAWAAN,
            )
            gabung["nama"] = nama_pilihan

            # Gabungkan semua aturan adaptasi unik (terbaru di depan)
            lihat_id = set()
            semua_ad = []
            for m in reversed(urut):
                for a in (m.get("adaptasi") or []):
                    aid = a.get("id") or (a.get("ub_id"), a.get("src_ip"), a.get("label"))
                    if aid not in lihat_id:
                        lihat_id.add(aid)
                        semua_ad.append(dict(a))
            gabung["adaptasi"] = semua_ad

            # Susun riwayat evolusi dari rantai snapshot lama
            ev_log = list(gabung.get("riwayat_evolusi") or [])
            if not ev_log:
                prev_v = dasar.get("versi_label") or "v1.0"
                for m in urut[1:]:
                    cur_v = m.get("versi_label") or _naik_versi_minor(prev_v)
                    al = (m.get("alasan") or m.get("nama") or "model update").strip()
                    jenis = "adaptasi_normal" if "normal" in al.lower() else (
                        "adaptasi_anomali" if ("anomali" in al.lower() or "anomaly" in al.lower()) else "ambang"
                    )
                    ev_log.insert(0, {
                        "dari": prev_v,
                        "ke": cur_v,
                        "jenis": jenis,
                        "ringkas": al[:200],
                        "oleh": m.get("oleh") or "",
                        "waktu_utc": m.get("dibuat_utc") or sekarang_utc(),
                    })
                    prev_v = cur_v
            gabung["riwayat_evolusi"] = ev_log[:100]

            # Simpan daftar versi lama yang dilebur agar Flows Scored bisa menjumlahkan semuanya
            versi_lama_set = sorted({m["versi"] for m in anggota if m["versi"] != gabung["versi"]})
            if versi_lama_set:
                gabung["versi_tergabung"] = sorted(set(gabung.get("versi_tergabung") or []) | set(versi_lama_set))

            hasil_baru.append(gabung)
            if any(m["versi"] == aktif_lama for m in anggota):
                aktif_baru = gabung["versi"]

        data["model"] = hasil_baru
        data["aktif"] = aktif_baru or hasil_baru[0]["versi"]
        data["revisi"] += 1
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        return True


def hapus(folder, versi, oleh=""):
    """Hapus versi model non-aktif dari katalog; hapus berkas .joblib hanya bila tak lagi dirujuk versi lain."""
    with _kunci(folder):
        data = _baca_tanpa_kunci(folder)
        entri = cari(data, versi)
        if entri is None:
            return None
        if data.get("aktif") == versi:
            raise ValueError("Model yang sedang aktif tidak dapat dihapus. Aktifkan versi lain terlebih dahulu.")
        if len(data["model"]) <= 1:
            raise ValueError("Minimal satu model harus tersisa di katalog.")
        data["model"] = [m for m in data["model"] if m.get("versi") != versi]
        berkas = entri.get("berkas")
        masih_dipakai = any(m.get("berkas") == berkas for m in data["model"])
        data["diperbarui_utc"] = sekarang_utc()
        data["diperbarui_oleh"] = oleh
        _simpan_tanpa_kunci(folder, data)
        if berkas and not masih_dipakai:
            p = os.path.join(folder, berkas)
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        return entri


class PengawasModel:
    """Memantau perubahan katalog.json (berdasarkan mtime_ns + revisi) untuk hot-reload di modul deteksi."""

    def __init__(self, folder=DIR_BAWAAN, periksa_detik=5, jam=time.monotonic):
        self.folder, self.interval, self.jam = folder, periksa_detik, jam
        self._mtime, self._t_periksa, self._revisi = None, None, None

    def periksa(self, paksa=False):
        """Kembalikan (entri_aktif, mode, path_joblib) bila ada perubahan, atau None bila tidak berubah."""
        kini = self.jam()
        if not paksa and self._t_periksa is not None and kini - self._t_periksa < self.interval:
            return None
        self._t_periksa = kini
        p = path_katalog(self.folder)
        try:
            mtime = os.stat(p).st_mtime_ns
        except OSError:
            return None
        if not paksa and mtime == self._mtime:
            return None
        self._mtime = mtime
        try:
            data = baca(self.folder)
        except (OSError, ValueError):
            return None
        revisi = data.get("revisi", 0)
        if not paksa and self._revisi == revisi:
            return None
        entri = cari(data, data.get("aktif"))
        if entri is None:
            return None
        try:
            berkas = path_berkas_model(self.folder, entri)
        except ValueError:
            return None
        if not os.path.exists(berkas):
            return None
        self._revisi = revisi
        return entri, data.get("mode", "A+C"), berkas
