export interface UserRights {
  lapor: boolean;
  lihat_audit: boolean;
  putuskan: boolean;
  kelola_pengguna: boolean;
  kelola_blokir: boolean;
  kelola_model: boolean;
  kelola_rekam: boolean;
  kelola_ai: boolean;
  pakai_ai: boolean;
}

export interface UserInfo {
  id: number;
  username: string;
  nama: string;
  peran: "admin" | "analis" | "viewer";
  peran_label: string;
  instalasi_id: number | null;
  aktif: boolean;
  wajib_ganti_sandi: boolean;
  avatar_warna: string;
  avatar_berkas: string;
  avatar_url: string | null;
  dibuat_utc: string;
  login_terakhir_utc: string | null;
  dibuat_lokal?: string;
  login_lokal?: string | null;
  hak: UserRights;
}

export interface OrgMeta {
  nama_organisasi: string;
  zona_waktu: string;
  zona_label: string;
  zona_teks: string;
  zona_offset?: number;
}

export interface SensorMeta {
  aktif: boolean;
  berhenti?: string | null;
  nama_server: string;
  telegram?: string | null;
  terakhir_us: number;
  mulai_us: number;
}

export interface AuthStateResponse {
  authenticated: boolean;
  user: UserInfo | null;
  csrf_token: string | null;
  org: OrgMeta;
  sensor: SensorMeta | null;
}

export interface LineChartGeom {
  lebar: number;
  tinggi: number;
  kiri: number;
  kanan: number;
  atas: number;
  dasar: number;
  y_label: number;
  maks: number;
  d: string;
  area: string;
  garis: Array<{ y: number; teks: string }>;
  label: Array<{ x: number; teks: string }>;
  akhir: { x: number; y: number } | null;
  sasaran: Array<{ x: number; w: number; y: number; v: number | null; lab: string; tip: string }>;
}

export interface BarChartGeom {
  lebar: number;
  tinggi: number;
  kiri: number;
  kanan: number;
  dasar: number;
  y_label: number;
  garis: Array<{ y: number; teks: string }>;
  label: Array<{ x: number; teks: string }>;
  batang: Array<{ d: string; tip: string; x: number; w: number; y_atas: number; h_penuh: number }>;
}

export interface DonutGeom {
  r: number;
  tebal: number;
  total: number;
  pusat: number;
  busur: Array<{
    nama: string;
    nilai: number;
    kelas: string;
    dash: string;
    offset: string;
    persen: number;
  }>;
}

export interface SegmenGeom {
  lebar: number;
  bagian: Array<{
    nama: string;
    x: number;
    w: number;
    kelas: string;
    nilai: number;
  }>;
}

export interface AiProfile {
  id: string;
  nama: string;
  provider: string;
  provider_label: string;
  model: string;
  models: string[];
  kunci_samar: string;
  aktif: boolean;
  dari_env?: boolean;
  base_url?: string;
}

export interface AiList {
  aktif: string | null;
  profil: AiProfile[];
}

export interface AiUsageMeta {
  masuk?: number;
  keluar?: number;
  total?: number;
  perkiraan?: boolean;
}

export interface AiResult {
  teks: string;
  profil_nama: string;
  model: string;
  waktu_utc?: string;
  dari_cache?: boolean;
  usage?: AiUsageMeta;
}
