# -*- coding: utf-8 -*-
"""Pydantic v2 request/response schemas untuk dokumentasi otomatis Swagger (/docs) & validasi API."""
from typing import List, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64, examples=["admin"])
    password: str = Field(..., min_length=1, max_length=200, examples=["********"])


class NearThresholdDecideRequest(BaseModel):
    ip: str = Field(..., examples=["203.0.113.50"])
    mulai_us: int
    akhir_us: int
    keputusan: str = Field(..., pattern="^(anomali|normal)$")
    catatan: str = Field(default="", max_length=160)


class AiSummaryRequest(BaseModel):
    rentang: str = Field(default="24j")
    profil_id: Optional[str] = None
    model: Optional[str] = None
    paksa: bool = False


class AiIpAnalyzeRequest(BaseModel):
    profil_id: Optional[str] = None
    model: Optional[str] = None
    paksa: bool = False


class AiChatAskRequest(BaseModel):
    pertanyaan: str = Field(..., min_length=1, max_length=1000)
    profil_id: Optional[str] = None
    model: Optional[str] = None


class AiConnectionCreateRequest(BaseModel):
    nama: str = Field(..., min_length=1, max_length=60, examples=["OpenRouter"])
    provider: str = Field(..., examples=["openrouter"])
    api_key: str = Field(default="", max_length=300)
    model: str = Field(default="", max_length=120)
    base_url: str = Field(default="", max_length=240)
    aktifkan: bool = False


class AiConnectionModelUpdateRequest(BaseModel):
    model: str = Field(..., min_length=2, max_length=120)


class ModelModeRequest(BaseModel):
    mode: str = Field(..., pattern="^(A\\+C|A|C)$")


class ModelActivateRequest(BaseModel):
    versi: str = Field(..., min_length=1, max_length=120)


class ModelRenameRequest(BaseModel):
    versi: str = Field(..., min_length=1, max_length=120)
    nama: str = Field(..., min_length=1, max_length=80)
    versi_label: Optional[str] = Field(default=None, max_length=24)


class ModelThresholdsRequest(BaseModel):
    versi_sumber: Optional[str] = None
    cont_a: str = Field(default="")
    cont_c: str = Field(default="")
    nama: str = Field(default="", max_length=80)
    alasan: str = Field(default="", max_length=200)


class ReviewCreateRequest(BaseModel):
    jenis: str = Field(..., pattern="^(lolos|palsu)$")
    ip: str = Field(..., max_length=64)
    mulai: str = Field(..., description="Local datetime YYYY-MM-DDTHH:MM")
    akhir: str = Field(..., description="Local datetime YYYY-MM-DDTHH:MM")
    ket: str = Field(default="", max_length=500)


class ReviewApplyRequest(BaseModel):
    mode_terapkan: str = Field(default="", max_length=32)


class ReviewCloseRequest(BaseModel):
    catatan: str = Field(default="", max_length=300)


class BlockCreateRequest(BaseModel):
    ip: str = Field(..., min_length=1, max_length=64, examples=["203.0.113.77"])
    durasi: str = Field(default="1j", examples=["1j", "24j", "7h", "permanen"])
    ket: str = Field(default="", max_length=120)


class BlockDeleteRequest(BaseModel):
    cidr: str = Field(..., min_length=1, max_length=64)


class CaptureControlRequest(BaseModel):
    aksi: str = Field(..., pattern="^(mulai|berhenti)$")
    durasi: str = Field(default="24j")
    catatan: str = Field(default="", max_length=120)


class OrgSettingsRequest(BaseModel):
    nama_organisasi: str = Field(default="", max_length=80)
    zona_waktu: str = Field(default="WITA")


class TelegramSaveRequest(BaseModel):
    bot_token: str = Field(default="", max_length=200)
    chat_id: str = Field(default="", max_length=64)
    nama_server: str = Field(default="", max_length=80)
    jeda_menit: int = Field(default=10, ge=1, le=120)
    min_aliran: int = Field(default=3, ge=1, le=50)
    aktif: bool = True


class TelegramActionRequest(BaseModel):
    bot_token: str = Field(default="", max_length=200)
    chat_id: str = Field(default="", max_length=64)
    nama_server: str = Field(default="", max_length=80)
    aktif: bool = True


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    nama: str = Field(default="", max_length=80)
    peran: str = Field(..., pattern="^(admin|analis|viewer)$")


class UserUpdateRequest(BaseModel):
    aksi: str = Field(..., pattern="^(peran|aktif|nonaktif|reset)$")
    peran: Optional[str] = Field(default=None, pattern="^(admin|analis|viewer)$")


class PasswordChangeRequest(BaseModel):
    sandi_lama: str = Field(..., min_length=1, max_length=200)
    sandi_baru: str = Field(..., min_length=1, max_length=200)
    ulang: str = Field(..., min_length=1, max_length=200)
