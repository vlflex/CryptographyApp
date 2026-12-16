"""API записей шифрования: encrypt/decrypt/история/экспорт/ЭЦП (FR-U1…U5).

Все ответы — DTO без шифртекста; открытый текст выдаётся только при явном
дешифровании владельцем или админом. Экспорт: PDF (с ЭЦП и штампом) и TXT;
detached-подпись отдаётся отдельным .sig файлом, проверка — загрузкой пары.
"""

from __future__ import annotations

import logging
import tempfile
import uuid

from fastapi import APIRouter, File, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse, Response

from app.core.auth_deps import AdminUserDep, CurrentUserDep, SettingsDep
from app.core.config import Settings
from app.core.constants import AUDIT_EXPORT
from app.core.db import SessionDep
from app.crypto.errors import CryptoError
from app.models.audit_log import AuditLog
from app.models.record import Record
from app.models.user import User
from app.schemas.record import (
    EncryptRequest,
    RecordDetailResponse,
    RecordResponse,
)
from app.services.encryption_service import EncryptionService
from app.services.pdf_service import PdfService, record_filename

logger = logging.getLogger("app.records")

router = APIRouter(prefix="/records", tags=["records"])
admin_router = APIRouter(prefix="/admin", tags=["admin"])


async def _audit_export(
    session: SessionDep, user_id: uuid.UUID, record: Record, fmt: str
) -> None:
    """Событие экспорта в журнал аудита."""
    session.add(
        AuditLog(
            user_id=user_id,
            action=AUDIT_EXPORT,
            details={"record_id": str(record.id), "format": fmt},
        )
    )
    await session.commit()


async def _load_for_user(
    session: SessionDep, settings: Settings, user: User, record_id: uuid.UUID
) -> Record:
    svc = EncryptionService(session, settings)
    try:
        return await svc.get_record(user, record_id)
    except CryptoError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc


@router.post(
    "/encrypt", response_model=RecordResponse, status_code=status.HTTP_201_CREATED
)
async def encrypt_message(
    payload: EncryptRequest,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> RecordResponse:
    """Шифрование текста: Кузнечик-CTR или RSA-OAEP, запись в БД (FR-U1)."""
    svc = EncryptionService(session, settings)
    record = await svc.encrypt_message(
        user.id, payload.message, payload.algorithm, payload.key_id
    )
    return RecordResponse.model_validate(record)


@router.post(
    "/encrypt-file",
    response_model=RecordResponse,
    status_code=status.HTTP_201_CREATED,
)
async def encrypt_file(
    file: UploadFile,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
    algorithm: str = Query(default="kuznechik"),
    key_id: str | None = Query(default=None),
) -> RecordResponse:
    """Шифрование загруженного файла (лимит max_upload_size_mb)."""
    content = await file.read()
    svc = EncryptionService(session, settings)
    record = await svc.encrypt_file(
        user.id,
        content,
        file.filename or "upload.bin",
        algorithm,
        key_id,
    )
    return RecordResponse.model_validate(record)


@router.get("", response_model=list[RecordResponse])
async def list_records(
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[RecordResponse]:
    """История своих записей, новые сверху (FR-U2)."""
    svc = EncryptionService(session, settings)
    records = await svc.get_user_records(user.id, skip=skip, limit=limit)
    return [RecordResponse.model_validate(r) for r in records]


@router.get("/{record_id}", response_model=RecordResponse)
async def get_record(
    record_id: uuid.UUID,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> RecordResponse:
    record = await _load_for_user(session, settings, user, record_id)
    return RecordResponse.model_validate(record)


@router.post("/{record_id}/decrypt", response_model=RecordDetailResponse)
async def decrypt_record(
    record_id: uuid.UUID,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> RecordDetailResponse:
    """Дешифрование с проверкой имитовставки; аудит (FR-U3)."""
    svc = EncryptionService(session, settings)
    plaintext = await svc.decrypt_record(user, record_id)
    record = await svc.get_record(user, record_id)
    return RecordDetailResponse(
        id=record.id,
        algorithm=record.algorithm,
        key_id=record.key_id,
        created_at=record.created_at,
        size_bytes=record.size_bytes,
        original_name=record.original_name,
        decrypted_message=plaintext.decode("utf-8", errors="replace"),
        plaintext_hash=record.plaintext_hash,
    )


@router.get("/{record_id}/export")
async def export_record(
    record_id: uuid.UUID,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
    format: str = Query(default="pdf", pattern="^(pdf|txt)$"),
) -> Response:
    """Экспорт записи: PDF со штампом ЭЦП или TXT (FR-U4)."""
    svc = EncryptionService(session, settings)
    plaintext = await svc.decrypt_record(user, record_id)
    record = await svc.get_record(user, record_id)
    pdf_svc = PdfService(settings)
    if format == "pdf":
        pdf_bytes, _ = pdf_svc.generate_record_pdf(record, plaintext, user.login)
        filename = record_filename(record, "pdf")
        media = "application/pdf"
        payload = pdf_bytes
    else:
        payload = pdf_svc.generate_txt_export(record, plaintext)
        filename = record_filename(record, "txt")
        media = "text/plain; charset=utf-8"
    await _audit_export(session, user.id, record, format)
    return Response(
        content=payload,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{record_id}/signature")
async def download_signature(
    record_id: uuid.UUID,
    user: CurrentUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> FileResponse:
    """Отдать detached-подпись .sig для ранее экспортированного PDF (FR-U5).

    Подпись детерминированно пересоздаётся над текущим PDF-представлением
    записи; файл сохраняется во временный файл и отдаётся как download.
    """
    svc = EncryptionService(session, settings)
    plaintext = await svc.decrypt_record(user, record_id)
    record = await svc.get_record(user, record_id)
    pdf_svc = PdfService(settings)
    pdf_bytes, sig_bytes = pdf_svc.generate_record_pdf(record, plaintext, user.login)
    if not sig_bytes:
        raise HTTPException(status.HTTP_409_CONFLICT, "ЭЦП недоступна")
    with tempfile.NamedTemporaryFile(
        prefix=record_filename(record, ""), suffix=".sig", delete=False
    ) as tmp:
        tmp.write(sig_bytes)
        signature_path = tmp.name
    logger.info("PDF-артефакт сохранён рядом: %d байт", len(pdf_bytes))
    return FileResponse(
        path=signature_path,
        media_type="application/octet-stream",
        filename=record_filename(record, "sig"),
    )


@router.post("/verify-signature")
async def verify_signature(
    settings: SettingsDep,
    pdf_file: UploadFile = File(...),
    sig_file: UploadFile = File(...),
) -> dict[str, bool]:
    """Проверка пары PDF + .sig без аутентификации (UI-страница verify)."""
    pdf_bytes = await pdf_file.read()
    sig_bytes = await sig_file.read()
    if not pdf_bytes or not sig_bytes:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Пустые файлы")
    ok = PdfService(settings).verify_signature(pdf_bytes, sig_bytes)
    return {"valid": ok}


@admin_router.get("/records", response_model=list[RecordResponse])
async def admin_records(
    admin: AdminUserDep,
    session: SessionDep,
    settings: SettingsDep,
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[RecordResponse]:
    """Все записи всех пользователей — только rank=admin (FR-AD1)."""
    svc = EncryptionService(session, settings)
    records = await svc.get_admin_records(admin, skip=skip, limit=limit)
    return [RecordResponse.model_validate(r) for r in records]
