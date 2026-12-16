"""Web-UI (FR-UI1): Jinja2 + HTMX, тёмная тема, без внешних CDN.

Аутентификация для UI: токен доступа хранится в cookie ``access_token``
(пишется на шаге 3FA или в login-endpoint Агентом 2; здесь читаем). Формы шифрования/истории работают через
обычные POST + редиректы с flash-сообщениями в query-параметре.
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from app.core.auth_deps import SettingsDep
from app.core.db import SessionDep
from app.crypto.errors import CryptoError
from app.models.user import User
from app.services.encryption_service import EncryptionService
from app.services.pdf_service import PdfService, record_filename

logger = logging.getLogger("app.ui")

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["ui"], include_in_schema=False)


async def _ui_user(request: Request, session: SessionDep) -> User | None:
    """Пользователь из cookie access_token; None — если не авторизован."""
    from app.core.auth_deps import get_current_user

    if not request.cookies.get("access_token"):
        return None
    try:
        user: User = await get_current_user(request, session)
        return user
    except Exception:  # noqa: BLE001 — для UI неавторизованный = None
        return None


UiUserDep = Annotated[User | None, Depends(_ui_user)]


def _ctx(request: Request, user: User | None, **extra: object) -> dict:
    data: dict = {
        "request": request,
        "user": user,
        "flash": request.query_params.get("flash", ""),
        "flash_kind": request.query_params.get("kind", "info"),
    }
    data.update(extra)
    return data


@router.get("/", response_class=HTMLResponse)
async def page_index(request: Request, user: UiUserDep) -> HTMLResponse:
    """Главная: вход/регистрация (форма auth — интеграция с Agent 2)."""
    return templates.TemplateResponse(request, "index.html", _ctx(request, user))


@router.get("/dashboard", response_class=HTMLResponse)
async def page_dashboard(
    request: Request, user: UiUserDep, session: SessionDep, settings: SettingsDep
) -> HTMLResponse:
    """Кабинет: форма шифрования + история записей (FR-U2)."""
    if user is None:
        return RedirectResponse("/?kind=error&flash=Требуется+вход", status_code=303)
    svc = EncryptionService(session, settings)
    records = await svc.get_user_records(user.id, limit=50)
    return templates.TemplateResponse(
        "dashboard.html", _ctx(request, user, records=records)
    )


@router.post("/encrypt")
async def ui_encrypt(
    request: Request,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
    message: str = Form(...),
    algorithm: str = Form("kuznechik"),
) -> RedirectResponse:
    """Шифрование из формы кабинета → редирект с flash и id записи."""
    if user is None:
        return RedirectResponse("/?kind=error&flash=Требуется+вход", status_code=303)
    svc = EncryptionService(session, settings)
    try:
        record = await svc.encrypt_message(user.id, message, algorithm)
    except CryptoError as exc:
        return RedirectResponse(
            f"/dashboard?kind=error&flash={exc}", status_code=303
        )
    return RedirectResponse(
        f"/dashboard?kind=ok&flash=Запись+{record.id.hex[:8]}+создана"
        f"&last={record.id}",
        status_code=303,
    )


@router.get("/records/{record_id}/decrypt-modal", response_class=HTMLResponse)
async def decrypt_modal(
    record_id: uuid.UUID,
    request: Request,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> HTMLResponse:
    """HTMX-фрагмент: модалка с открытым текстом (для history-таблицы)."""
    if user is None:
        return HTMLResponse("<p class='err'>Требуется вход</p>", status_code=401)
    svc = EncryptionService(session, settings)
    try:
        plaintext = await svc.decrypt_record(user, record_id)
    except CryptoError as exc:
        return HTMLResponse(f"<p class='err'>{exc}</p>", status_code=400)
    return templates.TemplateResponse(
        "_modal_decrypt.html",
        _ctx(request, user, record_id=record_id, plaintext=plaintext.decode(
            "utf-8", errors="replace"
        )),
    )


@router.get("/records/{record_id}/export-file")
async def export_file(
    record_id: uuid.UUID,
    request: Request,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
    format: str = "pdf",
) -> Response:
    """Скачивание PDF/TXT из интерфейса (тот же сервис, что и REST API)."""
    if user is None:
        return RedirectResponse("/?kind=error&flash=Требуется+вход", status_code=303)
    svc = EncryptionService(session, settings)
    plaintext = await svc.decrypt_record(user, record_id)
    record = await svc.get_record(user, record_id)
    pdf_svc = PdfService(settings)
    if format == "pdf":
        payload, _ = pdf_svc.generate_record_pdf(record, plaintext, user.login)
        media, ext = "application/pdf", "pdf"
    else:
        payload = pdf_svc.generate_txt_export(record, plaintext)
        media, ext = "text/plain; charset=utf-8", "txt"
    return Response(
        content=payload,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{record_filename(record, ext)}"'
        },
    )


@router.get("/admin", response_class=HTMLResponse)
async def page_admin(
    request: Request, user: UiUserDep, session: SessionDep, settings: SettingsDep
) -> HTMLResponse:
    """Админ-панель: все записи + фильтры (FR-AD1)."""
    if user is None:
        return RedirectResponse("/?kind=error&flash=Требуется+вход", status_code=303)
    if user.rank != "admin":
        return HTMLResponse("<h1>403 — требуется роль администратора</h1>", status_code=403)
    svc = EncryptionService(session, settings)
    algorithm = request.query_params.get("algorithm") or None
    date_from = request.query_params.get("date_from") or None
    records = await svc.get_admin_records(user, limit=200)
    if algorithm:
        records = [r for r in records if r.algorithm == algorithm]
    if date_from:
        try:
            from datetime import datetime

            dt = datetime.fromisoformat(date_from)
            records = [
                r for r in records if r.created_at and r.created_at.replace(tzinfo=None) >= dt
            ]
        except ValueError:
            pass
    return templates.TemplateResponse(
        "admin.html", _ctx(request, user, records=records)
    )


@router.get("/3fa", response_class=HTMLResponse)
async def page_3fa(request: Request, user: UiUserDep) -> HTMLResponse:
    """Страница трёхфакторной аутентификации (шаги email/TOTP, QR)."""
    qr_data_uri = request.query_params.get("qr", "")
    return templates.TemplateResponse(
        "3fa.html", _ctx(request, user, qr_data_uri=qr_data_uri)
    )


@router.get("/verify", response_class=HTMLResponse)
async def page_verify(request: Request, user: UiUserDep) -> HTMLResponse:
    """Проверка ЭЦП: загрузка PDF + .sig (D.5)."""
    return templates.TemplateResponse("verify.html", _ctx(request, user))
