"""Web-UI: Jinja2, тёмная тема, без внешних CDN.

Аутентификация UI — на cookie: ``pending_token`` (этапы 3FA) и ``access_token``
(после всех трёх факторов). HTML-формы шлют urlencoded на /ui/*, обработчики
вызывают сервисы и делают redirect с flash-сообщением в query-параметре.
JSON-API /auth/* остаётся отдельным контрактом (тесты, Swagger).
"""

from __future__ import annotations

import logging
import uuid
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from app.core.constants import RANK_ADMIN, SCOPE_ACCESS
from app.core.db import SessionDep
from app.core.deps import AuthServiceDep, SettingsDep
from app.core.security import TokenError, decode_token
from app.crypto.errors import CryptoError
from app.models.user import User
from app.services.encryption_service import EncryptionService
from app.services.mail_service import MailSendError
from app.services.pdf_service import PdfService, record_filename
from app.services.qr_service import provisioning_qr_data_uri

logger = logging.getLogger("app.ui")

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

ACCESS_COOKIE = "access_token"
PENDING_COOKIE = "pending_token"
COOKIE_MAX_AGE = 7 * 24 * 60 * 60
SECRET_GROUP_SIZE = 4

router = APIRouter(tags=["ui"], include_in_schema=False)


def _redirect(path: str, kind: str = "", flash: str = "") -> RedirectResponse:
    """Redirect 303 с flash-сообщением в query-параметрах."""
    url = path
    if flash:
        url = f"{path}?kind={quote(kind)}&flash={quote(flash)}"
    return RedirectResponse(url, status_code=303)


def _error_text(exc: Exception) -> str:
    """Человекочитаемый текст ошибки для flash."""
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    return str(exc)


def _group_secret(secret: str) -> str:
    """Разбить Base32-секрет на группы по 4 символа для ручного ввода."""
    return " ".join(
        secret[i : i + SECRET_GROUP_SIZE] for i in range(0, len(secret), SECRET_GROUP_SIZE)
    )


async def _ui_user(request: Request, session: SessionDep, settings: SettingsDep) -> User | None:
    """Пользователь из cookie access_token; None — если не авторизован."""
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        return None
    try:
        payload = decode_token(token, settings, expected_scope=SCOPE_ACCESS)
        user = await session.get(User, uuid.UUID(payload["sub"]))
    except (TokenError, ValueError, KeyError):
        return None
    if user is None or int(payload.get("tv", -1)) != user.token_version:
        return None
    return user


UiUserDep = Annotated[User | None, Depends(_ui_user)]


def _ctx(request: Request, user: User | None, **extra: object) -> dict:
    """Базовый контекст шаблона: request, user, flash."""
    data: dict = {
        "request": request,
        "user": user,
        "flash": request.query_params.get("flash", ""),
        "flash_kind": request.query_params.get("kind", "info"),
    }
    data.update(extra)
    return data


def _render(request: Request, name: str, user: User | None, **extra: object) -> HTMLResponse:
    """Единая точка рендера: Starlette 1.x требует request первым аргументом."""
    return templates.TemplateResponse(request, name, _ctx(request, user, **extra))


def _set_access_cookie(response: RedirectResponse, token: str) -> None:
    """Записать access-cookie и снять pending-cookie."""
    response.set_cookie(
        ACCESS_COOKIE, token, max_age=COOKIE_MAX_AGE, httponly=True, samesite="lax"
    )
    response.delete_cookie(PENDING_COOKIE)


# ------------------------------------------------------------------ страницы


@router.get("/", response_class=HTMLResponse)
async def page_index(request: Request, user: UiUserDep) -> Response:
    """Главная: вход и регистрация."""
    if user is not None:
        return _redirect("/dashboard")
    return _render(request, "index.html", user)


@router.get("/recovery", response_class=HTMLResponse)
async def page_recovery(request: Request, user: UiUserDep) -> Response:
    """Форма восстановления пароля."""
    return _render(request, "recovery.html", user)


@router.get("/3fa", response_class=HTMLResponse)
async def page_3fa(request: Request, user: UiUserDep, settings: SettingsDep) -> Response:
    """Страница 3FA: e-mail OTP, затем TOTP либо резервный код."""
    pending = request.cookies.get(PENDING_COOKIE, "")
    if not pending:
        return _redirect("/", "error", "Сначала введите логин и пароль")
    try:
        payload = decode_token(pending, settings, expected_scope="pending_3fa")
    except TokenError:
        return _redirect("/", "error", "Сессия входа истекла, войдите заново")
    return _render(request, "3fa.html", user, factors=list(payload.get("amr", [])))


@router.get("/enroll", response_class=HTMLResponse)
async def page_enroll(request: Request, user: UiUserDep, svc: AuthServiceDep) -> Response:
    """Повторный показ TOTP-секрета и QR-кода для вошедшего пользователя."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    secret, uri = await svc.get_totp_enrollment(user.id)
    return _render(
        request,
        "enroll.html",
        user,
        login=user.login,
        secret=secret,
        secret_grouped=_group_secret(secret),
        uri=uri,
        qr_data_uri=provisioning_qr_data_uri(uri),
        codes=[],
    )


@router.get("/dashboard", response_class=HTMLResponse)
async def page_dashboard(
    request: Request, user: UiUserDep, session: SessionDep, settings: SettingsDep
) -> Response:
    """Кабинет: форма шифрования + история записей."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    svc = EncryptionService(session, settings)
    records = await svc.get_user_records(user.id, limit=50)
    return _render(
        request,
        "dashboard.html",
        user,
        records=records,
        last=request.query_params.get("last", ""),
    )


@router.get("/admin", response_class=HTMLResponse)
async def page_admin(
    request: Request, user: UiUserDep, session: SessionDep, settings: SettingsDep
) -> Response:
    """Панель администратора: записи всех пользователей."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    if user.rank != RANK_ADMIN:
        return HTMLResponse("<h1>403 — требуется роль администратора</h1>", status_code=403)
    svc = EncryptionService(session, settings)
    records = await svc.get_admin_records(user, limit=200)
    algorithm = request.query_params.get("algorithm") or ""
    if algorithm:
        records = [r for r in records if r.algorithm == algorithm]
    return _render(request, "admin.html", user, records=records)


@router.get("/verify", response_class=HTMLResponse)
async def page_verify(request: Request, user: UiUserDep) -> Response:
    """Проверка ЭЦП: загрузка PDF + .sig."""
    return _render(request, "verify.html", user)


@router.get("/logout")
async def ui_logout() -> RedirectResponse:
    """Выход: снять cookie доступа и pending-cookie."""
    response = _redirect("/", "ok", "Вы вышли из системы")
    response.delete_cookie(ACCESS_COOKIE)
    response.delete_cookie(PENDING_COOKIE)
    return response


# ------------------------------------------------------- регистрация и вход


@router.post("/ui/register", response_class=HTMLResponse)
async def ui_register(
    request: Request,
    svc: AuthServiceDep,
    login: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    rank: str = Form("user"),
) -> Response:
    """Регистрация → страница настройки TOTP: QR-код, секрет, резервные коды."""
    try:
        account = await svc.register(login, email, password, rank)
        secret, uri = await svc.get_totp_enrollment(account.id)
        codes = await svc.generate_recovery_codes(account.id)
    except (HTTPException, MailSendError) as exc:
        return _redirect("/", "error", _error_text(exc))
    return _render(
        request,
        "enroll.html",
        None,
        login=account.login,
        secret=secret,
        secret_grouped=_group_secret(secret),
        uri=uri,
        qr_data_uri=provisioning_qr_data_uri(uri),
        codes=codes,
    )


@router.post("/ui/recovery-codes", response_class=HTMLResponse)
async def ui_recovery_codes(
    request: Request, user: UiUserDep, svc: AuthServiceDep
) -> Response:
    """Выпустить новый набор резервных кодов (старые отзываются)."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    secret, uri = await svc.get_totp_enrollment(user.id)
    codes = await svc.generate_recovery_codes(user.id)
    return _render(
        request,
        "enroll.html",
        user,
        login=user.login,
        secret=secret,
        secret_grouped=_group_secret(secret),
        uri=uri,
        qr_data_uri=provisioning_qr_data_uri(uri),
        codes=codes,
    )


@router.post("/ui/login")
async def ui_login(
    svc: AuthServiceDep, login: str = Form(...), password: str = Form(...)
) -> RedirectResponse:
    """Шаг 1 из 3: пароль → pending-cookie + письмо с OTP."""
    try:
        pending = await svc.login(login, password)
    except (HTTPException, MailSendError) as exc:
        return _redirect("/", "error", _error_text(exc))
    response = _redirect("/3fa", "ok", "Код отправлен на вашу почту")
    response.set_cookie(
        PENDING_COOKIE, pending.pending_token, max_age=600, httponly=True, samesite="lax"
    )
    return response


@router.post("/ui/otp")
async def ui_otp(request: Request, svc: AuthServiceDep, code: str = Form(...)) -> RedirectResponse:
    """Шаг 2 из 3: код из письма → обновлённый pending-cookie."""
    pending_token = request.cookies.get(PENDING_COOKIE, "")
    if not pending_token:
        return _redirect("/", "error", "Сессия входа не найдена")
    try:
        pending = await svc.verify_otp(pending_token, code)
    except HTTPException as exc:
        return _redirect("/3fa", "error", _error_text(exc))
    response = _redirect("/3fa", "ok", "Почта подтверждена, введите код TOTP")
    response.set_cookie(
        PENDING_COOKIE, pending.pending_token, max_age=600, httponly=True, samesite="lax"
    )
    return response


@router.post("/ui/totp")
async def ui_totp(
    request: Request, svc: AuthServiceDep, totp_code: str = Form(...)
) -> RedirectResponse:
    """Шаг 3 из 3: TOTP → access-cookie, вход завершён."""
    pending_token = request.cookies.get(PENDING_COOKIE, "")
    if not pending_token:
        return _redirect("/", "error", "Сессия входа не найдена")
    try:
        tokens = await svc.verify_totp(pending_token, totp_code)
    except HTTPException as exc:
        return _redirect("/3fa", "error", _error_text(exc))
    response = _redirect("/dashboard", "ok", "Вход выполнен: три фактора пройдены")
    _set_access_cookie(response, tokens.access_token)
    return response


@router.post("/ui/recovery-code")
async def ui_recovery_code(
    request: Request, svc: AuthServiceDep, code: str = Form(...)
) -> RedirectResponse:
    """Резервный одноразовый код вместо TOTP."""
    pending_token = request.cookies.get(PENDING_COOKIE, "")
    if not pending_token:
        return _redirect("/", "error", "Сессия входа не найдена")
    try:
        tokens = await svc.verify_recovery_factor(pending_token, code)
    except HTTPException as exc:
        return _redirect("/3fa", "error", _error_text(exc))
    response = _redirect("/dashboard", "ok", "Вход по резервному коду выполнен")
    _set_access_cookie(response, tokens.access_token)
    return response


@router.post("/ui/recovery-request")
async def ui_recovery_request(svc: AuthServiceDep, login: str = Form(...)) -> RedirectResponse:
    """Запрос кода сброса пароля на почту."""
    try:
        await svc.request_password_reset(login)
    except (HTTPException, MailSendError) as exc:
        return _redirect("/recovery", "error", _error_text(exc))
    return _redirect("/recovery", "ok", "Если логин существует, код отправлен на почту")


@router.post("/ui/recovery-reset")
async def ui_recovery_reset(
    svc: AuthServiceDep,
    login: str = Form(...),
    code: str = Form(...),
    new_password: str = Form(...),
) -> RedirectResponse:
    """Сброс пароля по коду; все прежние сессии инвалидируются."""
    try:
        await svc.reset_password(login, code, new_password)
    except HTTPException as exc:
        return _redirect("/recovery", "error", _error_text(exc))
    response = _redirect("/", "ok", "Пароль изменён, войдите заново")
    response.delete_cookie(ACCESS_COOKIE)
    response.delete_cookie(PENDING_COOKIE)
    return response


# --------------------------------------------------- шифрование и экспорт


@router.post("/encrypt")
async def ui_encrypt(
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
    message: str = Form(...),
    algorithm: str = Form("kuznechik"),
) -> RedirectResponse:
    """Шифрование текста из формы кабинета."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    svc = EncryptionService(session, settings)
    try:
        record = await svc.encrypt_message(user.id, message, algorithm)
    except CryptoError as exc:
        return _redirect("/dashboard", "error", _error_text(exc))
    return RedirectResponse(
        f"/dashboard?kind=ok&flash={quote('Запись создана')}&last={record.id}",
        status_code=303,
    )


@router.post("/ui/encrypt-file")
async def ui_encrypt_file(
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
    file: Annotated[UploadFile, File()],
    algorithm: str = Form("kuznechik"),
) -> RedirectResponse:
    """Шифрование загруженного файла."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    content = await file.read()
    svc = EncryptionService(session, settings)
    try:
        record = await svc.encrypt_file(
            user.id, content, file.filename or "upload.bin", algorithm
        )
    except CryptoError as exc:
        return _redirect("/dashboard", "error", _error_text(exc))
    return RedirectResponse(
        f"/dashboard?kind=ok&flash={quote('Файл зашифрован')}&last={record.id}",
        status_code=303,
    )


@router.get("/records/{record_id}/decrypt-modal", response_class=HTMLResponse)
async def decrypt_modal(
    record_id: uuid.UUID,
    request: Request,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> Response:
    """Фрагмент для модалки: открытый текст записи."""
    if user is None:
        return HTMLResponse("<p class='flash error'>Требуется вход</p>", status_code=401)
    svc = EncryptionService(session, settings)
    try:
        plaintext = await svc.decrypt_record(user, record_id)
    except CryptoError as exc:
        return HTMLResponse(f"<p class='flash error'>{exc}</p>", status_code=400)
    return _render(
        request,
        "_modal_decrypt.html",
        user,
        record_id=record_id,
        plaintext=plaintext.decode("utf-8", errors="replace"),
    )


@router.get("/records/{record_id}/export-file")
async def export_file(
    record_id: uuid.UUID,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
    format: str = "pdf",
) -> Response:
    """Скачивание PDF (с ЭЦП) или TXT из интерфейса."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    svc = EncryptionService(session, settings)
    try:
        plaintext = await svc.decrypt_record(user, record_id)
        record = await svc.get_record(user, record_id)
    except CryptoError as exc:
        return _redirect("/dashboard", "error", _error_text(exc))
    pdf_svc = PdfService(settings)
    if format == "pdf":
        payload, _ = await run_in_threadpool(
            pdf_svc.generate_record_pdf, record, plaintext, user.login
        )
        media, ext = "application/pdf", "pdf"
    else:
        payload = await run_in_threadpool(pdf_svc.generate_txt_export, record, plaintext)
        media, ext = "text/plain; charset=utf-8", "txt"
    return Response(
        content=payload,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{record_filename(record, ext)}"'
        },
    )


@router.get("/records/{record_id}/signature-file")
async def signature_file(
    record_id: uuid.UUID,
    user: UiUserDep,
    session: SessionDep,
    settings: SettingsDep,
) -> Response:
    """Скачать detached-подпись .sig для PDF записи."""
    if user is None:
        return _redirect("/", "error", "Требуется вход")
    svc = EncryptionService(session, settings)
    try:
        plaintext = await svc.decrypt_record(user, record_id)
        record = await svc.get_record(user, record_id)
    except CryptoError as exc:
        return _redirect("/dashboard", "error", _error_text(exc))
    pdf_svc = PdfService(settings)
    _, sig = await run_in_threadpool(
        pdf_svc.generate_record_pdf, record, plaintext, user.login
    )
    return Response(
        content=sig,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{record_filename(record, "sig")}"'
        },
    )