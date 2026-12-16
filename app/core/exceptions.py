"""Глобальные обработчики доменных ошибок → HTTP-коды (задача A.5, блок D).

Маппинг: CryptoError→400, MacMismatchError→422, KeystoreError→500,
SignatureError→400, JWT→401; ошибки Pydantic-валидации FastAPI отдаёт 422
со списком деталей по умолчанию.
"""

from __future__ import annotations

import logging

import jwt as pyjwt
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from app.crypto.errors import (
    CryptoError,
    KeystoreError,
    MacMismatchError,
    SignatureError,
)

logger = logging.getLogger("app.exceptions")


def register_exception_handlers(app: FastAPI) -> None:
    """Подключить обработчики к приложению (вызывается из create_app)."""

    @app.exception_handler(MacMismatchError)
    async def _mac_mismatch(request: Request, exc: MacMismatchError) -> JSONResponse:
        logger.warning("MAC mismatch на %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": f"Нарушена целостность данных: {exc}"},
        )

    @app.exception_handler(KeystoreError)
    async def _keystore(request: Request, exc: KeystoreError) -> JSONResponse:
        logger.error("Keystore error на %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Хранилище ключей недоступно или повреждено"},
        )

    @app.exception_handler(SignatureError)
    async def _signature(request: Request, exc: SignatureError) -> JSONResponse:
        logger.warning("Signature error на %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": f"Ошибка электронной подписи: {exc}"},
        )

    @app.exception_handler(CryptoError)
    async def _crypto(request: Request, exc: CryptoError) -> JSONResponse:
        logger.warning("Crypto error на %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": str(exc)},
        )

    @app.exception_handler(pyjwt.PyJWTError)
    async def _jwt(request: Request, exc: pyjwt.PyJWTError) -> JSONResponse:
        logger.info("JWT error на %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": "Некорректный или просроченный токен"},
        )
