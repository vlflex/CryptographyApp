"""Настройка логирования: файл DEBUG + консоль INFO, единый формат."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

FILE_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
CONSOLE_FORMAT = "%(levelname)-8s %(message)s"


def setup_logging(log_file: Path, logger_name: str = "app") -> logging.Logger:
    """Создать логгер с файловым (DEBUG) и консольным (INFO) обработчиками.

    Args:
        log_file: путь к файлу лога; родительские каталоги создаются.
        logger_name: имя логгера (по умолчанию "app").

    Returns:
        Настроенный экземпляр logging.Logger.
    """
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(logger_name)
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()
    logger.propagate = False

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter(FILE_FORMAT))
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter(CONSOLE_FORMAT))
    logger.addHandler(console_handler)
    return logger
