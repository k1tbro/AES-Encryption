"""Вспомогательные функции для загрузки параметров из CLI и окружения."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv


def load_environment(env_file: str | None = None) -> None:
    """Загружает переменные окружения из `.env`, если файл указан."""
    if env_file:
        load_dotenv(dotenv_path=Path(env_file))
    else:
        load_dotenv()


def resolve_input_path(path_value: str) -> Path:
    """Проверяет входной путь и возвращает абсолютный путь к файлу."""
    path = Path(path_value).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Входной файл не найден: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"Указанный входной путь не является файлом: {path}")
    return path


def resolve_output_path(path_value: str | None, input_path: Path, operation: str) -> Path:
    """Формирует путь к выходному файлу, если он не задан явно."""
    if path_value:
        return Path(path_value).expanduser().resolve()
    if operation == "encrypt":
        return input_path.with_name(f"encrypt_text{input_path.suffix}")
    return input_path.with_name(f"decrypt_text{input_path.suffix}")


def parse_key(key_text: str) -> bytes:
    """Преобразует ключ из текста в байты."""
    if key_text.startswith("hex:"):
        return bytes.fromhex(key_text[4:])
    return key_text.encode("utf-8")


def parse_iv(iv_text: str | None) -> bytes:
    """Преобразует IV из текста в байты."""
    if not iv_text:
        return b""
    if iv_text.startswith("hex:"):
        return bytes.fromhex(iv_text[4:])
    return iv_text.encode("utf-8")


def value_from_cli_or_env(cli_value: str | None, env_name: str, default: str | None = None) -> str | None:
    """Возвращает значение из CLI, а при его отсутствии из переменной окружения."""
    if cli_value is not None:
        return cli_value
    return os.getenv(env_name, default)
