"""Точка входа консольной программы для шифрования и расшифрования AES."""

from __future__ import annotations

import argparse
import logging
import sys

from config_utils import (
    load_environment,
    parse_iv,
    parse_key,
    resolve_input_path,
    resolve_output_path,
    value_from_cli_or_env,
)
from file_processor import process_file


def build_parser() -> argparse.ArgumentParser:
    """Создаёт и настраивает парсер аргументов командной строки."""
    parser = argparse.ArgumentParser(description="Утилита для шифрования и расшифрования файлов алгоритмом AES.")
    parser.add_argument(
        "operation",
        choices=("encrypt", "decrypt", "enc", "dec"),
        help="Операция: encrypt (enc) или decrypt (dec).",
    )
    parser.add_argument("input_file", help="Путь к входному файлу.")
    parser.add_argument("-o", "--output", help="Путь к выходному файлу.")
    parser.add_argument(
        "-s",
        "--key-size",
        choices=("128", "192", "256"),
        help="Размер ключа AES в битах.",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=("ECB", "CBC", "CFB", "OFB", "CTR"),
        help="Режим работы блочного шифра.",
    )
    parser.add_argument(
        "-p",
        "--padding",
        choices=("pkcs7", "none"),
        help="Схема дополнения для режимов, которым нужны полные блоки.",
    )
    parser.add_argument("-v", "--iv", help="Вектор инициализации. Формат hex:<значение> поддерживается.")
    parser.add_argument("-e", "--env-file", help="Необязательный путь к файлу .env.")
    parser.add_argument(
        "-l",
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        default="INFO",
        help="Уровень логирования.",
    )
    return parser


def build_config(args: argparse.Namespace) -> tuple[dict, object, object]:
    """Собирает итоговую конфигурацию из CLI и переменных окружения."""
    load_environment(args.env_file)

    operation = {"enc": "encrypt", "dec": "decrypt"}.get(args.operation, args.operation)

    key_text = value_from_cli_or_env(None, "AES_KEY")
    key_size = value_from_cli_or_env(args.key_size, "AES_KEY_SIZE")
    mode = value_from_cli_or_env(args.mode, "AES_MODE", "ECB")
    padding = value_from_cli_or_env(args.padding, "AES_PADDING", "pkcs7")
    iv_text = value_from_cli_or_env(args.iv, "AES_IV", "")

    if not key_text:
        raise ValueError("Не задан ключ AES в .env. Укажите переменную AES_KEY.")
    if not key_size:
        raise ValueError("Не задан размер ключа AES. Используйте --key-size или AES_KEY_SIZE.")

    input_path = resolve_input_path(args.input_file)
    output_path = resolve_output_path(args.output, input_path, operation)
    config = {
        "key": parse_key(key_text),
        "key_size": int(key_size),
        "iv": parse_iv(iv_text),
        "mode": mode,
        "padding": padding,
    }
    return config, input_path, output_path, operation


def main() -> int:
    """Запускает консольную программу и возвращает код завершения."""
    parser = build_parser()
    args = parser.parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    try:
        config, input_path, output_path, operation = build_config(args)
        process_file(config, input_path, output_path, operation)
    except Exception as error:  # noqa: BLE001
        logging.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
