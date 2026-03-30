"""Высокоуровневая обработка файлов для шифрования и расшифрования."""

from __future__ import annotations

import logging
from pathlib import Path

from aes import AES
from modes import decrypt_data, encrypt_data


def process_file(config: dict, input_path: Path, output_path: Path, operation: str) -> Path:
    """Считывает файл, выполняет операцию AES и сохраняет результат."""
    logging.info("Чтение входного файла: %s", input_path)
    data = input_path.read_bytes()
    cipher = AES(config)

    if operation == "encrypt":
        logging.info("Шифрование данных в режиме %s", cipher.mode)
        result = encrypt_data(cipher, data)
    elif operation == "decrypt":
        logging.info("Расшифрование данных в режиме %s", cipher.mode)
        result = decrypt_data(cipher, data)
    else:
        raise ValueError(f"Неподдерживаемая операция: {operation}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(result)
    logging.info("Результат сохранён в файл: %s", output_path)
    return output_path
