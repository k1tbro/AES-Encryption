"""Вспомогательные функции для дополнения данных до размера блока AES."""


BLOCK_SIZE = 16


def pad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Добавляет дополнение PKCS#7."""
    padding_length = block_size - (len(data) % block_size)
    if padding_length == 0:
        padding_length = block_size
    return data + bytes([padding_length]) * padding_length


def unpad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Удаляет дополнение PKCS#7 и проверяет его корректность."""
    if not data or len(data) % block_size != 0:
        raise ValueError("Некорректная длина данных с дополнением.")
    padding_length = data[-1]
    if padding_length < 1 or padding_length > block_size:
        raise ValueError("Некорректная длина дополнения PKCS#7.")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("Некорректные байты дополнения PKCS#7.")
    return data[:-padding_length]


def apply_padding(data: bytes, scheme: str) -> bytes:
    """Применяет выбранную схему дополнения."""
    scheme = scheme.lower()
    if scheme == "pkcs7":
        return pad_pkcs7(data)
    if scheme == "none":
        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("При отключённом дополнении длина данных должна быть кратна 16 байтам.")
        return data
    raise ValueError(f"Неподдерживаемая схема дополнения: {scheme}")


def remove_padding(data: bytes, scheme: str) -> bytes:
    """Удаляет выбранную схему дополнения."""
    scheme = scheme.lower()
    if scheme == "pkcs7":
        return unpad_pkcs7(data)
    if scheme == "none":
        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("При отключённом дополнении длина данных должна быть кратна 16 байтам.")
        return data
    raise ValueError(f"Неподдерживаемая схема дополнения: {scheme}")
