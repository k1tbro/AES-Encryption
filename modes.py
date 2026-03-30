"""Режимы работы блочного шифра поверх базового AES-блока."""

from __future__ import annotations

from aes import AES
from padding import BLOCK_SIZE, apply_padding, remove_padding


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """Побитовое XOR двух последовательностей байтов одинаковой длины."""
    return bytes(a ^ b for a, b in zip(left, right))


def split_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> list[bytes]:
    """Разбивает массив байтов на блоки фиксированной длины."""
    return [data[index:index + block_size] for index in range(0, len(data), block_size)]


def build_ctr_block(nonce: bytes, counter: int) -> bytes:
    """
    Формирует блок для режима CTR.

    Первые 8 байт занимают nonce, оставшиеся 8 байт содержат счётчик
    в представлении big-endian.
    """
    return nonce + counter.to_bytes(8, byteorder="big")


def encrypt_data(cipher: AES, data: bytes) -> bytes:
    """Шифрует данные в выбранном режиме работы."""
    mode = cipher.mode
    if mode == "ECB":
        padded = apply_padding(data, cipher.padding)
        return b"".join(cipher.encrypt_block(block) for block in split_blocks(padded))
    if mode == "CBC":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима CBC требуется IV длиной 16 байт.")
        padded = apply_padding(data, cipher.padding)
        result = []
        previous = cipher.iv
        for block in split_blocks(padded):
            encrypted = cipher.encrypt_block(xor_bytes(block, previous))
            result.append(encrypted)
            previous = encrypted
        return b"".join(result)
    if mode == "CFB":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима CFB требуется IV длиной 16 байт.")
        result = []
        previous = cipher.iv
        for block in split_blocks(data):
            gamma = cipher.encrypt_block(previous)
            chunk = xor_bytes(block, gamma[:len(block)])
            result.append(chunk)
            previous = chunk if len(chunk) == BLOCK_SIZE else previous[:BLOCK_SIZE - len(chunk)] + chunk
        return b"".join(result)
    if mode == "OFB":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима OFB требуется IV длиной 16 байт.")
        result = []
        stream = cipher.iv
        for block in split_blocks(data):
            stream = cipher.encrypt_block(stream)
            result.append(xor_bytes(block, stream[:len(block)]))
        return b"".join(result)
    if mode == "CTR":
        if len(cipher.iv) != 8:
            raise ValueError("Для режима CTR требуется nonce длиной 8 байт.")
        result = []
        counter = 0
        for block in split_blocks(data):
            gamma = cipher.encrypt_block(build_ctr_block(cipher.iv, counter))
            result.append(xor_bytes(block, gamma[:len(block)]))
            counter += 1
        return b"".join(result)
    raise ValueError(f"Неподдерживаемый режим: {mode}")


def decrypt_data(cipher: AES, data: bytes) -> bytes:
    """Расшифровывает данные в выбранном режиме работы."""
    mode = cipher.mode
    if mode == "ECB":
        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("Длина шифртекста для ECB должна быть кратна 16 байтам.")
        decrypted = b"".join(cipher.decrypt_block(block) for block in split_blocks(data))
        return remove_padding(decrypted, cipher.padding)
    if mode == "CBC":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима CBC требуется IV длиной 16 байт.")
        if len(data) % BLOCK_SIZE != 0:
            raise ValueError("Длина шифртекста для CBC должна быть кратна 16 байтам.")
        result = []
        previous = cipher.iv
        for block in split_blocks(data):
            result.append(xor_bytes(cipher.decrypt_block(block), previous))
            previous = block
        return remove_padding(b"".join(result), cipher.padding)
    if mode == "CFB":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима CFB требуется IV длиной 16 байт.")
        result = []
        previous = cipher.iv
        for block in split_blocks(data):
            gamma = cipher.encrypt_block(previous)
            chunk = xor_bytes(block, gamma[:len(block)])
            result.append(chunk)
            previous = block if len(block) == BLOCK_SIZE else previous[:BLOCK_SIZE - len(block)] + block
        return b"".join(result)
    if mode == "OFB":
        if len(cipher.iv) != BLOCK_SIZE:
            raise ValueError("Для режима OFB требуется IV длиной 16 байт.")
        result = []
        stream = cipher.iv
        for block in split_blocks(data):
            stream = cipher.encrypt_block(stream)
            result.append(xor_bytes(block, stream[:len(block)]))
        return b"".join(result)
    if mode == "CTR":
        if len(cipher.iv) != 8:
            raise ValueError("Для режима CTR требуется nonce длиной 8 байт.")
        result = []
        counter = 0
        for block in split_blocks(data):
            gamma = cipher.encrypt_block(build_ctr_block(cipher.iv, counter))
            result.append(xor_bytes(block, gamma[:len(block)]))
            counter += 1
        return b"".join(result)
    raise ValueError(f"Неподдерживаемый режим: {mode}")
