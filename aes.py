"""Самостоятельная реализация блочного шифра AES на Python."""

from __future__ import annotations

import logging
import sys
from copy import deepcopy
from typing import Iterable


logger = logging.getLogger(__name__)


class AES:
    """
    Реализация AES-128, AES-192 и AES-256 без готовых криптографических библиотек.

    Объект создаётся на основе словаря `config`. Для совместимости поддерживаются
    два варианта имён параметров:

    1. `key`, `key_size`, `iv`, `mode`, `padding`
    2. `aes_key`, `aes_key_size`, `aes_iv`, `aes_mode`, `aes_padding`

    Внутри класс хранит:
    - матрицу прямого преобразования столбцов;
    - матрицу обратного преобразования столбцов;
    - вектор аффинного преобразования;
    - S-box и обратный S-box;
    - набор раундовых ключей.
    """

    AES_BLOCK_SIZE = 16
    NB = 4

    # Матрица для MixColumns при шифровании.
    MIX_COLUMNS_MATRIX = (
        (0x02, 0x03, 0x01, 0x01),
        (0x01, 0x02, 0x03, 0x01),
        (0x01, 0x01, 0x02, 0x03),
        (0x03, 0x01, 0x01, 0x02),
    )

    # Обратная матрица для InvMixColumns при расшифровании.
    INV_MIX_COLUMNS_MATRIX = (
        (0x0E, 0x0B, 0x0D, 0x09),
        (0x09, 0x0E, 0x0B, 0x0D),
        (0x0D, 0x09, 0x0E, 0x0B),
        (0x0B, 0x0D, 0x09, 0x0E),
    )

    # Матрица прямого аффинного преобразования, заданная строками-битмасками.
    AFFINE_MATRIX = (
        0b11110001,
        0b11111000,
        0b01111100,
        0b00111110,
        0b00011111,
        0b10001111,
        0b11000111,
        0b11100011,
    )

    # Матрица обратного аффинного преобразования.
    INV_AFFINE_MATRIX = (
        0b10100100,
        0b01010010,
        0b00101001,
        0b10010100,
        0b01001010,
        0b00100101,
        0b10010010,
        0b01001001,
    )

    # Вектор аффинного преобразования для S-box.
    AFFINE_VECTOR = 0x63

    S_BOX = (
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B,
        0xFE, 0xD7, 0xAB, 0x76, 0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
        0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0, 0xB7, 0xFD, 0x93, 0x26,
        0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2,
        0xEB, 0x27, 0xB2, 0x75, 0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
        0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84, 0x53, 0xD1, 0x00, 0xED,
        0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F,
        0x50, 0x3C, 0x9F, 0xA8, 0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
        0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2, 0xCD, 0x0C, 0x13, 0xEC,
        0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14,
        0xDE, 0x5E, 0x0B, 0xDB, 0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
        0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79, 0xE7, 0xC8, 0x37, 0x6D,
        0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F,
        0x4B, 0xBD, 0x8B, 0x8A, 0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
        0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E, 0xE1, 0xF8, 0x98, 0x11,
        0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F,
        0xB0, 0x54, 0xBB, 0x16,
    )

    INV_S_BOX = (
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E,
        0x81, 0xF3, 0xD7, 0xFB, 0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87,
        0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB, 0x54, 0x7B, 0x94, 0x32,
        0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
        0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49,
        0x6D, 0x8B, 0xD1, 0x25, 0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16,
        0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92, 0x6C, 0x70, 0x48, 0x50,
        0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
        0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05,
        0xB8, 0xB3, 0x45, 0x06, 0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02,
        0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B, 0x3A, 0x91, 0x11, 0x41,
        0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
        0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8,
        0x1C, 0x75, 0xDF, 0x6E, 0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89,
        0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B, 0xFC, 0x56, 0x3E, 0x4B,
        0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
        0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59,
        0x27, 0x80, 0xEC, 0x5F, 0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D,
        0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF, 0xA0, 0xE0, 0x3B, 0x4D,
        0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63,
        0x55, 0x21, 0x0C, 0x7D,
    )

    RCON = (
        0x00,
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
        0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A,
    )

    def __init__(self, config: dict) -> None:
        """Инициализирует параметры AES и подготавливает раундовые ключи."""
        logger.debug("Начата инициализация объекта AES.")

        self.key = self.__read_key(config)
        self.key_size = self.__read_key_size(config)
        self.mode = self.__read_text_option(config, "mode", "aes_mode", "ECB").upper()
        self.padding = self.__read_text_option(config, "padding", "aes_padding", "pkcs7").lower()
        self.iv = self.__read_iv(config)

        expected_key_length = self.key_size // 8
        if len(self.key) != expected_key_length:
            logger.error(
                "Неверная длина ключа: ожидалось %d байт, получено %d байт.",
                expected_key_length,
                len(self.key),
            )
            raise ValueError("Длина ключа не соответствует выбранному размеру AES.")

        self._nk = expected_key_length // 4
        self._nr = self._nk + 6
        self.round_keys = self.__expand_key()

        logger.info(
            "AES инициализирован: режим=%s, размер ключа=%d бит, раундов=%d.",
            self.mode,
            self.key_size,
            self._nr,
        )

    def encrypt_block(self, block: bytes) -> bytes:
        """Шифрует один блок длиной 16 байт."""
        if len(block) != self.AES_BLOCK_SIZE:
            raise ValueError("Для encrypt_block требуется блок ровно 16 байт.")

        state = self.__bytes_to_state(block)
        state = self.__add_round_key(state, 0)

        for round_index in range(1, self._nr):
            state = self.__sub_bytes(state)
            state = self.__shift_rows(state)
            state = self.__mix_columns(state)
            state = self.__add_round_key(state, round_index)

        state = self.__sub_bytes(state)
        state = self.__shift_rows(state)
        state = self.__add_round_key(state, self._nr)
        return self.__state_to_bytes(state)

    def decrypt_block(self, block: bytes) -> bytes:
        """Расшифровывает один блок длиной 16 байт."""
        if len(block) != self.AES_BLOCK_SIZE:
            raise ValueError("Для decrypt_block требуется блок ровно 16 байт.")

        state = self.__bytes_to_state(block)
        state = self.__add_round_key(state, self._nr)

        for round_index in range(self._nr - 1, 0, -1):
            state = self.__inv_shift_rows(state)
            state = self.__inv_sub_bytes(state)
            state = self.__add_round_key(state, round_index)
            state = self.__inv_mix_columns(state)

        state = self.__inv_shift_rows(state)
        state = self.__inv_sub_bytes(state)
        state = self.__add_round_key(state, 0)
        return self.__state_to_bytes(state)

    def encrypt_file(self, data: bytearray) -> bytearray:
        """
        Поблочно шифрует массив байтов.

        Метод оставлен как учебная обёртка: он полезен для автономного вызова
        из других скриптов, но основная обработка режимов в проекте вынесена
        в `modes.py`.
        """
        if len(data) % self.AES_BLOCK_SIZE != 0:
            raise ValueError("Для encrypt_file длина данных должна быть кратна 16 байтам.")

        output = bytearray()
        for index in range(0, len(data), self.AES_BLOCK_SIZE):
            block = bytes(data[index:index + self.AES_BLOCK_SIZE])
            output.extend(self.encrypt_block(block))
        return output

    def decrypt_file(self, data: bytearray) -> bytearray:
        """Поблочно расшифровывает массив байтов без снятия дополнения."""
        if len(data) % self.AES_BLOCK_SIZE != 0:
            raise ValueError("Для decrypt_file длина данных должна быть кратна 16 байтам.")

        output = bytearray()
        for index in range(0, len(data), self.AES_BLOCK_SIZE):
            block = bytes(data[index:index + self.AES_BLOCK_SIZE])
            output.extend(self.decrypt_block(block))
        return output

    def __expand_key(self) -> list[list[int]]:
        """
        Выполняет развёртывание ключа и формирует таблицу слов раундовых ключей.

        Каждое слово содержит 4 байта. Всего требуется `4 * (N_r + 1)` слов,
        где `N_r` зависит от длины исходного ключа.
        """
        words = [list(self.key[index:index + 4]) for index in range(0, len(self.key), 4)]
        total_words = self.NB * (self._nr + 1)

        for index in range(self._nk, total_words):
            temp = words[index - 1][:]
            if index % self._nk == 0:
                temp = self.__sub_word(self.__rot_word(temp))
                temp[0] ^= self.RCON[index // self._nk]
            elif self._nk == 8 and index % self._nk == 4:
                temp = self.__sub_word(temp)
            words.append([words[index - self._nk][pos] ^ temp[pos] for pos in range(4)])

        logger.debug("Развёртывание ключа завершено, построено %d слов.", len(words))
        return words

    def __add_round_key(self, state: list[list[int]], round_index: int) -> list[list[int]]:
        """Складывает состояние с раундовым ключом по XOR."""
        new_state = deepcopy(state)
        round_words = self.round_keys[round_index * self.NB:(round_index + 1) * self.NB]

        for column in range(4):
            for row in range(4):
                new_state[row][column] ^= round_words[column][row]
        return new_state

    def __sub_bytes(self, state: list[list[int]]) -> list[list[int]]:
        """Заменяет каждый байт через таблицу S-box."""
        new_state = deepcopy(state)
        for row in range(4):
            for column in range(4):
                new_state[row][column] = self.S_BOX[state[row][column]]
        return new_state

    def __inv_sub_bytes(self, state: list[list[int]]) -> list[list[int]]:
        """Выполняет обратную замену байтов через обратный S-box."""
        new_state = deepcopy(state)
        for row in range(4):
            for column in range(4):
                new_state[row][column] = self.INV_S_BOX[state[row][column]]
        return new_state

    def __shift_rows(self, state: list[list[int]]) -> list[list[int]]:
        """Циклически сдвигает строки влево на номер строки."""
        new_state = deepcopy(state)
        for row in range(1, 4):
            new_state[row] = state[row][row:] + state[row][:row]
        return new_state

    def __inv_shift_rows(self, state: list[list[int]]) -> list[list[int]]:
        """Циклически сдвигает строки вправо на номер строки."""
        new_state = deepcopy(state)
        for row in range(1, 4):
            new_state[row] = state[row][-row:] + state[row][:-row]
        return new_state

    def __mix_columns(self, state: list[list[int]]) -> list[list[int]]:
        """Преобразует столбцы по фиксированной матрице MixColumns."""
        return self.__mix_columns_by_matrix(state, self.MIX_COLUMNS_MATRIX)

    def __inv_mix_columns(self, state: list[list[int]]) -> list[list[int]]:
        """Выполняет обратное преобразование столбцов."""
        return self.__mix_columns_by_matrix(state, self.INV_MIX_COLUMNS_MATRIX)

    def __mix_columns_by_matrix(
        self,
        state: list[list[int]],
        matrix: tuple[tuple[int, ...], ...],
    ) -> list[list[int]]:
        """Умножает каждый столбец состояния на указанную матрицу в GF(2^8)."""
        new_state = deepcopy(state)
        for column in range(4):
            values = [state[row][column] for row in range(4)]
            for row in range(4):
                new_state[row][column] = (
                    self.__gf_mul(matrix[row][0], values[0])
                    ^ self.__gf_mul(matrix[row][1], values[1])
                    ^ self.__gf_mul(matrix[row][2], values[2])
                    ^ self.__gf_mul(matrix[row][3], values[3])
                )
        return new_state

    @staticmethod
    def __bytes_to_state(block: bytes) -> list[list[int]]:
        """Преобразует 16-байтовый блок в матрицу состояния 4x4 по столбцам."""
        return [[block[4 * column + row] for column in range(4)] for row in range(4)]

    @staticmethod
    def __state_to_bytes(state: list[list[int]]) -> bytes:
        """Преобразует матрицу состояния 4x4 обратно в 16 байт."""
        return bytes(state[row][column] for column in range(4) for row in range(4))

    @classmethod
    def __sub_word(cls, word: Iterable[int]) -> list[int]:
        """Применяет S-box к каждому байту слова длиной 4 байта."""
        return [cls.S_BOX[value] for value in word]

    @staticmethod
    def __rot_word(word: Iterable[int]) -> list[int]:
        """Циклически сдвигает слово влево на один байт."""
        word_list = list(word)
        return word_list[1:] + word_list[:1]

    @staticmethod
    def __gf_mul(left: int, right: int) -> int:
        """Умножает два байта в поле GF(2^8) по модулю 0x11B."""
        result = 0
        a = left
        b = right
        for _ in range(8):
            if b & 1:
                result ^= a
            carry = a & 0x80
            a = (a << 1) & 0xFF
            if carry:
                a ^= 0x1B
            b >>= 1
        return result

    @classmethod
    def __gf_pow(cls, value: int, power: int) -> int:
        """Возводит элемент поля GF(2^8) в степень методом быстрого возведения."""
        result = 1
        base = value
        degree = power
        while degree > 0:
            if degree & 1:
                result = cls.__gf_mul(result, base)
            base = cls.__gf_mul(base, base)
            degree >>= 1
        return result

    @classmethod
    def __gf_inv(cls, value: int) -> int:
        """Находит мультипликативную инверсию байта в GF(2^8)."""
        if value == 0:
            return 0
        return cls.__gf_pow(value, 254)

    @classmethod
    def affine_substitution(cls, value: int) -> int:
        """
        Публичная учебная функция аффинного преобразования для одного байта.

        В основной логике шифрования используются готовые таблицы S-box, но
        отдельный метод полезен для демонстрации математической части AES.
        """
        inverse = cls.__gf_inv(value)
        return cls.__affine_transform(inverse, cls.AFFINE_MATRIX, cls.AFFINE_VECTOR)

    @classmethod
    def inverse_affine_substitution(cls, value: int) -> int:
        """Публичная учебная функция обратного аффинного преобразования."""
        intermediate = cls.__affine_transform(value ^ cls.AFFINE_VECTOR, cls.INV_AFFINE_MATRIX, 0x00)
        return cls.__gf_inv(intermediate)

    @staticmethod
    def __affine_transform(value: int, matrix: tuple[int, ...], vector: int) -> int:
        """Выполняет аффинное преобразование байта над GF(2)."""
        result = 0
        for row in range(8):
            scalar = ((matrix[row] & value).bit_count()) % 2
            vector_bit = (vector >> (7 - row)) & 1
            result |= (scalar ^ vector_bit) << (7 - row)
        return result

    @staticmethod
    def __read_text_option(config: dict, primary_name: str, fallback_name: str, default: str) -> str:
        """Читает строковый параметр из конфигурации."""
        value = config.get(primary_name, config.get(fallback_name, default))
        return str(value)

    @staticmethod
    def __read_key(config: dict) -> bytes:
        """Извлекает ключ из конфигурации в бинарном виде."""
        key_value = config.get("key", config.get("aes_key", b""))
        if isinstance(key_value, bytes):
            return key_value
        if isinstance(key_value, str):
            text = key_value.strip()
            if text.startswith("hex:"):
                return bytes.fromhex(text[4:])
            return text.encode("utf-8")
        logger.error("Ключ задан в неподдерживаемом формате.")
        raise ValueError("Не удалось прочитать ключ из конфигурации.")

    @staticmethod
    def __read_key_size(config: dict) -> int:
        """Извлекает размер ключа и проверяет допустимые значения."""
        value = config.get("key_size", config.get("aes_key_size", 0))
        try:
            key_size = int(value)
        except (TypeError, ValueError) as error:
            logger.error("Размер ключа должен быть числом: %s", value)
            raise ValueError("Некорректный размер ключа.") from error

        if key_size not in (128, 192, 256):
            logger.error("Поддерживаются только ключи 128, 192 и 256 бит.")
            raise ValueError("Недопустимый размер ключа AES.")
        return key_size

    @staticmethod
    def __read_iv(config: dict) -> bytes:
        """Извлекает синхропосылку, если она присутствует."""
        iv_value = config.get("iv", config.get("aes_iv", b""))
        if isinstance(iv_value, bytes):
            return iv_value
        if isinstance(iv_value, str):
            text = iv_value.strip()
            if not text:
                return b""
            if text.startswith("hex:"):
                return bytes.fromhex(text[4:])
            return text.encode("utf-8")
        logger.error("IV задан в неподдерживаемом формате.")
        raise ValueError("Не удалось прочитать IV из конфигурации.")


def _self_check() -> int:
    """Минимальная автономная проверка корректности AES-128."""
    key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    plain = bytes.fromhex("00112233445566778899AABBCCDDEEFF")
    expected = bytes.fromhex("69C4E0D86A7B0430D8CDB78070B4C55A")

    cipher = AES(
        {
            "key": key,
            "key_size": 128,
            "mode": "ECB",
            "padding": "none",
            "iv": b"",
        }
    )
    encrypted = cipher.encrypt_block(plain)
    if encrypted != expected:
        logger.error("Самопроверка AES не пройдена.")
        return 1
    logger.info("Самопроверка AES успешно пройдена.")
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    sys.exit(_self_check())
