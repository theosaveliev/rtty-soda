import re
import string
from re import Pattern
from typing import ClassVar

from gmpy2 import mpz

__all__ = ["EncoderBase"]

MIN_BASE = 2
MAX_BASE = 62
MAX_CASE_INSENSITIVE_BASE = 36


class EncoderBase:
    alphabet: ClassVar[str]
    base: ClassVar[int]
    zero: ClassVar[str]
    valid_pattern: ClassVar[Pattern[str]]
    to_gmp_table: ClassVar[dict[int, int]]
    from_gmp_table: ClassVar[dict[int, int]]

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        cls.base = len(cls.alphabet)

        if cls.base < MIN_BASE or cls.base > MAX_BASE:
            raise ValueError(f"Base must be {MIN_BASE}-{MAX_BASE}")

        if len(set(cls.alphabet)) != cls.base:
            raise ValueError("Duplicate symbols in alphabet")

        cls.zero = cls.alphabet[0]
        cls.valid_pattern = re.compile(
            f"({re.escape(cls.zero)}*)[{re.escape(cls.alphabet)}]*"
        )

        if cls.base <= MAX_CASE_INSENSITIVE_BASE:
            gmp_alpha = string.digits + string.ascii_lowercase
        else:
            gmp_alpha = (
                string.digits + string.ascii_uppercase + string.ascii_lowercase
            )

        gmp_alpha = gmp_alpha[: cls.base]
        cls.to_gmp_table = str.maketrans(cls.alphabet, gmp_alpha)
        cls.from_gmp_table = str.maketrans(gmp_alpha, cls.alphabet)

    @classmethod
    def mpz_to_base(cls, number: mpz) -> str:
        native = number.digits(cls.base)
        return native.translate(cls.from_gmp_table)

    @classmethod
    def base_to_mpz(cls, data: str) -> mpz:
        native = data.translate(cls.to_gmp_table)
        return mpz(native, cls.base)

    @classmethod
    def encode_data(cls, data: bytes) -> bytes:
        if not data:
            return b""

        number = mpz.from_bytes(data, byteorder="big", signed=False)
        byte_length = (number.bit_length() + 7) // 8
        count = len(data) - byte_length
        encoded = cls.zero * count

        if number:
            encoded += cls.mpz_to_base(number)

        return encoded.encode("utf-8")

    @classmethod
    def decode_data(cls, data: bytes) -> bytes:
        data_str = data.decode("utf-8", errors="strict")

        match = cls.valid_pattern.fullmatch(data_str)
        if match is None:
            raise ValueError("Invalid character")

        count = match.end(1)

        if count == len(data_str):
            decoded = b""
        else:
            number = cls.base_to_mpz(data_str)
            byte_len = (number.bit_length() + 7) // 8
            decoded = number.to_bytes(byte_len, byteorder="big", signed=False)

        return b"\x00" * count + decoded
