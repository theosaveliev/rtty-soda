import string
import re
from re import Pattern
from typing import ClassVar

from gmpy2 import mpz

__all__ = ["EncoderBase"]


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

        if cls.base < 2 or cls.base > 62:
            raise ValueError("Base must be 2-62")

        if len(set(cls.alphabet)) != cls.base:
            raise ValueError("Duplicate symbols in alphabet")

        cls.zero = cls.alphabet[0]
        cls.valid_pattern = re.compile(f"[{re.escape(cls.alphabet)}]*")

        if cls.base <= 36:
            gmp_alpha = string.digits + string.ascii_lowercase
        else:
            gmp_alpha = string.digits + string.ascii_uppercase + string.ascii_lowercase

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

        count = len(data) - len(data.lstrip(b"\x00"))
        number = mpz.from_bytes(data, byteorder="big", signed=False)

        if number == 0:
            return cls.zero.encode("utf-8") * count

        encoded = cls.zero * count + cls.mpz_to_base(number)
        return encoded.encode("utf-8")

    @classmethod
    def decode_data(cls, data: bytes) -> bytes:
        data_str = data.decode("utf-8", errors="strict")

        if cls.valid_pattern.fullmatch(data_str) is None:
            raise ValueError("Invalid character")

        stripped = data_str.lstrip(cls.zero)
        count = len(data_str) - len(stripped)

        if stripped:
            number = cls.base_to_mpz(stripped)
            byte_len = (number.bit_length() + 7) // 8
            decoded = number.to_bytes(byte_len, byteorder="big", signed=False)
        else:
            decoded = b""

        return b"\x00" * count + decoded
