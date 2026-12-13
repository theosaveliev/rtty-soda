import math
import string
from typing import ClassVar

from gmpy2 import mpz

__all__ = ["EncoderBase"]

GMP_ALPHA36 = string.digits + string.ascii_lowercase
GMP_ALPHA62 = string.digits + string.ascii_uppercase + string.ascii_lowercase


class EncoderBase:
    alphabet: ClassVar[str]
    gmp_alphabet: ClassVar[str]
    to_gmp_table: ClassVar[dict[int, int]]
    from_gmp_table: ClassVar[dict[int, int]]
    base: ClassVar[int]
    zero: ClassVar[str]

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        cls.base = len(cls.alphabet)

        if cls.base < 2 or cls.base > len(GMP_ALPHA62):
            raise ValueError("Base must be 2-62")

        cls.zero = cls.alphabet[0]
        digits = GMP_ALPHA36 if cls.base <= len(GMP_ALPHA36) else GMP_ALPHA62
        cls.gmp_alphabet = digits[: cls.base]
        cls.to_gmp_table = str.maketrans(cls.alphabet, cls.gmp_alphabet)
        cls.from_gmp_table = str.maketrans(cls.gmp_alphabet, cls.alphabet)

    @classmethod
    def mpz_to_base(cls, number: mpz) -> str:
        native = number.digits(cls.base)
        return native.translate(cls.from_gmp_table)

    @classmethod
    def base_to_mpz(cls, data: str) -> mpz:
        native = data.translate(cls.to_gmp_table)
        return mpz(native, cls.base)

    @classmethod
    def encode(cls, data: bytes) -> str:
        if not data:
            return ""

        count = len(data) - len(data.lstrip(b"\x00"))
        number = mpz.from_bytes(data, byteorder="big", signed=False)

        if number == 0:
            return cls.zero * count

        return cls.zero * count + cls.mpz_to_base(number)

    @classmethod
    def decode(cls, data: str) -> bytes:
        if not set(data).issubset(cls.alphabet):
            raise ValueError("Invalid character")

        stripped = data.lstrip(cls.zero)
        count = len(data) - len(stripped)

        if stripped:
            number = cls.base_to_mpz(stripped)
            byte_len = math.ceil(number.bit_length() / 8)
            decoded = number.to_bytes(byte_len, byteorder="big", signed=False)
        else:
            decoded = b""

        return b"\x00" * count + decoded
