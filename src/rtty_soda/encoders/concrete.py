import base64
import string
from typing import ClassVar

from .encoder import Encoder
from .encoder_base import EncoderBase

__all__ = [
    "Base10Encoder",
    "Base26Encoder",
    "Base31Encoder",
    "Base32Encoder",
    "Base36Encoder",
    "Base64Encoder",
    "decode_bytes",
    "encode_str",
]


def encode_str(data: str) -> bytes:
    return data.encode(encoding="utf-8", errors="strict")


def decode_bytes(data: bytes) -> str:
    return data.decode(encoding="utf-8", errors="strict")


class Base10Encoder(EncoderBase, Encoder):
    alphabet: ClassVar[str] = string.digits
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return Base10Encoder.encode_data(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return Base10Encoder.decode_data(data)


class Base26Encoder(EncoderBase, Encoder):
    alphabet: ClassVar[str] = string.ascii_uppercase
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return Base26Encoder.encode_data(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return Base26Encoder.decode_data(data)


class Base31Encoder(EncoderBase, Encoder):
    alphabet: ClassVar[str] = "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЬЫЭЮЯ"
    bytes_per_symbol: ClassVar[int] = 2

    @staticmethod
    def encode(data: bytes) -> bytes:
        return Base31Encoder.encode_data(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return Base31Encoder.decode_data(data)


class Base32Encoder(Encoder):
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return base64.b32encode(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return base64.b32decode(data)


class Base36Encoder(EncoderBase, Encoder):
    alphabet: ClassVar[str] = string.digits + string.ascii_uppercase
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return Base36Encoder.encode_data(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return Base36Encoder.decode_data(data)


class Base64Encoder(Encoder):
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return base64.b64encode(data)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return base64.b64decode(data)
