import base64
import binascii
import string
from typing import ClassVar

from .encoder_base import EncoderBase
from .interfaces import Encoder

__all__ = ["ENCODERS"]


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


class Base85Encoder(Encoder):
    bytes_per_symbol: ClassVar[int] = 1

    @staticmethod
    def encode(data: bytes) -> bytes:
        return binascii.b2a_base85(data, alphabet=binascii.BASE85_ALPHABET)

    @staticmethod
    def decode(data: bytes) -> bytes:
        return binascii.a2b_base85(
            data, alphabet=binascii.BASE85_ALPHABET, canonical=True
        )


ENCODERS: dict[str, Encoder | None] = {
    "base10": Base10Encoder(),
    "base26": Base26Encoder(),
    "base31": Base31Encoder(),
    "base32": Base32Encoder(),
    "base36": Base36Encoder(),
    "base64": Base64Encoder(),
    "base85": Base85Encoder(),
    "binary": None,
}
