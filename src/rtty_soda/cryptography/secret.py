from typing import TYPE_CHECKING

from nacl import encoding
from nacl import secret

if TYPE_CHECKING:
    from nacl import utils

__all__ = ["decrypt", "encrypt"]


def encrypt(key: bytes, data: bytes) -> utils.EncryptedMessage:
    box = secret.SecretBox(key, encoding.RawEncoder)
    return box.encrypt(data, encoder=encoding.RawEncoder)


def decrypt(key: bytes, data: bytes) -> bytes:
    box = secret.SecretBox(key, encoding.RawEncoder)
    return box.decrypt(data, encoder=encoding.RawEncoder)
