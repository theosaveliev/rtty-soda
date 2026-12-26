from typing import TYPE_CHECKING

from nacl import encoding
from nacl import public

if TYPE_CHECKING:
    from nacl import utils


__all__ = ["decrypt", "encrypt"]


def encrypt(
    private_key: public.PrivateKey,
    public_key: public.PublicKey,
    plaintext: bytes,
) -> utils.EncryptedMessage:
    box = public.Box(private_key, public_key)
    return box.encrypt(plaintext, encoder=encoding.RawEncoder)


def decrypt(
    private_key: public.PrivateKey,
    public_key: public.PublicKey,
    ciphertext: bytes,
) -> bytes:
    box = public.Box(private_key, public_key)
    return box.decrypt(ciphertext, encoder=encoding.RawEncoder)
