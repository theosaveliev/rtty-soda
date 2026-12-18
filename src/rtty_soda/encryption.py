from typing import TYPE_CHECKING

from nacl.public import PrivateKey, PublicKey

from .cryptography import public, secret
from .keys import derive_key, unprotect

if TYPE_CHECKING:
    from .cryptography.kdf import KdfProfile

__all__ = [
    "decrypt_password",
    "decrypt_public",
    "decrypt_secret",
    "encrypt_password",
    "encrypt_public",
    "encrypt_secret",
]


def encrypt_public(
    private_key: bytes, public_key: bytes, message: bytes, passphrase: str | None = None
) -> bytes:
    if passphrase is not None:
        private_key = unprotect(private_key, passphrase)

    priv_key = PrivateKey(private_key)
    pub_key = PublicKey(public_key)

    return public.encrypt(priv_key, pub_key, message)


def encrypt_secret(
    secret_key: bytes, message: bytes, passphrase: str | None = None
) -> bytes:
    if passphrase is not None:
        secret_key = unprotect(secret_key, passphrase)

    return secret.encrypt(secret_key, message)


def encrypt_password(password: str, message: bytes, kdf_profile: KdfProfile) -> bytes:
    secret_key = derive_key(password, kdf_profile)
    return secret.encrypt(secret_key, message)


def decrypt_public(
    private_key: bytes, public_key: bytes, message: bytes, passphrase: str | None = None
) -> bytes:
    if passphrase is not None:
        private_key = unprotect(private_key, passphrase)

    priv_key = PrivateKey(private_key)
    pub_key = PublicKey(public_key)

    return public.decrypt(priv_key, pub_key, message)


def decrypt_secret(
    secret_key: bytes, message: bytes, passphrase: str | None = None
) -> bytes:
    if passphrase is not None:
        secret_key = unprotect(secret_key, passphrase)

    return secret.decrypt(secret_key, message)


def decrypt_password(password: str, message: bytes, kdf_profile: KdfProfile) -> bytes:
    secret_key = derive_key(password, kdf_profile)
    return secret.decrypt(secret_key, message)
