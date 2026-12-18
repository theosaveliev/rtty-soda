from typing import TYPE_CHECKING

from nacl.public import PrivateKey

from .cryptography import kdf, secret

if TYPE_CHECKING:
    from .cryptography.kdf import KdfProfile

__all__ = [
    "KEY_PROTECTION_PROFILE",
    "derive_key",
    "derive_protected",
    "genkey",
    "protect",
    "pubkey",
    "unprotect",
]

KEY_PROTECTION_PROFILE = kdf.KDF_PROFILES["sensitive"]


def derive_key(password: str, kdf_profile: KdfProfile) -> bytes:
    return kdf.kdf(password.encode("utf-8"), kdf_profile)


def protect(key_material: bytes, passphrase: str) -> bytes:
    skey = derive_key(passphrase, KEY_PROTECTION_PROFILE)
    return secret.encrypt(skey, key_material)


def unprotect(protected_key: bytes, passphrase: str) -> bytes:
    skey = derive_key(passphrase, KEY_PROTECTION_PROFILE)
    return secret.decrypt(skey, protected_key)


def genkey(passphrase: str | None = None) -> bytes:
    priv_bytes = bytes(PrivateKey.generate())

    if passphrase is not None:
        return protect(priv_bytes, passphrase)

    return priv_bytes


def pubkey(private_key: bytes, passphrase: str | None = None) -> bytes:
    if passphrase is not None:
        private_key = unprotect(private_key, passphrase)

    priv_key = PrivateKey(private_key)
    return bytes(priv_key.public_key)


def derive_protected(
    password: str, kdf_profile: KdfProfile, passphrase: str | None = None
) -> bytes:
    key_bytes = derive_key(password, kdf_profile)

    if passphrase is not None:
        return protect(key_bytes, passphrase)

    return key_bytes
