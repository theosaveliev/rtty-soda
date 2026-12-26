from typing import TYPE_CHECKING

from rtty_soda.cryptography import kdf
from rtty_soda.cryptography import secret

if TYPE_CHECKING:
    from nacl import public

__all__ = ["KEY_PROTECTION_PROFILE", "protect", "unprotect"]

KEY_PROTECTION_PROFILE = kdf.KDF_PROFILES["sensitive"]


def protect(key_material: public.PrivateKey | bytes, passphrase: str) -> bytes:
    skey = kdf.kdf(passphrase.encode("utf-8"), KEY_PROTECTION_PROFILE)
    return secret.encrypt(skey, bytes(key_material))


def unprotect(protected_key: bytes, passphrase: str) -> bytes:
    skey = kdf.kdf(passphrase.encode("utf-8"), KEY_PROTECTION_PROFILE)
    return secret.decrypt(skey, protected_key)
