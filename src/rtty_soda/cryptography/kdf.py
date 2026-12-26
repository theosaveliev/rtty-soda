from nacl import encoding
from nacl import hash
from nacl import public
from nacl.pwhash import argon2id

__all__ = ["KDF_PROFILES", "KdfProfile", "hash_salt", "kdf"]

type KdfProfile = tuple[int, int]

KDF_PROFILES: dict[str, KdfProfile] = {
    "interactive": (
        argon2id.OPSLIMIT_INTERACTIVE,
        argon2id.MEMLIMIT_INTERACTIVE,
    ),
    "moderate": (argon2id.OPSLIMIT_MODERATE, argon2id.MEMLIMIT_MODERATE),
    "sensitive": (argon2id.OPSLIMIT_SENSITIVE, argon2id.MEMLIMIT_SENSITIVE),
}

SALT_MOD = b"""And here I solemnly protest I have no intention to vilify or
asperse any one; for though everything is copied from the book of nature, and
scarce a character or action produced which I have not taken from my own
observations or experience; yet I have used the utmost care to obscure the
persons by such different circumstances, degrees, and colors, that it will be
impossible to guess at them with any degree of certainty;
(c) Henry Fielding
"""


def hash_salt(salt: bytes) -> bytes:
    return hash.blake2b(
        data=salt,
        digest_size=argon2id.SALTBYTES,
        encoder=encoding.RawEncoder,
    )


def kdf(password: bytes, profile: KdfProfile) -> bytes:
    salt = hash_salt(password + SALT_MOD)
    ops, mem = profile
    return argon2id.kdf(
        size=public.PrivateKey.SIZE,
        password=password,
        salt=salt,
        opslimit=ops,
        memlimit=mem,
        encoder=encoding.RawEncoder,
    )
