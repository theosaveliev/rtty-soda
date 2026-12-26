import base64
import hashlib

import nacl.exceptions
import nacl.public
import pytest
from nacl.pwhash import argon2id

from rtty_soda.cryptography import kdf
from rtty_soda.cryptography import key_protection
from rtty_soda.cryptography import public
from rtty_soda.cryptography import secret

MESSAGE = "\x00qwe йцу\xff".encode()


def test_public() -> None:
    sender = nacl.public.PrivateKey.generate()
    recipient = nacl.public.PrivateKey.generate()
    wrong_recipient = nacl.public.PrivateKey.generate()

    encrypted = public.encrypt(sender, recipient.public_key, MESSAGE)
    corrupted = encrypted[:-1] + bytes([encrypted[-1] ^ 1])

    assert encrypted != MESSAGE
    assert public.decrypt(recipient, sender.public_key, encrypted) == MESSAGE

    with pytest.raises(nacl.exceptions.CryptoError):
        public.decrypt(recipient, sender.public_key, corrupted)

    with pytest.raises(nacl.exceptions.CryptoError):
        public.decrypt(wrong_recipient, sender.public_key, encrypted)


def test_secret() -> None:
    key = bytes(range(32))
    wrong_key = bytes(reversed(range(32)))

    encrypted = secret.encrypt(key, MESSAGE)
    corrupted = encrypted[:-1] + bytes([encrypted[-1] ^ 1])

    assert encrypted != MESSAGE
    assert secret.decrypt(key, encrypted) == MESSAGE

    with pytest.raises(nacl.exceptions.CryptoError):
        secret.decrypt(key, corrupted)

    with pytest.raises(nacl.exceptions.CryptoError):
        secret.decrypt(wrong_key, encrypted)


@pytest.mark.parametrize("password", [b"", b"password", "пароль".encode()])
def test_hash_salt(password: bytes) -> None:
    expected = hashlib.blake2b(
        password, digest_size=argon2id.SALTBYTES
    ).digest()

    assert kdf.hash_salt(password) == expected


@pytest.mark.slow
@pytest.mark.parametrize(
    ("password", "expected"),
    [
        (b"", b"4SZm/GJb1qAysRkhgt46cGdYj/Bgf+SKqvKs8ZeugoM="),
        (b"password", b"Mrx2179LZbFoAuSxAe0StC3TsyivNw17w1WKsS1pjhQ="),
        ("пароль".encode(), b"IGcoG0VIavpDOh1aR5ajJ1wPSXBpXzvdOar++dBbVlQ="),
    ],
)
def test_kdf(password: bytes, expected: bytes) -> None:
    result = kdf.kdf(password, kdf.KDF_PROFILES["interactive"])

    assert result == base64.b64decode(expected)


@pytest.mark.slow
def test_key_protection() -> None:
    key = bytes(nacl.public.PrivateKey.generate())

    protected = key_protection.protect(key, "qwe")

    assert protected != key
    assert key_protection.unprotect(protected, "qwe") == key
    assert (
        kdf.KDF_PROFILES["sensitive"] == key_protection.KEY_PROTECTION_PROFILE
    )
