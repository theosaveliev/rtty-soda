from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from pathlib import Path


def write_text(directory: Path, name: str, content: str) -> Path:
    path = directory / name
    path.write_text(content, encoding="utf-8")
    return path


def write_bytes(directory: Path, name: str, content: bytes) -> Path:
    path = directory / name
    path.write_bytes(content)
    return path


@pytest.fixture
def password() -> str:
    """Return a password."""
    return "!@#$%^&*()_+'\"\\|?/<>,.~`№:;-={}[]"


@pytest.fixture
def password_file(password: str, tmp_path: Path) -> Path:
    """Return the path to the password file."""
    return write_text(tmp_path, "password", password)


@pytest.fixture
def private_key_b64() -> str:
    """Return the private key derived from the password with interactive profile."""
    return "9Iv8Q3WcDiHvLRCyHRKZZ1GwDq2JMfYpqtvUHoJknVM="


@pytest.fixture
def private_key_b64_file(private_key_b64: str, tmp_path: Path) -> Path:
    """Return the path to the private key file."""
    return write_text(tmp_path, "private_key_b64", private_key_b64)


@pytest.fixture
def private_key_b64_protected_file(tmp_path: Path) -> Path:
    """Return the path to the private key file protected with the password."""
    key = (
        "DPZgjOSDe9OhSxI+96KOyvbkgez3YhRk8d3QC2O3zRsJcul8Sy+paTJUzPwfDuRpWRti3sF"
        "/xHYLpt6Mv1qt57kFRCy+ZVUG"
    )

    return write_text(tmp_path, "private_key_b64_protected", key)


@pytest.fixture
def public_key_b64() -> str:
    """Return the public key for the private key."""
    return "V63KOllFKiBQYCRWFhxaBYGP/t/LDb+0yy3ZL+INrWc="


@pytest.fixture
def public_key_b64_file(public_key_b64: str, tmp_path: Path) -> Path:
    """Return the path to the public key file."""
    return write_text(tmp_path, "public_key_b64", public_key_b64)


@pytest.fixture
def message_text() -> str:
    """Return test message."""
    return "  qwe\tйцу\n\ntrailing spaces  "


@pytest.fixture
def message_text_file(message_text: str, tmp_path: Path) -> Path:
    """Return the path to the text message."""
    return write_text(tmp_path, "message_text", message_text)


@pytest.fixture
def message_bytes() -> bytes:
    """Return binary message."""
    return b"\x00\x01 \t\r\n\xff\xfe\x80"


@pytest.fixture
def message_bytes_file(message_bytes: bytes, tmp_path: Path) -> Path:
    """Return the path to the binary message."""
    return write_bytes(tmp_path, "message_bytes", message_bytes)
