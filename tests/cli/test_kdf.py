from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from rtty_soda.cli.main import cli
from rtty_soda.cryptography.key_protection import unprotect
from rtty_soda.encoders import ENCODERS

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.slow
def test_kdf(password_file: Path, private_key_b64: str) -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "kdf",
            "--encoding",
            "base64",
            "--profile",
            "interactive",
            str(password_file),
        ],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout == private_key_b64


@pytest.mark.slow
def test_kdf_protected(
    password: str, password_file: Path, private_key_b64: str
) -> None:
    encoding = "base64"
    encoder = ENCODERS[encoding]
    assert encoder is not None

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "kdf",
            "--encoding",
            encoding,
            "--profile",
            "interactive",
            "--key-passphrase",
            password,
            str(password_file),
        ],
    )

    assert result.exit_code == 0, result.output

    protected = encoder.decode(result.stdout_bytes)
    key = unprotect(protected, password)
    expected = encoder.decode(private_key_b64.encode("utf-8"))

    assert key == expected
