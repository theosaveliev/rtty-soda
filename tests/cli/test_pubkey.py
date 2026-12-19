from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from rtty_soda.cli.main import cli

if TYPE_CHECKING:
    from pathlib import Path


def test_pubkey(private_key_b64_file: Path, public_key_b64: str) -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli, ["pubkey", "--encoding", "base64", str(private_key_b64_file)]
    )

    assert result.exit_code == 0, result.output
    assert result.stdout == public_key_b64


@pytest.mark.slow
def test_pubkey_protected(
    private_key_b64_protected_file: Path, password: str, public_key_b64: str
) -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "pubkey",
            "--encoding",
            "base64",
            "--key-passphrase",
            password,
            str(private_key_b64_protected_file),
        ],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout == public_key_b64
