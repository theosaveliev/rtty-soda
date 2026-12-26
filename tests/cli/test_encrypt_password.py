from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from rtty_soda.archivers import ARCHIVERS
from rtty_soda.cli.main import cli
from rtty_soda.encoders import ENCODERS
from rtty_soda.encoders import scsu_encode

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.slow
@pytest.mark.parametrize("text", [True, False])
@pytest.mark.parametrize("data_encoding", ENCODERS.keys())
@pytest.mark.parametrize("compression", ARCHIVERS.keys())
def test_encrypt_password(
    password_file: Path,
    message_text: str,
    message_text_file: Path,
    message_bytes: bytes,
    message_bytes_file: Path,
    text: bool,
    data_encoding: str,
    compression: str,
    tmp_path: Path,
) -> None:
    message = message_text.encode("utf-8") if text else message_bytes
    message_file = message_text_file if text else message_bytes_file
    encrypted_file = tmp_path / "encrypted_file"

    options = [
        "--kdf-profile",
        "interactive",
        "--data-encoding",
        data_encoding,
        "--compression",
        compression,
    ]

    if text:
        options.append("--text")

    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "encrypt-password",
            str(password_file),
            str(message_file),
            *options,
            "--output-file",
            str(encrypted_file),
        ],
    )

    assert result.exit_code == 0, result.output

    if data_encoding == "binary" and compression == "raw":
        encrypted = encrypted_file.read_bytes()
        plaintext = scsu_encode(message_text) if text else message_bytes
        assert encrypted != plaintext

    result = runner.invoke(
        cli,
        ["decrypt-password", str(password_file), str(encrypted_file), *options],
    )

    assert result.exit_code == 0, result.output
    assert result.stdout_bytes == message
