import pytest
from click.testing import CliRunner
from nacl.public import PrivateKey

from rtty_soda.cli.main import cli
from rtty_soda.cryptography.key_protection import unprotect
from rtty_soda.encoders import ENCODERS


@pytest.mark.parametrize("encoding", ENCODERS.keys())
def test_genkey(encoding: str) -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["genkey", "--encoding", encoding])

    assert result.exit_code == 0, result.output
    encoder = ENCODERS[encoding]

    if encoder is not None:
        key = encoder.decode(result.stdout_bytes)
    else:
        key = result.stdout_bytes

    assert len(key) == PrivateKey.SIZE


@pytest.mark.slow
def test_genkey_protected(password: str) -> None:
    encoding = "base64"
    encoder = ENCODERS[encoding]
    assert encoder is not None

    runner = CliRunner()
    result = runner.invoke(
        cli, ["genkey", "--key-passphrase", password, "--encoding", encoding]
    )

    assert result.exit_code == 0, result.output

    protected = encoder.decode(result.stdout_bytes)
    key = unprotect(protected, password)

    assert len(key) == PrivateKey.SIZE
