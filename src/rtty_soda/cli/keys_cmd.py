from typing import TYPE_CHECKING

import click
import nacl.public

from rtty_soda import encoded_io
from rtty_soda import encoders
from rtty_soda import fixed_formatter
from rtty_soda.cli import cli_options
from rtty_soda.cli import cli_reader
from rtty_soda.cli import cli_types
from rtty_soda.cli import cli_writer
from rtty_soda.cryptography import kdf
from rtty_soda.cryptography import key_protection

if TYPE_CHECKING:
    import pathlib

__all__ = ["genkey_cmd", "kdf_cmd", "pubkey_cmd"]


@click.command()
@cli_options.key_passphrase
@cli_options.short_key_encoding
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def genkey_cmd(
    key_passphrase: str | None,
    encoding: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Generate private/secret key."""
    key_bytes = bytes(nacl.public.PrivateKey.generate())

    if key_passphrase is not None:
        key_bytes = key_protection.protect(key_bytes, key_passphrase)

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        key_bytes, dest, encoders.ENCODERS[encoding], fixed, verbose
    )


@click.command()
@click.argument("private_key_file", type=cli_types.IN_PATH)
@cli_options.key_passphrase
@cli_options.short_key_encoding
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def pubkey_cmd(
    private_key_file: pathlib.Path,
    key_passphrase: str | None,
    encoding: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Get public key."""
    source = cli_reader.CliReader(private_key_file)
    private_bytes = encoded_io.read_encoded(source, encoders.ENCODERS[encoding])

    if key_passphrase is not None:
        private_bytes = key_protection.unprotect(private_bytes, key_passphrase)

    public_bytes = bytes(nacl.public.PrivateKey(private_bytes).public_key)

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        public_bytes, dest, encoders.ENCODERS[encoding], fixed, verbose
    )


@click.command()
@click.argument("password_file", type=cli_types.IN_PATH)
@cli_options.key_passphrase
@cli_options.short_key_encoding
@cli_options.short_kdf_profile
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def kdf_cmd(
    password_file: pathlib.Path,
    key_passphrase: str | None,
    encoding: str,
    profile: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Key derivation function."""
    password_bytes = (
        cli_reader.CliReader(password_file).read_str().encode("utf-8")
    )

    secret_key = kdf.kdf(password_bytes, kdf.KDF_PROFILES[profile])

    if key_passphrase is not None:
        secret_key = key_protection.protect(secret_key, key_passphrase)

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        secret_key, dest, encoders.ENCODERS[encoding], fixed, verbose
    )
