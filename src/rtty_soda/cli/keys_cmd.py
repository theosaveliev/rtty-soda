from typing import TYPE_CHECKING

from click import argument, command
from nacl.public import PrivateKey

from rtty_soda.cryptography import kdf
from rtty_soda.cryptography.kdf import KDF_PROFILES
from rtty_soda.cryptography.key_protection import protect, unprotect
from rtty_soda.encoded_io import read_encoded, write_encoded
from rtty_soda.encoders import ENCODERS
from rtty_soda.fixed_formatter import FixedFormatter

from .cli_options import CliOptions
from .cli_reader import CliReader
from .cli_types import CliTypes
from .cli_writer import CliWriter

if TYPE_CHECKING:
    from pathlib import Path

__all__ = ["genkey_cmd", "kdf_cmd", "pubkey_cmd"]


@command()
@CliOptions.key_passphrase
@CliOptions.short_key_encoding
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def genkey_cmd(
    key_passphrase: str | None,
    encoding: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Generate private/secret key."""
    key_bytes = bytes(PrivateKey.generate())

    if key_passphrase is not None:
        key_bytes = protect(key_bytes, key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(key_bytes, dest, ENCODERS[encoding], fixed, verbose)


@command()
@argument("private_key_file", type=CliTypes.IN_PATH)
@CliOptions.key_passphrase
@CliOptions.short_key_encoding
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def pubkey_cmd(
    private_key_file: Path,
    key_passphrase: str | None,
    encoding: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Get public key."""
    source = CliReader(private_key_file)
    private_bytes = read_encoded(source, ENCODERS[encoding])

    if key_passphrase is not None:
        private_bytes = unprotect(private_bytes, key_passphrase)

    public_bytes = bytes(PrivateKey(private_bytes).public_key)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(public_bytes, dest, ENCODERS[encoding], fixed, verbose)


@command()
@argument("password_file", type=CliTypes.IN_PATH)
@CliOptions.key_passphrase
@CliOptions.short_key_encoding
@CliOptions.short_kdf_profile
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def kdf_cmd(
    password_file: Path,
    key_passphrase: str | None,
    encoding: str,
    profile: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Key derivation function."""
    password_bytes = CliReader(password_file).read_str().encode("utf-8")
    secret_key = kdf.kdf(password_bytes, KDF_PROFILES[profile])

    if key_passphrase is not None:
        secret_key = protect(secret_key, key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(secret_key, dest, ENCODERS[encoding], fixed, verbose)
