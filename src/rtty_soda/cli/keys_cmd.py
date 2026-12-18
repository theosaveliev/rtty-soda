from typing import TYPE_CHECKING

from click import argument, command

from rtty_soda.cryptography.kdf import KDF_PROFILES
from rtty_soda.encoded_io import read_encoded, write_encoded
from rtty_soda.encoders import ENCODERS
from rtty_soda.fixed_formatter import FixedFormatter
from rtty_soda.keys import derive_protected, genkey, pubkey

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
    key = genkey(key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(key, dest, ENCODERS[encoding], fixed, verbose)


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
    private_key = read_encoded(source, ENCODERS[encoding])
    public_key = pubkey(private_key, key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(public_key, dest, ENCODERS[encoding], fixed, verbose)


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
    password = CliReader(password_file).read_str()
    key = derive_protected(password, KDF_PROFILES[profile], key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(key, dest, ENCODERS[encoding], fixed, verbose)
