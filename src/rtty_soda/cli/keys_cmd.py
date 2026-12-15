from pathlib import Path

from click import argument, command

from rtty_soda.fixed_formatter import FixedFormatter

from .cli_options import CliOptions
from .cli_reader import CliReader
from .cli_types import CliTypes
from .cli_writer import CliWriter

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
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = KeyService(encoding, formatter, writer, verbose)
    service.genkey(passphrase=key_passphrase)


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
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = KeyService(encoding, formatter, writer, verbose)
    private_key = CliReader(private_key_file)
    service.pubkey(private_key=private_key, passphrase=key_passphrase)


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
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = KeyService(encoding, formatter, writer, verbose)
    password = CliReader(password_file)
    service.kdf(password=password, kdf_profile=profile, passphrase=key_passphrase)
