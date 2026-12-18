from typing import TYPE_CHECKING

from click import argument, command

from rtty_soda.archivers import ARCHIVERS, UNARCHIVERS
from rtty_soda.cryptography.kdf import KDF_PROFILES
from rtty_soda.encoded_io import read_encoded, write_encoded
from rtty_soda.encoders import ENCODERS
from rtty_soda.encryption import (
    decrypt_password,
    decrypt_public,
    decrypt_secret,
    encrypt_password,
    encrypt_public,
    encrypt_secret,
)
from rtty_soda.fixed_formatter import FixedFormatter
from rtty_soda.message_codec import MessageCodec

from .cli_options import CliOptions
from .cli_reader import CliReader
from .cli_types import CliTypes
from .cli_writer import CliWriter

if TYPE_CHECKING:
    from pathlib import Path

__all__ = [
    "decrypt_password_cmd",
    "decrypt_public_cmd",
    "decrypt_secret_cmd",
    "encrypt_password_cmd",
    "encrypt_public_cmd",
    "encrypt_secret_cmd",
]


@command(aliases=["e"])
@argument("private_key_file", type=CliTypes.IN_PATH)
@argument("public_key_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.key_passphrase
@CliOptions.key_encoding
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def encrypt_public_cmd(
    private_key_file: Path,
    public_key_file: Path,
    message_file: Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (public)."""
    private_source = CliReader(private_key_file)
    private_key = read_encoded(private_source, ENCODERS[key_encoding])

    public_source = CliReader(public_key_file)
    public_key = read_encoded(public_source, ENCODERS[key_encoding])

    source = CliReader(message_file)
    message = source.read_str() if text else source.read_bytes()

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(message)

    data = encrypt_public(private_key, public_key, packed.data, key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, packed.plaintext_length
    )


@command(aliases=["es"])
@argument("key_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.key_passphrase
@CliOptions.key_encoding
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def encrypt_secret_cmd(
    key_file: Path,
    message_file: Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (secret)."""
    secret_source = CliReader(key_file)
    secret_key = read_encoded(secret_source, ENCODERS[key_encoding])

    source = CliReader(message_file)
    message = source.read_str() if text else source.read_bytes()

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(message)

    data = encrypt_secret(secret_key, packed.data, key_passphrase)

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, packed.plaintext_length
    )


@command(aliases=["ep"])
@argument("password_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.kdf_profile
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def encrypt_password_cmd(
    password_file: Path,
    message_file: Path,
    text: bool,
    kdf_profile: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (password)."""
    password = CliReader(password_file).read_str()

    source = CliReader(message_file)
    message = source.read_str() if text else source.read_bytes()

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(message)

    data = encrypt_password(password, packed.data, KDF_PROFILES[kdf_profile])

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, packed.plaintext_length
    )


@command(aliases=["d"])
@argument("private_key_file", type=CliTypes.IN_PATH)
@argument("public_key_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.key_passphrase
@CliOptions.key_encoding
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
def decrypt_public_cmd(
    private_key_file: Path,
    public_key_file: Path,
    message_file: Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
) -> None:
    """Decrypt message (public)."""
    private_source = CliReader(private_key_file)
    private_key = read_encoded(private_source, ENCODERS[key_encoding])

    public_source = CliReader(public_key_file)
    public_key = read_encoded(public_source, ENCODERS[key_encoding])

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = decrypt_public(private_key, public_key, data, key_passphrase)

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@command(aliases=["ds"])
@argument("key_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.key_passphrase
@CliOptions.key_encoding
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
def decrypt_secret_cmd(
    key_file: Path,
    message_file: Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
) -> None:
    """Decrypt message (secret)."""
    secret_source = CliReader(key_file)
    secret_key = read_encoded(secret_source, ENCODERS[key_encoding])

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = decrypt_secret(secret_key, data, key_passphrase)

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@command(aliases=["dp"])
@argument("password_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.kdf_profile
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
def decrypt_password_cmd(
    password_file: Path,
    message_file: Path,
    text: bool,
    kdf_profile: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
) -> None:
    """Decrypt message (password)."""
    password = CliReader(password_file).read_str()

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = decrypt_password(password, data, KDF_PROFILES[kdf_profile])

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)
