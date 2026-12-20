from typing import TYPE_CHECKING

from click import argument, command
from nacl.public import PrivateKey, PublicKey

from rtty_soda.archivers import ARCHIVERS, UNARCHIVERS
from rtty_soda.cryptography import kdf, public, secret
from rtty_soda.cryptography.kdf import KDF_PROFILES
from rtty_soda.cryptography.key_protection import unprotect
from rtty_soda.encoded_io import read_encoded, write_encoded
from rtty_soda.encoders import ENCODERS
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


@command()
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
    private_bytes = read_encoded(private_source, ENCODERS[key_encoding])

    if key_passphrase is not None:
        private_bytes = unprotect(private_bytes, key_passphrase)

    private_key = PrivateKey(private_bytes)

    public_source = CliReader(public_key_file)
    public_bytes = read_encoded(public_source, ENCODERS[key_encoding])
    public_key = PublicKey(public_bytes)

    source = CliReader(message_file)
    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = public.encrypt(private_key, public_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, plaintext_len
    )


@command()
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

    if key_passphrase is not None:
        secret_key = unprotect(secret_key, key_passphrase)

    source = CliReader(message_file)
    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = secret.encrypt(secret_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, plaintext_len
    )


@command()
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
    password_bytes = CliReader(password_file).read_str().encode("utf-8")
    secret_key = kdf.kdf(password_bytes, KDF_PROFILES[kdf_profile])

    source = CliReader(message_file)
    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = secret.encrypt(secret_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = FixedFormatter(group_len, line_len) if group_len > 0 else None
    dest = CliWriter(output_file)

    write_encoded(
        data, dest, ENCODERS[data_encoding], fixed, verbose, plaintext_len
    )


@command()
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
    private_bytes = read_encoded(private_source, ENCODERS[key_encoding])

    if key_passphrase is not None:
        private_bytes = unprotect(private_bytes, key_passphrase)

    private_key = PrivateKey(private_bytes)

    public_source = CliReader(public_key_file)
    public_bytes = read_encoded(public_source, ENCODERS[key_encoding])
    public_key = PublicKey(public_bytes)

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = public.decrypt(private_key, public_key, data)

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)
    del data

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@command()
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

    if key_passphrase is not None:
        secret_key = unprotect(secret_key, key_passphrase)

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = secret.decrypt(secret_key, data)

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)
    del data

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@command()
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
    password_bytes = CliReader(password_file).read_str().encode("utf-8")
    secret_key = kdf.kdf(password_bytes, KDF_PROFILES[kdf_profile])

    source = CliReader(message_file)
    data = read_encoded(source, ENCODERS[data_encoding])

    data = secret.decrypt(secret_key, data)

    codec = MessageCodec(text, ARCHIVERS[compression], UNARCHIVERS[compression])
    message = codec.unpack(data)
    del data

    dest = CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)
