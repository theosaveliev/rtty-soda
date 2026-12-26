from typing import TYPE_CHECKING

import click
import nacl.public

from rtty_soda import archivers
from rtty_soda import encoded_io
from rtty_soda import encoders
from rtty_soda import fixed_formatter
from rtty_soda import message_codec
from rtty_soda.cli import cli_options
from rtty_soda.cli import cli_reader
from rtty_soda.cli import cli_types
from rtty_soda.cli import cli_writer
from rtty_soda.cryptography import kdf
from rtty_soda.cryptography import key_protection
from rtty_soda.cryptography import public
from rtty_soda.cryptography import secret

if TYPE_CHECKING:
    import pathlib

__all__ = [
    "decrypt_password_cmd",
    "decrypt_public_cmd",
    "decrypt_secret_cmd",
    "encrypt_password_cmd",
    "encrypt_public_cmd",
    "encrypt_secret_cmd",
]


@click.command()
@click.argument("private_key_file", type=cli_types.IN_PATH)
@click.argument("public_key_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.key_passphrase
@cli_options.key_encoding
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def encrypt_public_cmd(
    private_key_file: pathlib.Path,
    public_key_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (public)."""
    private_source = cli_reader.CliReader(private_key_file)
    private_bytes = encoded_io.read_encoded(
        private_source, encoders.ENCODERS[key_encoding]
    )

    if key_passphrase is not None:
        private_bytes = key_protection.unprotect(private_bytes, key_passphrase)

    private_key = nacl.public.PrivateKey(private_bytes)

    public_source = cli_reader.CliReader(public_key_file)
    public_bytes = encoded_io.read_encoded(
        public_source, encoders.ENCODERS[key_encoding]
    )

    public_key = nacl.public.PublicKey(public_bytes)

    source = cli_reader.CliReader(message_file)
    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = public.encrypt(private_key, public_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        data,
        dest,
        encoders.ENCODERS[data_encoding],
        fixed,
        verbose,
        plaintext_len,
    )


@click.command()
@click.argument("key_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.key_passphrase
@cli_options.key_encoding
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def encrypt_secret_cmd(
    key_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (secret)."""
    secret_source = cli_reader.CliReader(key_file)
    secret_key = encoded_io.read_encoded(
        secret_source, encoders.ENCODERS[key_encoding]
    )

    if key_passphrase is not None:
        secret_key = key_protection.unprotect(secret_key, key_passphrase)

    source = cli_reader.CliReader(message_file)
    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = secret.encrypt(secret_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        data,
        dest,
        encoders.ENCODERS[data_encoding],
        fixed,
        verbose,
        plaintext_len,
    )


@click.command()
@click.argument("password_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.kdf_profile
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
@cli_options.group_len
@cli_options.line_len
@cli_options.verbose
def encrypt_password_cmd(
    password_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    kdf_profile: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encrypt message (password)."""
    password_bytes = (
        cli_reader.CliReader(password_file).read_str().encode("utf-8")
    )

    secret_key = kdf.kdf(password_bytes, kdf.KDF_PROFILES[kdf_profile])

    source = cli_reader.CliReader(message_file)
    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    packed = codec.pack(source.read_str() if text else source.read_bytes())

    data = secret.encrypt(secret_key, packed.data)

    plaintext_len = packed.plaintext_length
    del packed

    fixed = (
        fixed_formatter.FixedFormatter(group_len, line_len)
        if group_len > 0
        else None
    )

    dest = cli_writer.CliWriter(output_file)

    encoded_io.write_encoded(
        data,
        dest,
        encoders.ENCODERS[data_encoding],
        fixed,
        verbose,
        plaintext_len,
    )


@click.command()
@click.argument("private_key_file", type=cli_types.IN_PATH)
@click.argument("public_key_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.key_passphrase
@cli_options.key_encoding
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
def decrypt_public_cmd(
    private_key_file: pathlib.Path,
    public_key_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
) -> None:
    """Decrypt message (public)."""
    private_source = cli_reader.CliReader(private_key_file)
    private_bytes = encoded_io.read_encoded(
        private_source, encoders.ENCODERS[key_encoding]
    )

    if key_passphrase is not None:
        private_bytes = key_protection.unprotect(private_bytes, key_passphrase)

    private_key = nacl.public.PrivateKey(private_bytes)

    public_source = cli_reader.CliReader(public_key_file)
    public_bytes = encoded_io.read_encoded(
        public_source, encoders.ENCODERS[key_encoding]
    )

    public_key = nacl.public.PublicKey(public_bytes)

    source = cli_reader.CliReader(message_file)
    data = encoded_io.read_encoded(source, encoders.ENCODERS[data_encoding])

    data = public.decrypt(private_key, public_key, data)

    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    message = codec.unpack(data)
    del data

    dest = cli_writer.CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@click.command()
@click.argument("key_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.key_passphrase
@cli_options.key_encoding
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
def decrypt_secret_cmd(
    key_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
) -> None:
    """Decrypt message (secret)."""
    secret_source = cli_reader.CliReader(key_file)
    secret_key = encoded_io.read_encoded(
        secret_source, encoders.ENCODERS[key_encoding]
    )

    if key_passphrase is not None:
        secret_key = key_protection.unprotect(secret_key, key_passphrase)

    source = cli_reader.CliReader(message_file)
    data = encoded_io.read_encoded(source, encoders.ENCODERS[data_encoding])

    data = secret.decrypt(secret_key, data)

    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    message = codec.unpack(data)
    del data

    dest = cli_writer.CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)


@click.command()
@click.argument("password_file", type=cli_types.IN_PATH)
@click.argument("message_file", type=cli_types.IN_PATH)
@cli_options.text
@cli_options.kdf_profile
@cli_options.data_encoding
@cli_options.compression
@cli_options.output_file
def decrypt_password_cmd(
    password_file: pathlib.Path,
    message_file: pathlib.Path,
    text: bool,
    kdf_profile: str,
    data_encoding: str,
    compression: str,
    output_file: pathlib.Path | None,
) -> None:
    """Decrypt message (password)."""
    password_bytes = (
        cli_reader.CliReader(password_file).read_str().encode("utf-8")
    )

    secret_key = kdf.kdf(password_bytes, kdf.KDF_PROFILES[kdf_profile])

    source = cli_reader.CliReader(message_file)
    data = encoded_io.read_encoded(source, encoders.ENCODERS[data_encoding])

    data = secret.decrypt(secret_key, data)

    codec = message_codec.MessageCodec(
        text,
        archivers.ARCHIVERS[compression],
        archivers.UNARCHIVERS[compression],
    )

    message = codec.unpack(data)
    del data

    dest = cli_writer.CliWriter(output_file)

    if isinstance(message, str):
        dest.write_str(message)
    else:
        dest.write_bytes(message)
