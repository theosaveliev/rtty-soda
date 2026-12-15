from pathlib import Path

from click import argument, command

from rtty_soda.fixed_formatter import FixedFormatter

from .cli_options import CliOptions
from .cli_reader import CliReader
from .cli_types import CliTypes
from .cli_writer import CliWriter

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
@CliOptions.short_nonce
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
    short_nonce: bool,
    verbose: bool,
) -> None:
    """Encrypt message (public)."""
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding=key_encoding,
        data_encoding=data_encoding,
        compression=compression,
        formatter=formatter,
        writer=writer,
        short_nonce=short_nonce,
        verbose=verbose,
    )
    private_key = CliReader(private_key_file)
    public_key = CliReader(public_key_file)
    message = CliReader(message_file)
    service.encrypt_public(
        private_key=private_key,
        passphrase=key_passphrase,
        public_key=public_key,
        message=message,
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
@CliOptions.short_nonce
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
    short_nonce: bool,
    verbose: bool,
) -> None:
    """Encrypt message (secret)."""
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding=key_encoding,
        data_encoding=data_encoding,
        compression=compression,
        formatter=formatter,
        writer=writer,
        short_nonce=short_nonce,
        verbose=verbose,
    )
    key = CliReader(key_file)
    message = CliReader(message_file)
    service.encrypt_secret(key=key, passphrase=key_passphrase, message=message)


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
@CliOptions.short_nonce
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
    short_nonce: bool,
    verbose: bool,
) -> None:
    """Encrypt message (password)."""
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding="binary",
        data_encoding=data_encoding,
        compression=compression,
        formatter=formatter,
        writer=writer,
        short_nonce=short_nonce,
        verbose=verbose,
    )
    pw = CliReader(password_file)
    message = CliReader(message_file)
    service.encrypt_password(password=pw, message=message, kdf_profile=kdf_profile)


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
@CliOptions.short_nonce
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
    short_nonce: bool,
) -> None:
    """Decrypt message (public)."""
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding=key_encoding,
        data_encoding=data_encoding,
        compression=compression,
        formatter=None,
        writer=writer,
        short_nonce=short_nonce,
        verbose=False,
    )
    private_key = CliReader(private_key_file)
    public_key = CliReader(public_key_file)
    message = CliReader(message_file)
    service.decrypt_public(
        private_key=private_key,
        passphrase=key_passphrase,
        public_key=public_key,
        message=message,
    )


@command(aliases=["ds"])
@argument("key_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.key_passphrase
@CliOptions.key_encoding
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
@CliOptions.short_nonce
def decrypt_secret_cmd(
    key_file: Path,
    message_file: Path,
    text: bool,
    key_passphrase: str | None,
    key_encoding: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
    short_nonce: bool,
) -> None:
    """Decrypt message (secret)."""
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding=key_encoding,
        data_encoding=data_encoding,
        compression=compression,
        formatter=None,
        writer=writer,
        short_nonce=short_nonce,
        verbose=False,
    )
    key = CliReader(key_file)
    message = CliReader(message_file)
    service.decrypt_secret(key=key, passphrase=key_passphrase, message=message)


@command(aliases=["dp"])
@argument("password_file", type=CliTypes.IN_PATH)
@argument("message_file", type=CliTypes.IN_PATH)
@CliOptions.text
@CliOptions.kdf_profile
@CliOptions.data_encoding
@CliOptions.compression
@CliOptions.output_file
@CliOptions.short_nonce
def decrypt_password_cmd(
    password_file: Path,
    message_file: Path,
    text: bool,
    kdf_profile: str,
    data_encoding: str,
    compression: str,
    output_file: Path | None,
    short_nonce: bool,
) -> None:
    """Decrypt message (password)."""
    writer = CliWriter(output_file)
    service = EncryptionService(
        text_mode=text,
        key_encoding="binary",
        data_encoding=data_encoding,
        compression=compression,
        formatter=None,
        writer=writer,
        short_nonce=short_nonce,
        verbose=False,
    )
    pw = CliReader(password_file)
    message = CliReader(message_file)
    service.decrypt_password(password=pw, message=message, kdf_profile=kdf_profile)
