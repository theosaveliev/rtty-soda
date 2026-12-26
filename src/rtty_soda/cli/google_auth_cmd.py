from typing import TYPE_CHECKING

import click

import rtty_soda.totp
from rtty_soda.cli import cli_reader
from rtty_soda.cli import cli_types

if TYPE_CHECKING:
    import pathlib

__all__ = ["google_auth_cmd"]


@click.command()
@click.argument("key_file", type=cli_types.IN_PATH)
def google_auth_cmd(key_file: pathlib.Path) -> None:
    """Google Authenticator TOTP.

    Key must be Base32-encoded.

    When importing the key into Google Authenticator, strip the trailing '='
    characters.
    """
    key = cli_reader.CliReader(key_file).read_str()
    totp = rtty_soda.totp.GoogleAuthenticator(key)
    click.echo(
        f"{totp.get_code()} (expires in {totp.get_remaining_seconds()}s)"
    )
