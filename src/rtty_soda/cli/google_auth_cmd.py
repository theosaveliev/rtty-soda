from typing import TYPE_CHECKING

from click import argument, command, echo

from rtty_soda.totp import GoogleAuthenticator

from .cli_reader import CliReader
from .cli_types import CliTypes

if TYPE_CHECKING:
    from pathlib import Path

__all__ = ["google_auth_cmd"]


@command(aliases=["ga"])
@argument("key_file", type=CliTypes.IN_PATH)
def google_auth_cmd(key_file: Path) -> None:
    """Google Authenticator TOTP.

    Key must be Base32-encoded.

    When importing the key into Google Authenticator, strip the trailing '=' characters.
    """
    key = CliReader(key_file).read_str()
    totp = GoogleAuthenticator(key)
    echo(f"{totp.get_code()} (expires in {totp.get_remaining_seconds()}s)")
