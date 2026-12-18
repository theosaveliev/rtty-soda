import click
from click_aliases import ClickAliasedGroup

from .encoding_cmd import encode_cmd
from .encryption_cmd import (
    decrypt_password_cmd,
    decrypt_public_cmd,
    decrypt_secret_cmd,
    encrypt_password_cmd,
    encrypt_public_cmd,
    encrypt_secret_cmd,
)
from .google_auth_cmd import google_auth_cmd
from .info_cmd import compression_cmd, encodings_cmd, kdf_profiles_cmd
from .keys_cmd import genkey_cmd, kdf_cmd, pubkey_cmd

__all__ = ["cli"]


CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}


@click.group(cls=ClickAliasedGroup, context_settings=CONTEXT_SETTINGS)
@click.version_option(package_name="rtty-soda")
def cli() -> None:
    pass


cli.add_command(genkey_cmd)
cli.add_command(pubkey_cmd)
cli.add_command(kdf_cmd)

cli.add_command(encrypt_public_cmd, aliases=["e"])
cli.add_command(encrypt_secret_cmd, aliases=["es"])
cli.add_command(encrypt_password_cmd, aliases=["ep"])

cli.add_command(decrypt_public_cmd, aliases=["d"])
cli.add_command(decrypt_secret_cmd, aliases=["ds"])
cli.add_command(decrypt_password_cmd, aliases=["dp"])

cli.add_command(google_auth_cmd, aliases=["ga"])
cli.add_command(encode_cmd)

cli.add_command(encodings_cmd)
cli.add_command(compression_cmd)
cli.add_command(kdf_profiles_cmd)

if __name__ == "__main__":
    cli()
