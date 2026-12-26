import click
import click_aliases

from rtty_soda.cli import encryption_cmd
from rtty_soda.cli import google_auth_cmd
from rtty_soda.cli import info_cmd
from rtty_soda.cli import keys_cmd

__all__ = ["cli"]


CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"]}


@click.group(
    cls=click_aliases.ClickAliasedGroup, context_settings=CONTEXT_SETTINGS
)
@click.version_option(package_name="rtty-soda")
def cli() -> None:
    pass


cli.add_command(keys_cmd.genkey_cmd)
cli.add_command(keys_cmd.pubkey_cmd)
cli.add_command(keys_cmd.kdf_cmd)

cli.add_command(encryption_cmd.encrypt_public_cmd, aliases=["e"])
cli.add_command(encryption_cmd.encrypt_secret_cmd, aliases=["es"])
cli.add_command(encryption_cmd.encrypt_password_cmd, aliases=["ep"])

cli.add_command(encryption_cmd.decrypt_public_cmd, aliases=["d"])
cli.add_command(encryption_cmd.decrypt_secret_cmd, aliases=["ds"])
cli.add_command(encryption_cmd.decrypt_password_cmd, aliases=["dp"])

cli.add_command(google_auth_cmd.google_auth_cmd, aliases=["ga"])

cli.add_command(info_cmd.encodings_cmd)
cli.add_command(info_cmd.compression_cmd)
cli.add_command(info_cmd.kdf_profiles_cmd)

if __name__ == "__main__":
    cli()
