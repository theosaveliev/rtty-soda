import click

from rtty_soda import archivers
from rtty_soda import encoders
from rtty_soda.cryptography import kdf

__all__ = ["compression_cmd", "encodings_cmd", "kdf_profiles_cmd"]


@click.command()
def encodings_cmd() -> None:
    """List encodings."""
    for name in encoders.ENCODERS:
        click.echo(name)


@click.command()
def compression_cmd() -> None:
    """List compression libs."""
    for name in archivers.ARCHIVERS:
        click.echo(name)


@click.command()
def kdf_profiles_cmd() -> None:
    """List KDF profiles."""
    for name in kdf.KDF_PROFILES:
        click.echo(name)
