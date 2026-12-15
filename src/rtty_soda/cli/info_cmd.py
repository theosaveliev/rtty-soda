from click import command, echo

from rtty_soda.archivers import ARCHIVERS
from rtty_soda.cryptography.kdf import KDF_PROFILES
from rtty_soda.encoders import ENCODERS

__all__ = ["compression_cmd", "encodings_cmd", "kdf_profiles_cmd"]


@command()
def encodings_cmd() -> None:
    """List encodings."""
    for name in ENCODERS:
        echo(name)


@command()
def compression_cmd() -> None:
    """List compression libs."""
    for name in ARCHIVERS:
        echo(name)


@command()
def kdf_profiles_cmd() -> None:
    """List KDF profiles."""
    for name in KDF_PROFILES:
        echo(name)
