import pathlib

import click

from rtty_soda import archivers
from rtty_soda import encoders
from rtty_soda.cryptography import kdf

__all__ = ["COMPRESSION", "ENCODING", "IN_PATH", "KDF_PROFILE", "OUT_PATH"]


IN_PATH: click.ParamType[pathlib.Path] = click.Path(
    exists=True,
    file_okay=True,
    dir_okay=False,
    readable=True,
    allow_dash=True,
    path_type=pathlib.Path,
)

OUT_PATH: click.ParamType[pathlib.Path] = click.Path(
    file_okay=True,
    dir_okay=False,
    writable=True,
    allow_dash=True,
    path_type=pathlib.Path,
)

KDF_PROFILE: click.ParamType[str] = click.Choice(
    kdf.KDF_PROFILES, case_sensitive=True
)

ENCODING: click.ParamType[str] = click.Choice(
    encoders.ENCODERS, case_sensitive=True
)

COMPRESSION: click.ParamType[str] = click.Choice(
    (*archivers.ARCHIVERS, "raw"), case_sensitive=True
)
