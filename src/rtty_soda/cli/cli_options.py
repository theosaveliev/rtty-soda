from typing import TYPE_CHECKING

import click

from rtty_soda.cli import cli_types

if TYPE_CHECKING:
    from click import decorators

__all__ = [
    "compression",
    "data_encoding",
    "group_len",
    "kdf_profile",
    "key_encoding",
    "key_passphrase",
    "line_len",
    "output_file",
    "short_kdf_profile",
    "short_key_encoding",
    "text",
    "verbose",
]


def compression(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--compression",
        "-c",
        type=cli_types.COMPRESSION,
        default="brotli",
        show_default=True,
        metavar="COMPRESSION",
        envvar="SODA_COMPRESSION",
        help="See `soda compression`.",
    )(function)


def data_encoding(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--data-encoding",
        "-e",
        type=cli_types.ENCODING,
        default="base64",
        show_default=True,
        metavar="ENCODING",
        envvar="SODA_DATA_ENCODING",
        help="See `soda encodings`.",
    )(function)


def key_encoding(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--key-encoding",
        type=cli_types.ENCODING,
        default="base64",
        show_default=True,
        metavar="ENCODING",
        envvar="SODA_KEY_ENCODING",
        help="See `soda encodings`.",
    )(function)


def short_key_encoding(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--encoding",
        "-e",
        type=cli_types.ENCODING,
        default="base64",
        show_default=True,
        metavar="ENCODING",
        envvar="SODA_KEY_ENCODING",
        help="See `soda encodings`.",
    )(function)


def key_passphrase(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--key-passphrase",
        "-s",
        type=click.STRING,
        envvar="SODA_KEY_PASSPHRASE",
        help="Private/secret key passphrase.",
    )(function)


def kdf_profile(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--kdf-profile",
        "-p",
        type=cli_types.KDF_PROFILE,
        default="sensitive",
        show_default=True,
        metavar="PROFILE",
        envvar="SODA_KDF_PROFILE",
        help="See `soda kdf-profiles`.",
    )(function)


def short_kdf_profile(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--profile",
        "-p",
        type=cli_types.KDF_PROFILE,
        default="sensitive",
        show_default=True,
        metavar="PROFILE",
        envvar="SODA_KDF_PROFILE",
        help="See `soda kdf-profiles`.",
    )(function)


def verbose(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--verbose",
        "-v",
        is_flag=True,
        envvar="SODA_VERBOSE",
        help="Show verbose output.",
    )(function)


def text(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--text",
        "-t",
        is_flag=True,
        envvar="SODA_TEXT",
        help="Treat message as text (binary if not specified).",
    )(function)


def group_len(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--group-len",
        "-g",
        default=0,
        show_default=True,
        envvar="SODA_GROUP_LEN",
    )(function)


def line_len(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--line-len", default=80, show_default=True, envvar="SODA_LINE_LEN"
    )(function)


def output_file(function: decorators.FC) -> decorators.FC:
    return click.option(
        "--output-file",
        "-o",
        type=cli_types.OUT_PATH,
        help="Write output to file.",
    )(function)
