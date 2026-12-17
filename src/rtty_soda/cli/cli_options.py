from typing import TYPE_CHECKING

from click import STRING, option

from .cli_types import CliTypes

if TYPE_CHECKING:
    from click.decorators import FC

__all__ = ["CliOptions"]


class CliOptions:
    @staticmethod
    def compression(function: FC) -> FC:
        return option(
            "--compression",
            "-c",
            type=CliTypes.COMPRESSION,
            default="brotli",
            show_default=True,
            metavar="COMPRESSION",
            envvar="SODA_COMPRESSION",
            help="See `soda compression`.",
        )(function)

    @staticmethod
    def data_encoding(function: FC) -> FC:
        return option(
            "--data-encoding",
            "-e",
            type=CliTypes.ENCODING,
            default="base64",
            show_default=True,
            metavar="ENCODING",
            envvar="SODA_DATA_ENCODING",
            help="See `soda encodings`.",
        )(function)

    @staticmethod
    def key_encoding(function: FC) -> FC:
        return option(
            "--key-encoding",
            type=CliTypes.ENCODING,
            default="base64",
            show_default=True,
            metavar="ENCODING",
            envvar="SODA_KEY_ENCODING",
            help="See `soda encodings`.",
        )(function)

    @staticmethod
    def short_key_encoding(function: FC) -> FC:
        return option(
            "--encoding",
            "-e",
            type=CliTypes.ENCODING,
            default="base64",
            show_default=True,
            metavar="ENCODING",
            envvar="SODA_KEY_ENCODING",
            help="See `soda encodings`.",
        )(function)

    @staticmethod
    def key_passphrase(function: FC) -> FC:
        return option(
            "--key-passphrase",
            "-s",
            type=STRING,
            envvar="SODA_KEY_PASSPHRASE",
            help="Private/secret key passphrase.",
        )(function)

    @staticmethod
    def kdf_profile(function: FC) -> FC:
        return option(
            "--kdf-profile",
            "-p",
            type=CliTypes.KDF_PROFILE,
            default="sensitive",
            show_default=True,
            metavar="PROFILE",
            envvar="SODA_KDF_PROFILE",
            help="See `soda kdf-profiles`.",
        )(function)

    @staticmethod
    def short_kdf_profile(function: FC) -> FC:
        return option(
            "--profile",
            "-p",
            type=CliTypes.KDF_PROFILE,
            default="sensitive",
            show_default=True,
            metavar="PROFILE",
            envvar="SODA_KDF_PROFILE",
            help="See `soda kdf-profiles`.",
        )(function)

    @staticmethod
    def verbose(function: FC) -> FC:
        return option(
            "--verbose",
            "-v",
            is_flag=True,
            envvar="SODA_VERBOSE",
            help="Show verbose output.",
        )(function)

    @staticmethod
    def text(function: FC) -> FC:
        return option(
            "--text",
            "-t",
            is_flag=True,
            envvar="SODA_TEXT",
            help="Treat message as text (binary if not specified).",
        )(function)

    @staticmethod
    def short_nonce(function: FC) -> FC:
        return option(
            "--short-nonce",
            is_flag=True,
            envvar="SODA_SHORT_NONCE",
            help="Use a 12-byte nonce instead of 24.",
        )(function)

    @staticmethod
    def group_len(function: FC) -> FC:
        return option(
            "--group-len", "-g", default=0, show_default=True, envvar="SODA_GROUP_LEN"
        )(function)

    @staticmethod
    def line_len(function: FC) -> FC:
        return option(
            "--line-len", default=80, show_default=True, envvar="SODA_LINE_LEN"
        )(function)

    @staticmethod
    def output_file(function: FC) -> FC:
        return option(
            "--output-file", "-o", type=CliTypes.OUT_PATH, help="Write output to file."
        )(function)
