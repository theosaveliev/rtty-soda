from typing import TYPE_CHECKING, NamedTuple

from rtty_soda.encoders import Encoder

if TYPE_CHECKING:
    from rtty_soda.formatters import FixedFormatter
    from rtty_soda.interfaces import Reader, Writer

__all__ = ["FormattedData", "Service"]


class FormattedData(NamedTuple):
    data: bytes | bytearray
    length: int  # data len in chars or in bytes
    groups: int  # number of groups


class Service:
    def __init__(
        self, formatter: FixedFormatter | None, writer: Writer, verbose: bool
    ) -> None:
        self.formatter = formatter
        self.writer = writer
        self.verbose = verbose

    @staticmethod
    def remove_whitespace(data: bytes) -> bytes:
        return data.translate(None, b" \t\n\r\v\f")

    def read_input(self, source: Reader, encoder: Encoder | None) -> bytes:
        """Read key or ciphertext."""
        data = source.read_bytes()

        if encoder is None:
            return data

        data = self.remove_whitespace(data)
        return encoder.decode(data)

    def format_data(self, data: bytes, encoder: Encoder | None) -> FormattedData:
        """Format key or ciphertext."""
        if encoder is None or self.formatter is None:
            return FormattedData(data, len(data), 0)

        data = encoder.encode(data)
        formatted = self.formatter.format(data, encoder.bytes_per_symbol)
        return FormattedData(formatted.data, formatted.length, formatted.groups)

    def write_output(self, data: bytes, encoder: Encoder | None) -> None:
        """Write key or ciphertext."""
        buff = self.format_data(data, encoder)
        self.writer.write_bytes(buff.data)
        if self.verbose:
            self.writer.write_diag(f"Length: {buff.length}")
            self.writer.write_diag(f"Groups: {buff.groups}")
