from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .encoders import Encoder
    from .fixed_formatter import FixedFormatter
    from .interfaces import Reader, Writer

__all__ = ["read_encoded", "write_encoded"]


def remove_whitespace(data: bytes) -> bytes:
    return data.translate(None, b" \t\n\r\v\f")


def read_encoded(source: Reader, encoder: Encoder | None = None) -> bytes:
    data = source.read_bytes()

    if encoder is None:
        return data

    data = remove_whitespace(data)
    return encoder.decode(data)


def write_encoded(
    data: bytes,
    dest: Writer,
    encoder: Encoder | None = None,
    fixed: FixedFormatter | None = None,
    verbose: bool = False,
    plaintext_len: int = 0,
) -> None:
    if encoder is not None:
        data = encoder.encode(data)

        if fixed is not None:
            formatted = fixed.format(data, encoder.bytes_per_symbol)
            dest.write_bytes(formatted.data)

            if verbose:
                dest.write_diag(f"Length: {formatted.length}")
                dest.write_diag(f"Groups: {formatted.groups}")

                if plaintext_len:
                    overhead = (formatted.length - plaintext_len) / plaintext_len
                    dest.write_diag(f"Overhead: {overhead:.0%}")

            return

    dest.write_bytes(data)
