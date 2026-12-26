from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import rtty_soda.encoders.interfaces
    import rtty_soda.interfaces
    from rtty_soda import fixed_formatter

__all__ = ["read_encoded", "write_encoded"]


def remove_whitespace(data: bytes) -> bytes:
    return data.translate(None, b" \t\n\r\v\f")


def read_encoded(
    source: rtty_soda.interfaces.Reader,
    encoder: rtty_soda.encoders.interfaces.Encoder | None = None,
) -> bytes:
    data = source.read_bytes()

    if encoder is None:
        return data

    data = remove_whitespace(data)
    return encoder.decode(data)


# This function orchestrates all IO (encoding, formatting and diagnostics)
def write_encoded(  # noqa: PLR0913, PLR0917
    data: bytes,
    dest: rtty_soda.interfaces.Writer,
    encoder: rtty_soda.encoders.interfaces.Encoder | None = None,
    fixed: fixed_formatter.FixedFormatter | None = None,
    verbose: bool = False,
    plaintext_len: int = 0,
) -> None:
    if encoder is None:
        dest.write_bytes(data)
        return

    data = encoder.encode(data)

    if fixed is None:
        output_len = len(data) // encoder.bytes_per_symbol
        output_groups = 0
        dest.write_bytes(data)
    else:
        formatted = fixed.format(data, encoder.bytes_per_symbol)
        output_len = formatted.length
        output_groups = formatted.groups
        dest.write_bytes(formatted.data)

    if not verbose:
        return

    dest.write_diag(f"Length: {output_len}")
    dest.write_diag(f"Groups: {output_groups}")

    if plaintext_len:
        overhead = (output_len - plaintext_len) / plaintext_len
        dest.write_diag(f"Overhead: {overhead:.0%}")
