from unittest import mock

import pytest

from rtty_soda import encoded_io
from rtty_soda.encoders import concrete
from rtty_soda import fixed_formatter
from rtty_soda import interfaces


def test_read_encoded_binary() -> None:
    data = b" \tHello\n\r\v\f "

    read_bytes = mock.Mock(return_value=data)
    source = mock.Mock(spec=interfaces.Reader, read_bytes=read_bytes)

    assert encoded_io.read_encoded(source) == data


def test_read_encoded_base36() -> None:
    data = b"3YUD \t78MN\r\n\v\f"

    read_bytes = mock.Mock(return_value=data)
    source = mock.Mock(spec=interfaces.Reader, read_bytes=read_bytes)

    encoder = concrete.ENCODERS["base36"]
    assert encoder is not None

    assert encoded_io.read_encoded(source, encoder) == b"Hello"


def test_write_encoded_binary() -> None:
    data = b"Hello \t\n"

    write_bytes = mock.Mock()
    write_diag = mock.Mock()
    dest = mock.Mock(spec=interfaces.Writer, write_bytes=write_bytes, write_diag=write_diag)

    fixed = fixed_formatter.FixedFormatter(group_len=4, line_len=9)

    encoded_io.write_encoded(data, dest, fixed=fixed, verbose=True)

    write_bytes.assert_called_once_with(data)
    write_diag.assert_not_called()


def test_write_encoded_base36() -> None:
    encoder = concrete.ENCODERS["base36"]
    assert encoder is not None

    write_bytes = mock.Mock()
    write_diag = mock.Mock()
    dest = mock.Mock(spec=interfaces.Writer, write_bytes=write_bytes, write_diag=write_diag)

    encoded_io.write_encoded(b"Hello", dest, encoder)

    write_bytes.assert_called_once_with(b"3YUD78MN")
    write_diag.assert_not_called()


@pytest.mark.parametrize(
    ("verbose", "plaintext_len", "diag_output"),
    [
        (False, 7, ()),
        (True, 0, ("Length: 11", "Groups: 3")),
        (True, 7, ("Length: 11", "Groups: 3", "Overhead: 57%")),
    ],
)
def test_write_encoded_formatted(
    verbose: bool, plaintext_len: int, diag_output: tuple[str]
) -> None:
    encoder = concrete.ENCODERS["base36"]
    assert encoder is not None

    write_bytes = mock.Mock()
    write_diag = mock.Mock()
    dest = mock.Mock(spec=interfaces.Writer, write_bytes=write_bytes, write_diag=write_diag)

    fixed = fixed_formatter.FixedFormatter(group_len=4, line_len=9)

    encoded_io.write_encoded(b"ABCDEFG", dest, encoder, fixed, verbose, plaintext_len)

    assert write_bytes.call_args_list == [mock.call(b"50V6 653S\nJ0N")]
    assert write_diag.call_args_list == [
        mock.call(message) for message in diag_output
    ]


def test_write_encoded_uses_bytes_per_symbol() -> None:
    encoder = concrete.ENCODERS["base31"]
    assert encoder is not None

    write_bytes = mock.Mock()
    write_diag = mock.Mock()
    dest = mock.Mock(spec=interfaces.Writer, write_bytes=write_bytes, write_diag=write_diag)

    fixed = fixed_formatter.FixedFormatter(group_len=1, line_len=3)

    encoded_io.write_encoded(b"\x64", dest, encoder, fixed)

    write_bytes.assert_called_once_with("Г З".encode())
    write_diag.assert_not_called()
