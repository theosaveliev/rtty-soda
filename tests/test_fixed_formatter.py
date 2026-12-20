import pytest

from rtty_soda.fixed_formatter import FixedFormatter


def test_single_group() -> None:
    formatter = FixedFormatter(group_len=3, line_len=8)

    result = formatter.format(b"ABC", bytes_per_symbol=1)

    assert result.data == b"ABC"
    assert result.length == 3
    assert result.groups == 1


def test_multiple_groups() -> None:
    formatter = FixedFormatter(group_len=3, line_len=8)

    result = formatter.format(b"ABCDEFGHIJ", bytes_per_symbol=1)

    assert result.data == b"ABC DEF\nGHI J"
    assert result.length == 10
    assert result.groups == 4


def test_multibyte_symbols() -> None:
    formatter = FixedFormatter(group_len=2, line_len=5)
    data = "АБВГ".encode()

    result = formatter.format(data, bytes_per_symbol=2)

    assert result.data == "АБ ВГ".encode()
    assert result.length == 4
    assert result.groups == 2


@pytest.mark.parametrize(("group_len", "line_len"), [(0, 80), (4, 4), (5, 4)])
def test_invalid_lengths(group_len: int, line_len: int) -> None:
    with pytest.raises(ValueError, match="Cannot split"):
        FixedFormatter(group_len, line_len)


def test_incomplete_symbol() -> None:
    formatter = FixedFormatter(group_len=2, line_len=5)

    with pytest.raises(ValueError, match="incomplete symbol"):
        formatter.format(b"ABC", bytes_per_symbol=2)
