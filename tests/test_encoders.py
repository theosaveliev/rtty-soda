import pytest

from rtty_soda.encoders import concrete
from rtty_soda.encoders import encoder_base

TARGET = concrete.ENCODERS.keys() - {"binary"}

ONE_HUNDRED = [
    ("base10", b"100"),
    ("base26", b"DW"),
    ("base31", "ГЗ".encode()),
    ("base32", b"MQ======"),
    ("base36", b"2S"),
    ("base64", b"ZA=="),
    ("base85", b"WB"),
]

ROUND_TRIP = [
    b"",
    b"\x00",
    b"\x00\x00",
    b"\x01",
    b"\x00\x01",
    b"\x64",
    b"\x00\x00\x64",
    bytes(range(256)),
]

INVALID = [
    ("base10", b"A"),
    ("base26", b"0"),
    ("base31", b"A"),
    ("base36", b"@"),
]

BYTES_PER_SYMBOL = [
    ("base10", 1),
    ("base26", 1),
    ("base31", 2),
    ("base32", 1),
    ("base36", 1),
    ("base64", 1),
    ("base85", 1),
]


@pytest.mark.parametrize(("name", "expected"), ONE_HUNDRED)
def test_known_value(name: str, expected: bytes) -> None:
    encoder = concrete.ENCODERS[name]
    assert encoder is not None

    assert encoder.encode(b"\x64") == expected
    assert encoder.decode(expected) == b"\x64"


@pytest.mark.parametrize("name", TARGET)
@pytest.mark.parametrize("data", ROUND_TRIP)
def test_round_trip(name: str, data: bytes) -> None:
    encoder = concrete.ENCODERS[name]
    assert encoder is not None

    encoded = encoder.encode(data)

    assert isinstance(encoded, bytes)
    assert encoder.decode(encoded) == data


@pytest.mark.parametrize(("name", "expected"), BYTES_PER_SYMBOL)
def test_bytes_per_symbol(name: str, expected: int) -> None:
    encoder = concrete.ENCODERS[name]
    assert encoder is not None

    if isinstance(encoder, encoder_base.EncoderBase):
        assert len(encoder.zero.encode("utf-8")) == expected

    assert encoder.bytes_per_symbol == expected


@pytest.mark.parametrize(("name", "invalid"), INVALID)
def test_invalid(name: str, invalid: bytes) -> None:
    encoder = concrete.ENCODERS[name]
    assert encoder is not None

    with pytest.raises(ValueError, match="Invalid character"):
        encoder.decode(invalid)
