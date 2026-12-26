import pytest

from rtty_soda.archivers import ARCHIVERS
from rtty_soda.archivers import UNARCHIVERS
from rtty_soda.encoders import scsu_encode
from rtty_soda.message_codec import MessageCodec

TEXT_MESSAGE = "  qwe йцу \n\ntrailing spaces  "
BINARY_MESSAGE = b"\x00\x01 \t\r\n\xff\xfe\x80"


@pytest.mark.parametrize("text_mode", [True, False])
@pytest.mark.parametrize("compression", ARCHIVERS.keys())
def test_pack_unpack(text_mode: bool, compression: str) -> None:
    message = TEXT_MESSAGE if text_mode else BINARY_MESSAGE

    codec = MessageCodec(
        text_mode=text_mode,
        archiver=ARCHIVERS[compression],
        unarchiver=UNARCHIVERS[compression],
    )

    packed = codec.pack(message)

    assert packed.plaintext_length == len(message)

    unarchiver = UNARCHIVERS[compression]
    uncompressed = (
        unarchiver(packed.data) if unarchiver is not None else packed.data
    )
    expected = scsu_encode(TEXT_MESSAGE) if text_mode else BINARY_MESSAGE

    if compression != "raw":
        assert packed.data != expected

    assert uncompressed == expected
    assert codec.unpack(packed.data) == message
