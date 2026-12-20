from typing import TYPE_CHECKING, NamedTuple

from rtty_soda.encoders import scsu_decode, scsu_encode

if TYPE_CHECKING:
    from .archivers import Archiver

__all__ = ["MessageCodec", "PackedMessage"]


class PackedMessage(NamedTuple):
    data: bytes
    plaintext_length: int


class MessageCodec:
    def __init__(
        self,
        text_mode: bool,
        archiver: Archiver | None,
        unarchiver: Archiver | None,
    ) -> None:
        self.text_mode = text_mode
        self.archiver = archiver
        self.unarchiver = unarchiver

    def pack(self, message: str | bytes) -> PackedMessage:
        plaintext_len = len(message)

        if isinstance(message, str):
            message = scsu_encode(message)

        if self.archiver is not None:
            message = self.archiver(message)

        return PackedMessage(message, plaintext_len)

    def unpack(self, data: bytes) -> str | bytes:
        if self.unarchiver is not None:
            data = self.unarchiver(data)

        if self.text_mode:
            return scsu_decode(data)

        return data
