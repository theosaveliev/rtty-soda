"""Encode and compress messages before encryption."""

from typing import TYPE_CHECKING
from typing import NamedTuple

from rtty_soda.encoders import scsu

if TYPE_CHECKING:
    from rtty_soda import archivers

__all__ = ["MessageCodec", "PackedMessage"]


class PackedMessage(NamedTuple):
    """Hold the prepared message and its plaintext length.

    For binary messages, the length is measured in bytes.
    For text messages, it is the number of Unicode code points.
    """

    data: bytes
    plaintext_length: int


class MessageCodec:
    """Transform messages for encryption and reverse them after decryption."""

    def __init__(
        self,
        text_mode: bool,
        archiver: archivers.Archiver | None,
        unarchiver: archivers.Archiver | None,
    ) -> None:
        """Configure the codec.

        Args:
            text_mode: Treat messages as text instead of bytes.
            archiver: ...
            unarchiver: ...
        """
        self.text_mode = text_mode
        self.archiver = archiver
        self.unarchiver = unarchiver

    def pack(self, message: str | bytes) -> PackedMessage:
        """Prepare a message for encryption, preserving its original length."""
        plaintext_len = len(message)

        if self.text_mode and isinstance(message, str):
            message = scsu.scsu_encode(message)

        if self.archiver is not None and isinstance(message, bytes):
            message = self.archiver(message)

        if isinstance(message, str):
            message = message.encode()

        return PackedMessage(message, plaintext_len)

    def unpack(self, data: bytes) -> str | bytes:
        """Undo the pack()."""
        if self.unarchiver is not None:
            data = self.unarchiver(data)

        if self.text_mode:
            return scsu.scsu_decode(data)

        return data
