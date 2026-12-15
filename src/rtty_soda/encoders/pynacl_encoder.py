from typing import Protocol

__all__ = ["PyNaClEncoder"]


class PyNaClEncoder(Protocol):
    """PyNaCl contract."""

    @staticmethod
    def encode(data: bytes) -> bytes: ...

    @staticmethod
    def decode(data: bytes) -> bytes: ...
