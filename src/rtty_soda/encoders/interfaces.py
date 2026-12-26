from typing import ClassVar
from typing import Protocol

__all__ = ["Encoder", "PyNaClEncoder"]


class PyNaClEncoder(Protocol):
    """PyNaCl contract."""

    @staticmethod
    def encode(data: bytes) -> bytes: ...

    @staticmethod
    def decode(data: bytes) -> bytes: ...


class Encoder(PyNaClEncoder, Protocol):
    bytes_per_symbol: ClassVar[int]
