from typing import ClassVar, Protocol

from .pynacl_encoder import PyNaClEncoder

__all__ = ["Encoder"]


class Encoder(PyNaClEncoder, Protocol):
    bytes_per_symbol: ClassVar[int]
