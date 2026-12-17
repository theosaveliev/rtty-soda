from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .encoders import Encoder

__all__ = ["encode"]


def encode(
    in_encoder: Encoder | None, out_encoder: Encoder | None, data: bytes
) -> bytes:
    if in_encoder is not None:
        data = in_encoder.decode(data)

    if out_encoder is not None:
        data = out_encoder.encode(data)

    return data
