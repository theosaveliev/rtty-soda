from scsu.codecs import decoder
from scsu.codecs import encoder

__all__ = ["scsu_decode", "scsu_encode"]


def scsu_encode(data: str) -> bytes:
    enc = encoder.SCSUIncrementalEncoder(errors="strict")
    return enc.encode(s=data, final=True)


def scsu_decode(data: bytes) -> str:
    dec = decoder.SCSUIncrementalDecoder(errors="strict")
    return dec.decode(s=data, final=True)
