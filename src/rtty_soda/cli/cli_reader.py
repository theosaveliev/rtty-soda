from typing import TYPE_CHECKING
from typing import BinaryIO
from typing import TextIO
from typing import cast

from rtty_soda import interfaces

if TYPE_CHECKING:
    import pathlib

import click

__all__ = ["CliReader"]


class CliReader(interfaces.Reader):
    def __init__(self, source: pathlib.Path) -> None:
        self.source = source

    def read_str(self) -> str:
        with click.open_file(
            self.source, mode="rt", encoding="utf-8", errors="strict"
        ) as fd:
            return cast("TextIO", fd).read()

    def read_bytes(self) -> bytes:
        with click.open_file(self.source, mode="rb") as fd:
            return cast("BinaryIO", fd).read()
