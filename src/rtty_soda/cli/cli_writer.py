import pathlib

import click

from rtty_soda import interfaces

__all__ = ["CliWriter"]


class CliWriter(interfaces.Writer):
    def __init__(self, target: pathlib.Path | None) -> None:
        self.target = target if isinstance(target, pathlib.Path) else "-"
        self.tty_cursor_fix = True

        if isinstance(target, pathlib.Path) and target.exists():
            click.confirm(
                f"Overwrite the output file? ({target})",
                default=False,
                abort=True,
            )

    def write_str(self, data: str) -> None:
        with click.open_file(
            self.target, mode="w", encoding="utf-8", errors="strict"
        ) as fd:
            click.echo(data, file=fd, nl=False)

            if fd.isatty() and data and not data.endswith("\n"):
                click.echo(file=fd)

    def write_bytes(self, data: bytes | bytearray) -> None:
        with click.open_file(self.target, mode="wb") as fd:
            click.echo(data, file=fd, nl=False)

            if fd.isatty() and data and not data.endswith(b"\n"):
                click.echo(b"\n", file=fd, nl=False)

    def write_diag(self, message: str) -> None:
        if self.target == "-" and self.tty_cursor_fix:
            click.echo(err=True)
            self.tty_cursor_fix = False

        click.echo(message, err=True)
