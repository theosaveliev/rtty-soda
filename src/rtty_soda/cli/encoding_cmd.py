from pathlib import Path

from click import argument, command

from rtty_soda.fixed_formatter import FixedFormatter

from .cli_options import CliOptions
from .cli_reader import CliReader
from .cli_types import CliTypes
from .cli_writer import CliWriter

__all__ = ["encode_cmd"]


@command()
@argument("in_encoding", type=CliTypes.ENCODING, metavar="IN_ENCODING")
@argument("out_encoding", type=CliTypes.ENCODING, metavar="OUT_ENCODING")
@argument("file", type=CliTypes.IN_PATH)
@CliOptions.output_file
@CliOptions.group_len
@CliOptions.line_len
@CliOptions.verbose
def encode_cmd(
    in_encoding: str,
    out_encoding: str,
    file: Path,
    output_file: Path | None,
    group_len: int,
    line_len: int,
    verbose: bool,
) -> None:
    """Encode file.

    See `soda encodings` for available encodings.
    """
    formatter = FixedFormatter(group_len, line_len) if group_len > 0 else None
    writer = CliWriter(output_file)
    service = EncodingService(
        in_encoding=in_encoding,
        out_encoding=out_encoding,
        formatter=formatter,
        writer=writer,
        verbose=verbose,
    )
    data = CliReader(file)
    service.encode(data)
