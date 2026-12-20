from typing import NamedTuple

__all__ = ["FixedBytes", "FixedFormatter"]


MIN_GROUPS_TO_SEPARATE = 2


class FixedBytes(NamedTuple):
    data: bytes | bytearray
    length: int
    groups: int


class FixedFormatter:
    def __init__(self, group_len: int, line_len: int) -> None:
        if not (0 < group_len < line_len):
            raise ValueError(f"Cannot split {line_len} in {group_len} groups")

        self.group_len = group_len
        self.line_len = line_len

    def format(self, data: bytes, bytes_per_symbol: int) -> FixedBytes:
        length, remainder = divmod(len(data), bytes_per_symbol)

        if remainder:
            raise ValueError("Data ends in an incomplete symbol")

        group_count = (length + self.group_len - 1) // self.group_len

        if group_count < MIN_GROUPS_TO_SEPARATE:
            return FixedBytes(data, length, group_count)

        group_size = self.group_len * bytes_per_symbol
        groups_per_line = (self.line_len + 1) // (self.group_len + 1)

        formatted = self.split_groups(
            data, group_size, group_count, groups_per_line
        )

        return FixedBytes(formatted, length, group_count)

    @staticmethod
    def split_groups(
        data: bytes, group_size: int, group_count: int, groups_per_line: int
    ) -> bytearray:
        newline = ord("\n")
        space = ord(" ")

        source = memoryview(data)
        dest = bytearray(len(data) + group_count - 1)

        si = 0
        di = 0

        for i in range(group_count):
            if i:
                dest[di] = newline if i % groups_per_line == 0 else space
                di += 1

            if i < group_count - 1:
                dest[di : di + group_size] = source[si : si + group_size]
                si += group_size
                di += group_size
            else:
                dest[di:] = source[si:]

        return dest
