"""Xpress Huffman decompression in pure Python (MS-XCA section 2.2).

Windows 10 and 11 store Prefetch files compressed with this format. Doing the
decompression here, instead of calling Windows' own ntdll, means the files can
be examined on any operating system.

The data is a series of blocks that each expand to at most 64 KB. A block
starts with a 256-byte table holding one 4-bit code length for each of 512
symbols. Symbols 0-255 are literal bytes. Symbols 256-511 are matches: "copy
some bytes that were already written, from this far back".

Spec: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/
"""

import struct

TABLE_SIZE = 256
BLOCK_SIZE = 65536
MAX_CODE_BITS = 15


class XpressError(ValueError):
    """Raised when the compressed data is damaged."""


def _decode_table(raw):
    """Map every possible 15-bit prefix to a (symbol, code length) pair."""
    lengths = []
    for byte in raw:
        lengths += [byte & 0xF, byte >> 4]
    table = []
    # Canonical Huffman: shorter codes first, then in symbol order
    for bits in range(1, MAX_CODE_BITS + 1):
        for symbol, length in enumerate(lengths):
            if length == bits:
                table += [(symbol, bits)] * (1 << (MAX_CODE_BITS - bits))
    if len(table) != 1 << MAX_CODE_BITS:
        raise XpressError("invalid Huffman table")
    return table


class _BitReader:
    """Reads bits from 16-bit little-endian words, highest bit first."""

    def __init__(self, data, position):
        self.data = data
        self.position = position
        self.bits = (self.word() << 16) | self.word()
        self.spare = 16  # bits available beyond the 16 that are always loaded

    def word(self):
        chunk = self.data[self.position:self.position + 2]
        self.position += 2
        return int.from_bytes(chunk, "little")  # reads as zero past the end

    def peek(self, count):
        return self.bits >> (32 - count) if count else 0

    def skip(self, count):
        self.bits = (self.bits << count) & 0xFFFFFFFF
        self.spare -= count
        if self.spare < 0:
            self.bits |= self.word() << -self.spare
            self.spare += 16

    def raw(self, fmt):
        """Read a whole value that sits between the bit words."""
        value = struct.unpack_from(fmt, self.data, self.position)[0]
        self.position += struct.calcsize(fmt)
        return value


def decompress(data, size):
    """Expand Xpress Huffman data to exactly `size` bytes."""
    output = bytearray()
    position = 0
    try:
        while len(output) < size:
            raw_table = data[position:position + TABLE_SIZE]
            if len(raw_table) < TABLE_SIZE:
                raise XpressError("compressed data ends too early")
            table = _decode_table(raw_table)
            reader = _BitReader(data, position + TABLE_SIZE)
            block_end = min(len(output) + BLOCK_SIZE, size)
            while len(output) < block_end:
                if reader.position > len(data) + 4:
                    raise XpressError("compressed data ends too early")
                symbol, bits = table[reader.peek(MAX_CODE_BITS)]
                reader.skip(bits)
                if symbol < 256:
                    output.append(symbol)
                    continue
                length = symbol & 0xF
                offset_bits = (symbol >> 4) & 0xF
                if length == 15:  # long match: the real length follows
                    length = reader.raw("<B")
                    if length == 255:
                        length = reader.raw("<H") or reader.raw("<I")
                    else:
                        length += 15
                length += 3
                offset = (1 << offset_bits) + reader.peek(offset_bits)
                reader.skip(offset_bits)
                start = len(output) - offset
                if start < 0 or len(output) + length > size:
                    raise XpressError("match points outside the data")
                for index in range(start, start + length):  # may overlap itself
                    output.append(output[index])
            position = reader.position
    except struct.error as exc:
        raise XpressError("compressed data ends too early") from exc
    return bytes(output)
