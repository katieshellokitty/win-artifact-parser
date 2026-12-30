"""A tiny Xpress Huffman encoder for tests.

Every symbol gets a 9-bit code, so a symbol's code is simply its number. That
compresses nothing, but it is valid data for the decompressor.
"""

import struct

FLAT_TABLE = b"\x99" * 256  # 512 symbols, 9 bits each


def encode(symbols):
    """Encode one block from (value, bit count) pairs."""
    text = "".join(f"{value:0{bits}b}" for value, bits in symbols)
    text = text.ljust((len(text) + 15) // 16 * 16, "0").ljust(32, "0")
    words = [int(text[i:i + 16], 2) for i in range(0, len(text), 16)]
    if len(text) - sum(bits for _, bits in symbols) < 16:
        words.append(0)  # the reader always keeps one spare word loaded
    return FLAT_TABLE + struct.pack(f"<{len(words)}H", *words)


def compress_literals(data):
    return encode([(byte, 9) for byte in data])
