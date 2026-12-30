"""Replay registry transaction logs (.LOG1/.LOG2) into a dirty hive.

Windows 8.1 and later write registry changes to a log first and update the
hive file later. If the computer is switched off or imaged in between, the
newest activity exists only in the logs.

Each log is a copy of the hive's base block followed by "HvLE" entries. An
entry has a sequence number, a list of changed pages, and their new contents.
Two Marvin32 checksums show whether the entry was completely written.

Older logs ("DIRT" format, Windows 8 and earlier) are not supported.

The evidence is never modified: changes are applied to a copy in memory.

Reference: Maxim Suhanov's "Windows registry file format specification".
"""

import struct
from pathlib import Path

BASE_BLOCK_SIZE = 4096
LOG_HEADER_SIZE = 512
ENTRY_HEADER_SIZE = 40
MARVIN_SEED = 0x82EF4D887A4E55C5
MASK = 0xFFFFFFFF


def _rotate(value, bits):
    return ((value << bits) | (value >> (32 - bits))) & MASK


def marvin32(data):
    """Marvin32 checksum with the seed Windows uses for registry logs."""
    low, high = MARVIN_SEED & MASK, MARVIN_SEED >> 32
    # Pad with 0x80 and zeros to a multiple of 4, then add one zero word
    padded = bytes(data) + b"\x80"
    padded += b"\x00" * (-len(padded) % 4) + b"\x00" * 4
    for (word,) in struct.iter_unpack("<I", padded):
        low = (low + word) & MASK
        high ^= low
        low = (_rotate(low, 20) + high) & MASK
        high = _rotate(high, 9) ^ low
        low = (_rotate(low, 27) + high) & MASK
        high = _rotate(high, 19)
    return (high << 32) | low


def find_logs(path):
    """Find <hive>.LOG1 and <hive>.LOG2 beside the hive, ignoring case."""
    path = Path(path)
    wanted = {path.name.lower() + ".log1", path.name.lower() + ".log2"}
    return sorted(p for p in path.parent.iterdir() if p.name.lower() in wanted)


def read_entries(log):
    """Return {sequence number: (hive size, [(offset, page bytes)])}."""
    entries = {}
    if log[:4] != b"regf":
        return entries
    offset = LOG_HEADER_SIZE
    while log[offset:offset + 4] == b"HvLE" and offset + ENTRY_HEADER_SIZE <= len(log):
        size, _flags, sequence, hive_size, page_count = struct.unpack_from("<5I", log, offset + 4)
        hash1, hash2 = struct.unpack_from("<QQ", log, offset + 24)
        entry = log[offset:offset + size]
        if size < ENTRY_HEADER_SIZE or len(entry) < size:
            break
        if marvin32(entry[ENTRY_HEADER_SIZE:]) != hash1 or marvin32(entry[:32]) != hash2:
            break  # half-written entry, so nothing after it can be trusted
        pages, position = [], ENTRY_HEADER_SIZE + page_count * 8
        for index in range(page_count):
            page_offset, page_size = struct.unpack_from("<II", entry, ENTRY_HEADER_SIZE + index * 8)
            pages.append((page_offset, entry[position:position + page_size]))
            position += page_size
        entries[sequence] = (hive_size, pages)
        offset += size
    return entries


def replay(hive, logs):
    """Apply log entries to hive bytes.

    Returns (new bytes, entries applied, whether earlier entries are missing).
    """
    entries = {}
    for log in logs:
        entries.update(read_entries(log))
    clean_sequence = struct.unpack_from("<I", hive, 8)[0]
    pending = sorted(s for s in entries if s >= clean_sequence)
    if not pending:
        return hive, 0, False

    result = bytearray(hive)
    applied, expected = 0, pending[0]
    for sequence in pending:
        if sequence != expected:
            break  # a gap means the later changes depend on missing data
        hive_size, pages = entries[sequence]
        end = max([BASE_BLOCK_SIZE + hive_size]
                  + [BASE_BLOCK_SIZE + offset + len(page) for offset, page in pages])
        if end > len(result):
            result.extend(b"\x00" * (end - len(result)))
        for offset, page in pages:
            start = BASE_BLOCK_SIZE + offset
            result[start:start + len(page)] = page
        applied += 1
        expected += 1
    return bytes(result), applied, pending[0] > clean_sequence + 1
