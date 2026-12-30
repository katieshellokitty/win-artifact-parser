"""Decoder for Windows shell items, the building blocks of Explorer paths.

A shell item list describes a location one step at a time, for example
"This PC" > "E:\\" > "tools" > "payload.exe". LNK files store one list for
their target, and ShellBags store one item per registry value.

File and folder items also carry an extension block with the long name, extra
timestamps and, on NTFS, the file's MFT entry number.

Microsoft does not document this format. Reference: Joachim Metz's libfwsi
"Windows Shell Item format".
"""

import struct
import uuid
from datetime import datetime, timezone

FILE_ENTRY_EXTENSION = b"\x04\x00\xef\xbe"  # signature 0xBEEF0004

# Some 0x1F items hold something other than a GUID, marked by a signature
WRAPPED_DRIVE = b"\x10\xb7\xa6\xf5"
SEARCH_FOLDER = b"\xd5\xdf\xa3\x23"

CONTROL_PANEL_SIGNATURE = b"\x84\x21\xde\x39"
CONTROL_PANEL_CATEGORIES = {
    0: "All Control Panel Items", 1: "Appearance and Personalization",
    2: "Hardware and Sound", 3: "Network and Internet",
    4: "Sounds, Speech, and Audio Devices", 5: "System and Security",
    6: "Clock, Language, and Region", 7: "Ease of Access", 8: "Programs",
    9: "User Accounts", 10: "Security Center", 11: "Mobile PC",
}

KNOWN_GUIDS = {
    "20D04FE0-3AEA-1069-A2D8-08002B30309D": "This PC",
    "5E5F29CE-E0A8-49D3-AF32-7A7BDC173478": "This PC",
    "208D2C60-3AEA-1069-A2D7-08002B30309D": "Network",
    "F02C1A0D-BE21-4350-88B0-7367FC96EF3C": "Network",
    "645FF040-5081-101B-9F08-00AA002F954E": "Recycle Bin",
    "59031A47-3F72-44A7-89C5-5595FE6B30EE": "User Files",
    "031E4825-7B94-4DC3-B131-E946B44C8DD5": "Libraries",
    "679F85CB-0220-4080-B29B-5540CC05AAB6": "Quick Access",
    "26EE0668-A00A-44D7-9371-BEB064C98683": "Control Panel",
    "21EC2020-3AEA-1069-A2DD-08002B30309D": "Control Panel",
    "018D5C66-4533-4307-9B53-224DE2ED1FE6": "OneDrive",
    "9343812E-1C37-4A49-A12E-4B2D810D956B": "Search Results",
    "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": "Desktop",
    "A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0": "Documents",
    "D3162B92-9365-467A-956B-92703ACA08AF": "Documents",
    "374DE290-123F-4565-9164-39C4925E467B": "Downloads",
    "088E3905-0323-4B02-9826-5D99428E115F": "Downloads",
    "3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA": "Pictures",
    "24AD3AD4-A569-4530-98E1-AB02F9417AA8": "Pictures",
    "1CF1260C-4DD0-4EBB-811F-33C572699FDE": "Music",
    "3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE": "Music",
    "A0953C92-50DC-43BF-BE83-3742FED03C9C": "Videos",
    "F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A": "Videos",
}


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _guid(raw):
    text = str(uuid.UUID(bytes_le=bytes(raw))).upper()
    return KNOWN_GUIDS.get(text, "{" + text + "}")


def _text(data, offset, unicode=False):
    if unicode:
        end = offset
        while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
            end += 2
        return data[offset:end].decode("utf-16-le", errors="replace")
    return data[offset:].split(b"\x00")[0].decode("cp1252", errors="replace")


def fat_to_iso(value):
    """Convert a packed FAT date and time (2-second precision) to ISO 8601."""
    date, time = value & 0xFFFF, value >> 16
    if not date:
        return None
    try:
        return datetime(1980 + (date >> 9), (date >> 5) & 0xF, date & 0x1F,
                        time >> 11, (time >> 5) & 0x3F, (time & 0x1F) * 2,
                        tzinfo=timezone.utc).isoformat()
    except ValueError:
        return None


def _file_entry(item):
    """Decode a file or folder item. `item` starts with its 2-byte size."""
    kind = item[2]
    result = {
        "name": _text(item, 14, unicode=bool(kind & 0x04)),
        "type": "Folder" if kind & 0x01 else "File",
        "modified": fat_to_iso(_u32(item, 8)),
    }
    signature = item.find(FILE_ENTRY_EXTENSION, 14)
    if signature < 4:
        return result
    block = item[signature - 4:]
    version = _u16(block, 2)
    result["created"] = fat_to_iso(_u32(block, 8))
    result["accessed"] = fat_to_iso(_u32(block, 12))
    offset = 18
    if version >= 7:
        reference = struct.unpack_from("<Q", block, 20)[0]
        if reference:
            result["mft_entry"] = reference & 0xFFFFFFFFFFFF
            result["mft_sequence"] = reference >> 48
        offset = 36
    offset += 2
    if version >= 9:
        offset += 4
    if version >= 8:
        offset += 4
    if version >= 3:
        result["name"] = _text(block, offset, unicode=True) or result["name"]
    return result


def parse_item(item):
    """Decode one shell item into a dict with at least "name" and "type"."""
    kind = item[2] if len(item) > 2 else 0
    unknown = {"name": f"[unknown item 0x{kind:02X}]", "type": "Unknown"}
    try:
        if kind == 0x01 and item[4:8] == CONTROL_PANEL_SIGNATURE:
            category = _u32(item, 8)
            return {"name": CONTROL_PANEL_CATEGORIES.get(category, f"Category {category}"),
                    "type": "Control Panel"}
        if kind == 0x1F and item[6:10] == WRAPPED_DRIVE:
            return {"name": _text(item, 13), "type": "Volume"}
        if kind == 0x1F and item[6:10] == SEARCH_FOLDER:
            return {"name": "Search Results", "type": "Search"}
        if kind == 0x1F:
            return {"name": _guid(item[4:20]), "type": "Root"}
        if kind == 0x2E and len(item) >= 20:
            return {"name": _guid(item[4:20]), "type": "Root"}
        if kind & 0x70 == 0x20:
            return {"name": _text(item, 3), "type": "Volume"}
        if kind & 0x70 == 0x30:
            return _file_entry(item)
        if kind & 0x70 == 0x40:
            return {"name": _text(item, 5), "type": "Network"}
        if kind == 0x61 and _u16(item, 4) == 0:
            return {"name": _text(item, 8, unicode=bool(item[3] & 0x80)), "type": "Web address"}
        if kind == 0x71:
            return {"name": _guid(item[14:30]), "type": "Control Panel"}
        if kind == 0x74 and item[6:10] == b"CFSF":  # a file entry in a wrapper
            return _file_entry(item[10:])
    except (struct.error, ValueError):
        pass
    return unknown


def split_items(data):
    """Split an item list, which ends with a zero size."""
    items, offset = [], 0
    while offset + 2 <= len(data):
        size = _u16(data, offset)
        if size < 3 or offset + size > len(data):
            break
        items.append(data[offset:offset + size])
        offset += size
    return items


def parse_item_list(data):
    return [parse_item(item) for item in split_items(data)]


def join_path(names):
    """Join item names into one path without doubling the slash after E:\\."""
    path = ""
    for name in names:
        path += name if not path or path.endswith("\\") else "\\" + name
    return path
