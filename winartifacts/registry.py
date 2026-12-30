"""Parser for Windows Registry hive files and the user activity they record.

The hive reader walks the "regf" format directly: a 4 KB base block, then
hive bins full of cells. Keys are "nk" cells, values are "vk" cells, and
subkey lists are "lf", "lh", "li" or "ri" cells. Large values (over 16,344
bytes) are split across "db" big-data cells.

Artifacts extracted:

UserAssist  Programs and shortcuts launched through Explorer (Start menu,
            desktop, taskbar), with run count, focus count, focus time and
            last run time. Value names are ROT13-encoded.
RecentDocs  Files and folders the user recently opened, per extension, in
            most-recent-first order from the MRUListEx value.
RunMRU      Commands typed into the Run box (Win+R).
TypedPaths  Paths typed into the Explorer address bar.
ShellBags   Folders the user browsed in Explorer. They remain after a folder
            is deleted or a drive is removed. Found in UsrClass.dat, and in
            NTUSER.DAT for the desktop and network locations.
USB         USB storage devices that were connected, from the SYSTEM hive.

Reference: Joachim Metz's libregf "Windows NT Registry File (REGF) format".
"""

import codecs
import struct
import sys
from pathlib import Path

from . import hivelog, shellitems
from .lnk import filetime_to_iso

HBIN_START = 0x1000
BIG_DATA_SEGMENT = 16344
KEY_COMP_NAME = 0x20
VALUE_COMP_NAME = 0x01
NO_LIST = 0xFFFFFFFF

USERASSIST_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"
RECENTDOCS_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs"

RUNMRU_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"
TYPEDPATHS_PATH = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"
BAGMRU_PATHS = (
    "Software\\Microsoft\\Windows\\Shell\\BagMRU",  # NTUSER.DAT
    "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU",  # UsrClass.dat
)
MAX_DEPTH = 64  # stops a damaged hive from sending the reader in circles

# Device property set that holds a USB device's connection times
USB_DATES_GUID = "{83DA6326-97A6-4088-9453-A1923F573B29}"
USB_DATES = {"first_install": 0x65, "last_connected": 0x66, "last_removed": 0x67}

USERASSIST_TYPES = {
    "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}": "Executable",
    "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}": "Shortcut",
}

# Known folder GUIDs that prefix many UserAssist paths
KNOWN_FOLDERS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "C:\\Windows\\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "C:\\Windows\\SysWOW64",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "C:\\Windows",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "C:\\Program Files",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "C:\\Program Files (x86)",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "%AppData%\\Microsoft\\Windows\\Start Menu\\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "%AppData%\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned",
}


class RegistryParseError(ValueError):
    """Raised when a file is not a valid hive or a cell is malformed."""


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


class Hive:
    def __init__(self, data, source):
        if len(data) < HBIN_START or data[:4] != b"regf":
            raise RegistryParseError(f"{source}: not a registry hive (missing regf signature)")
        self.data = data
        self.source = source
        # Primary and secondary sequence numbers differ when the hive was not
        # cleanly written; recent changes may still be in the .LOG1/.LOG2 files
        self.dirty = _u32(data, 4) != _u32(data, 8)
        self.minor_version = _u32(data, 0x18)
        self.root = Key(self, _u32(data, 0x24))

    def cell(self, offset):
        position = HBIN_START + offset
        size = abs(struct.unpack_from("<i", self.data, position)[0])
        if size < 8 or position + size > len(self.data):
            raise RegistryParseError(f"{self.source}: bad cell at offset 0x{offset:X}")
        return self.data[position + 4:position + size]


class Key:
    def __init__(self, hive, offset):
        cell = hive.cell(offset)
        if cell[:2] != b"nk":
            raise RegistryParseError(f"{hive.source}: expected key cell at 0x{offset:X}")
        self.hive = hive
        flags = _u16(cell, 2)
        self.last_written = filetime_to_iso(_u64(cell, 4))
        self._subkey_count = _u32(cell, 20)
        self._subkey_list = _u32(cell, 28)
        self._value_count = _u32(cell, 36)
        self._value_list = _u32(cell, 40)
        raw_name = cell[76:76 + _u16(cell, 72)]
        if flags & KEY_COMP_NAME:
            self.name = raw_name.decode("latin-1")
        else:
            self.name = raw_name.decode("utf-16-le", errors="replace")

    def _list_offsets(self, offset, depth=0):
        if depth > MAX_DEPTH:
            raise RegistryParseError(f"{self.hive.source}: subkey lists are nested too deeply")
        cell = self.hive.cell(offset)
        kind, count = cell[:2], _u16(cell, 2)
        if kind in (b"lf", b"lh"):  # offset + 4-byte hint or hash
            return [_u32(cell, 4 + i * 8) for i in range(count)]
        if kind == b"li":  # offsets only
            return [_u32(cell, 4 + i * 4) for i in range(count)]
        if kind == b"ri":  # index of other lists, used by very large keys
            offsets = []
            for i in range(count):
                offsets.extend(self._list_offsets(_u32(cell, 4 + i * 4), depth + 1))
            return offsets
        raise RegistryParseError(f"{self.hive.source}: unknown subkey list type {kind!r}")

    def subkeys(self):
        if self._subkey_count == 0 or self._subkey_list == NO_LIST:
            return []
        return [Key(self.hive, o) for o in self._list_offsets(self._subkey_list)]

    def subkey(self, name):
        name = name.lower()  # registry names are case-insensitive
        return next((k for k in self.subkeys() if k.name.lower() == name), None)

    def find(self, path):
        key = self
        for part in path.split("\\"):
            key = key.subkey(part)
            if key is None:
                return None
        return key

    def values(self):
        if self._value_count == 0 or self._value_list == NO_LIST:
            return []
        offsets = self.hive.cell(self._value_list)
        return [Value(self.hive, _u32(offsets, i * 4)) for i in range(self._value_count)]

    def value(self, name):
        name = name.lower()
        return next((v for v in self.values() if v.name.lower() == name), None)


class Value:
    def __init__(self, hive, offset):
        cell = hive.cell(offset)
        if cell[:2] != b"vk":
            raise RegistryParseError(f"{hive.source}: expected value cell at 0x{offset:X}")
        name_length = _u16(cell, 2)
        size = _u32(cell, 4)
        data_offset = _u32(cell, 8)
        self.type = _u32(cell, 12)
        flags = _u16(cell, 16)
        raw_name = cell[20:20 + name_length]
        if not name_length:
            self.name = "(default)"
        elif flags & VALUE_COMP_NAME:
            self.name = raw_name.decode("latin-1")
        else:
            self.name = raw_name.decode("utf-16-le", errors="replace")

        if size & 0x80000000:
            # Data of 4 bytes or less is stored in the offset field itself
            self.data = cell[8:8 + (size & 0x7FFFFFFF)]
        elif size == 0:
            self.data = b""
        else:
            data_cell = hive.cell(data_offset)
            if size > BIG_DATA_SEGMENT and hive.minor_version >= 4 and data_cell[:2] == b"db":
                count = _u16(data_cell, 2)
                segments = hive.cell(_u32(data_cell, 4))
                chunks = b"".join(hive.cell(_u32(segments, i * 4))[:BIG_DATA_SEGMENT]
                                  for i in range(count))
                self.data = chunks[:size]
            else:
                self.data = data_cell[:size]


def _resolve_known_folder(path):
    for guid, folder in KNOWN_FOLDERS.items():
        if path.upper().startswith(guid):
            return folder + path[len(guid):]
    return path


def userassist(hive):
    """Decode every UserAssist entry in an NTUSER.DAT hive."""
    root = hive.root.find(USERASSIST_PATH)
    if root is None:
        return []
    entries = []
    for guid_key in root.subkeys():
        count_key = guid_key.subkey("Count")
        if count_key is None:
            continue
        for value in count_key.values():
            name = codecs.decode(value.name, "rot_13")
            if name.startswith("UEME_"):  # session bookkeeping, not a program
                continue
            data = value.data
            if len(data) >= 72:  # Windows 7 and later
                run_count, focus_count, focus_ms = _u32(data, 4), _u32(data, 8), _u32(data, 12)
                last_run = filetime_to_iso(_u64(data, 60))
            elif len(data) == 16:  # Windows XP: counts start at 5
                run_count = max(_u32(data, 4) - 5, 0)
                focus_count = focus_ms = None
                last_run = filetime_to_iso(_u64(data, 8))
            else:
                continue
            entries.append({
                "entry": _resolve_known_folder(name),
                "raw_name": name,
                "type": USERASSIST_TYPES.get(guid_key.name.upper(), guid_key.name),
                "run_count": run_count,
                "focus_count": focus_count,
                "focus_seconds": round(focus_ms / 1000, 1) if focus_ms is not None else None,
                "last_run": last_run,
            })
    return entries


def _mru_order(key):
    value = key.value("MRUListEx")
    if value is None:
        return []
    order = []
    for offset in range(0, len(value.data) - 3, 4):
        index = _u32(value.data, offset)
        if index == NO_LIST:  # end of list marker
            break
        order.append(index)
    return order


def _utf16_prefix(data):
    end = 0
    while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
        end += 2
    return data[:end].decode("utf-16-le", errors="replace")


def recentdocs(hive):
    """List RecentDocs entries in most-recent-first order for every subkey.

    Only the key's last-written time is recorded, and it corresponds to the
    entry at MRU position 0, so only that entry gets a timestamp.
    """
    root = hive.root.find(RECENTDOCS_PATH)
    if root is None:
        return []
    entries = []
    for key in [root] + root.subkeys():
        label = "RecentDocs" if key is root else f"RecentDocs\\{key.name}"
        values = {v.name: v for v in key.values()}
        for position, index in enumerate(_mru_order(key)):
            value = values.get(str(index))
            if value is None:
                continue
            entries.append({
                "key": label,
                "entry": _utf16_prefix(value.data),
                "mru_position": position,
                "last_opened": key.last_written if position == 0 else None,
            })
    return entries


def runmru(hive):
    """Commands from the Run box, most recent first.

    Values are named a, b, c... and MRUList spells out their order. As with
    RecentDocs, the key's last-written time belongs to the newest entry only.
    """
    key = hive.root.find(RUNMRU_PATH)
    if key is None:
        return []
    values = {v.name: v for v in key.values()}
    order = _utf16_prefix(values["MRUList"].data) if "MRUList" in values else ""
    entries = []
    for position, letter in enumerate(order):
        if letter not in values:
            continue
        command = _utf16_prefix(values[letter].data)
        entries.append({
            "entry": command[:-2] if command.endswith("\\1") else command,
            "mru_position": position,
            "last_used": key.last_written if position == 0 else None,
        })
    return entries


def typedpaths(hive):
    """Paths typed into the Explorer address bar. url1 is the most recent."""
    key = hive.root.find(TYPEDPATHS_PATH)
    if key is None:
        return []
    numbered = [(int(v.name[3:]), v) for v in key.values()
                if v.name.lower().startswith("url") and v.name[3:].isdigit()]
    return [{
        "entry": _utf16_prefix(value.data),
        "mru_position": number - 1,
        "last_used": key.last_written if number == 1 else None,
    } for number, value in sorted(numbered, key=lambda pair: pair[0])]


def _walk_bags(key, parents, entries, depth=0):
    """Follow BagMRU, where value N describes the folder stored in subkey N."""
    if depth > MAX_DEPTH:
        return
    values = {v.name: v for v in key.values()}
    subkeys = {k.name: k for k in key.subkeys()}
    positions = {index: position for position, index in enumerate(_mru_order(key))}
    for name in sorted((n for n in values if n.isdigit()), key=int):
        items = shellitems.parse_item_list(values[name].data)
        if not items:
            continue
        path = parents + [item["name"] for item in items]
        position = positions.get(int(name))
        folder = items[-1]
        entries.append({
            "entry": shellitems.join_path(path),
            "type": folder["type"],
            "mru_position": position,
            "last_interacted": key.last_written if position == 0 else None,
            "folder_created": folder.get("created"),
            "folder_modified": folder.get("modified"),
            "folder_accessed": folder.get("accessed"),
            "mft_entry": folder.get("mft_entry"),
        })
        if name in subkeys:
            _walk_bags(subkeys[name], path, entries, depth + 1)


def shellbags(hive):
    """List every folder recorded in ShellBags."""
    entries = []
    for path in BAGMRU_PATHS:
        root = hive.root.find(path)
        if root is not None:
            _walk_bags(root, [], entries)
    return entries


def _device_date(device, number):
    """Read one connection time, stored under Properties\\{guid}\\00XX."""
    dates = device.find(f"Properties\\{USB_DATES_GUID}")
    if dates is None:
        return None
    for width in (4, 8):  # Windows 8 and later, then Windows 7
        key = dates.subkey(f"{number:0{width}X}")
        if key is None:
            continue
        nested = key.subkey("00000000")  # Windows 7 adds one more level
        for candidate in (key.value("(default)"), nested and nested.value("Data")):
            if candidate and len(candidate.data) >= 8:
                return filetime_to_iso(_u64(candidate.data, 0))
    return None


def usb_devices(hive):
    """List USB storage devices from a SYSTEM hive."""
    select = hive.root.subkey("Select")
    current = select.value("Current") if select else None
    if current is None or len(current.data) < 4:
        return []
    usbstor = hive.root.find(f"ControlSet{_u32(current.data, 0):03d}\\Enum\\USBSTOR")
    if usbstor is None:
        return []
    entries = []
    for product in usbstor.subkeys():
        for device in product.subkeys():
            name = device.value("FriendlyName")
            # Windows makes up an ID with & as its second character when the
            # device has no serial number of its own
            invented = device.name[1:2] == "&"
            entry = {
                "device": product.name,
                "friendly_name": _utf16_prefix(name.data) if name else product.name,
                "serial": device.name if invented else device.name.rsplit("&", 1)[0],
                "serial_is_unique": not invented,
            }
            for label, number in USB_DATES.items():
                entry[label] = _device_date(device, number)
            entries.append(entry)
    return entries


EXTRACTORS = {
    "userassist": userassist, "recentdocs": recentdocs, "runmru": runmru,
    "typedpaths": typedpaths, "shellbags": shellbags, "usb": usb_devices,
}


def _load(path, use_logs):
    """Read a hive, replaying its transaction logs if it needs them."""
    data = Path(path).read_bytes()
    hive = Hive(data, str(path))
    if not hive.dirty:
        return hive, 0
    logs = [p.read_bytes() for p in hivelog.find_logs(path)] if use_logs else []
    data, applied, gap = hivelog.replay(data, logs)
    if applied:
        note = " (some earlier entries are missing from the logs)" if gap else ""
        print(f"[*] {path}: applied {applied} transaction log entries{note}", file=sys.stderr)
        dirty, hive = hive.dirty, Hive(data, str(path))
        hive.dirty = dirty
    else:
        print(f"[!] {path}: hive is dirty; recent changes may only be in its "
              ".LOG1/.LOG2 transaction logs, which were not found or not usable",
              file=sys.stderr)
    return hive, applied


def parse_registry(path, use_logs=True):
    """Parse an NTUSER.DAT, UsrClass.dat or SYSTEM hive."""
    try:
        hive, applied = _load(path, use_logs)
        result = {"source_file": str(path), "dirty": hive.dirty, "log_entries_applied": applied}
        for name, extract in EXTRACTORS.items():
            try:
                result[name] = extract(hive)
            except (struct.error, RegistryParseError) as exc:
                # One damaged key should not hide everything else in the hive
                print(f"[!] {path}: could not read {name} ({exc})", file=sys.stderr)
                result[name] = []
    except struct.error as exc:
        raise RegistryParseError(f"{path}: truncated or malformed ({exc})") from exc
    return result


ROW_FIELDS = ["source_file", "artifact", "key", "entry", "run_count", "focus_count",
              "focus_seconds", "mru_position", "timestamp"]


def summary_rows(parsed):
    """One flat row per entry, whatever artifact it came from."""
    rows = []

    def add(artifact, key, item, timestamp, entry=None):
        row = dict.fromkeys(ROW_FIELDS)
        row.update({"source_file": parsed["source_file"], "artifact": artifact, "key": key,
                    "entry": entry or item["entry"], "timestamp": timestamp})
        for field in ("run_count", "focus_count", "focus_seconds", "mru_position"):
            row[field] = item.get(field)
        rows.append(row)

    for item in parsed["userassist"]:
        add("UserAssist", item["type"], item, item["last_run"])
    for item in parsed["recentdocs"]:
        add("RecentDocs", item["key"], item, item["last_opened"])
    for item in parsed["runmru"]:
        add("RunMRU", "RunMRU", item, item["last_used"])
    for item in parsed["typedpaths"]:
        add("TypedPaths", "TypedPaths", item, item["last_used"])
    for item in parsed["shellbags"]:
        add("ShellBags", item["type"], item, item["last_interacted"])
    for item in parsed["usb"]:
        add("USB", item["device"], item, item["last_connected"],
            entry=f"{item['friendly_name']} (serial {item['serial']})")
    return rows


def to_timeline_records(parsed):
    records = []

    def add(timestamp, artifact, event, description):
        if timestamp:
            records.append({"timestamp": timestamp, "artifact": artifact, "event": event,
                            "description": description, "source_file": parsed["source_file"]})

    for item in parsed["userassist"]:
        add(item["last_run"], "UserAssist", "Program launched via Explorer",
            f"{item['entry']} (run count {item['run_count']})")
    seen = set()  # the same file often heads both RecentDocs and its extension subkey
    for item in parsed["recentdocs"]:
        if (item["last_opened"], item["entry"]) not in seen:
            seen.add((item["last_opened"], item["entry"]))
            add(item["last_opened"], "RecentDocs", "Recent file or folder opened",
                f"{item['entry']} ({item['key']})")
    for item in parsed["runmru"]:
        add(item["last_used"], "RunMRU", "Command entered in Run box", item["entry"])
    for item in parsed["typedpaths"]:
        add(item["last_used"], "TypedPaths", "Path typed in Explorer", item["entry"])
    for item in parsed["shellbags"]:
        add(item["last_interacted"], "ShellBags", "Folder browsed in Explorer", item["entry"])
    for item in parsed["usb"]:
        name = f"{item['friendly_name']} (serial {item['serial']})"
        add(item["first_install"], "USB", "USB device first connected", name)
        add(item["last_connected"], "USB", "USB device last connected", name)
        add(item["last_removed"], "USB", "USB device last removed", name)
    return records
