"""Build synthetic registry hives and transaction logs for testing.

Regenerate the samples with:
    python -m tests.build_hive samples/
"""

import codecs
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

from winartifacts import hivelog, registry
from tests.build_lnk import file_item, root_item, to_filetime, volume_item

REG_SZ = 1
REG_BINARY = 3
REG_DWORD = 4
EXECUTABLE_GUID = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
SHORTCUT_GUID = "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"
EPOCH_KEY_TIME = datetime(2026, 9, 1, tzinfo=timezone.utc)


def key(name, values=(), subkeys=(), last_written=EPOCH_KEY_TIME):
    return {"name": name, "values": list(values), "subkeys": list(subkeys),
            "last_written": last_written}


class HiveWriter:
    def __init__(self):
        self.cells = bytearray(32)  # room for the hbin header

    def alloc(self, payload):
        size = (4 + len(payload) + 7) // 8 * 8
        offset = len(self.cells)
        self.cells += struct.pack("<i", -size) + payload + b"\x00" * (size - 4 - len(payload))
        return offset

    def value(self, name, value_type, data):
        name_bytes = name.encode("latin-1")
        if len(data) <= 4:
            size, offset_field = len(data) | 0x80000000, data.ljust(4, b"\x00")
        elif len(data) > registry.BIG_DATA_SEGMENT:
            chunks = [data[i:i + registry.BIG_DATA_SEGMENT]
                      for i in range(0, len(data), registry.BIG_DATA_SEGMENT)]
            segments = b"".join(struct.pack("<I", self.alloc(c)) for c in chunks)
            big = self.alloc(b"db" + struct.pack("<HII", len(chunks), self.alloc(segments), 0))
            size, offset_field = len(data), struct.pack("<I", big)
        else:
            size, offset_field = len(data), struct.pack("<I", self.alloc(data))
        payload = (b"vk" + struct.pack("<HI", len(name_bytes), size) + offset_field
                   + struct.pack("<IHH", value_type, registry.VALUE_COMP_NAME, 0) + name_bytes)
        return self.alloc(payload)

    def key(self, spec, root=False):
        name = spec["name"].encode("latin-1")
        # Windows never moves the root key, so reserve its cell before anything else
        reserved = self.alloc(b"\x00" * (76 + len(name))) if root else None
        value_offsets = [self.value(*v) for v in spec["values"]]
        value_list = (self.alloc(b"".join(struct.pack("<I", o) for o in value_offsets))
                      if value_offsets else registry.NO_LIST)
        subkey_offsets = [self.key(child) for child in spec["subkeys"]]
        subkey_list = (self.alloc(b"lf" + struct.pack("<H", len(subkey_offsets)) + b"".join(
            struct.pack("<I4s", o, b"\x00" * 4) for o in subkey_offsets))
            if subkey_offsets else registry.NO_LIST)
        flags = registry.KEY_COMP_NAME | (0x0C if root else 0)  # root: HIVE_ENTRY | NO_DELETE
        payload = struct.pack(
            "<2sHQ" + "I" * 15 + "HH", b"nk", flags, to_filetime(spec["last_written"]),
            0, 0, len(subkey_offsets), 0, subkey_list, registry.NO_LIST,
            len(value_offsets), value_list, NO_SECURITY, registry.NO_LIST,
            0, 0, 0, 0, 0, len(name), 0) + name
        if root:
            self.cells[reserved + 4:reserved + 4 + len(payload)] = payload
            return reserved
        return self.alloc(payload)

    def build(self, root_spec, dirty=False):
        root_offset = self.key(root_spec, root=True)
        bins = self.cells.ljust((len(self.cells) + 4095) // 4096 * 4096, b"\x00")
        struct.pack_into("<4sII", bins, 0, b"hbin", 0, len(bins))

        base = bytearray(4096)
        struct.pack_into("<4sIIQIIIIIII", base, 0, b"regf", 2, 1 if dirty else 2,
                         to_filetime(EPOCH_KEY_TIME), 1, 5, 0, 1, root_offset, len(bins), 1)
        checksum = 0
        for i in range(0, 508, 4):
            checksum ^= struct.unpack_from("<I", base, i)[0]
        struct.pack_into("<I", base, 508, checksum)
        return bytes(base) + bytes(bins)


NO_SECURITY = registry.NO_LIST


def userassist_data(run_count, last_run, focus_count=1, focus_ms=60000):
    data = bytearray(72)
    struct.pack_into("<IIII", data, 0, 0, run_count, focus_count, focus_ms)
    for i in range(16, 56, 4):
        struct.pack_into("<f", data, i, -1.0)
    struct.pack_into("<Q", data, 60, to_filetime(last_run))
    return bytes(data)


def userassist_value(path, run_count, last_run, **kwargs):
    return (codecs.encode(path, "rot_13"), REG_BINARY,
            userassist_data(run_count, last_run, **kwargs))


def recentdoc_data(name):
    # UTF-16 name, then shell item data and the .lnk name, which the parser skips
    return (name.encode("utf-16-le") + b"\x00\x00" + b"\x14\x00\x32\x00" + b"\x00" * 16
            + (name + ".lnk").encode("latin-1") + b"\x00")


def sz(text):
    return text.encode("utf-16-le") + b"\x00\x00"


def mru(*indexes):
    return ("MRUListEx", REG_BINARY,
            b"".join(struct.pack("<I", i) for i in indexes) + b"\xff\xff\xff\xff")


def sample_tree(extra_values=()):
    utc = timezone.utc
    userassist_key = key("UserAssist", subkeys=[
        key(EXECUTABLE_GUID, subkeys=[key("Count", values=[
            (codecs.encode("UEME_CTLSESSION", "rot_13"), REG_BINARY, b"\x00" * 1612),
            userassist_value("E:\\tools\\payload_tool.exe", 3,
                             datetime(2026, 9, 4, 22, 11, 40, tzinfo=utc),
                             focus_count=3, focus_ms=95000),
            userassist_value("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe", 12,
                             datetime(2026, 9, 4, 22, 9, 52, tzinfo=utc)),
            *extra_values,
        ])]),
        key(SHORTCUT_GUID, subkeys=[key("Count", values=[
            userassist_value("{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}\\Word.lnk", 41,
                             datetime(2026, 9, 5, 18, 30, 15, tzinfo=utc),
                             focus_count=38, focus_ms=7_380_000),
        ])]),
    ])
    recentdocs_key = key("RecentDocs", values=[
        mru(1, 0),
        ("0", REG_BINARY, recentdoc_data("tools")),
        ("1", REG_BINARY, recentdoc_data("case_notes.docx")),
    ], subkeys=[
        key(".docx", values=[mru(0), ("0", REG_BINARY, recentdoc_data("case_notes.docx"))],
            last_written=datetime(2026, 9, 5, 18, 30, 27, tzinfo=utc)),
        key("Folder", values=[mru(0), ("0", REG_BINARY, recentdoc_data("tools"))],
            last_written=datetime(2026, 9, 4, 22, 9, 31, tzinfo=utc)),
    ], last_written=datetime(2026, 9, 5, 18, 30, 27, tzinfo=utc))

    runmru_key = key("RunMRU", values=[
        ("MRUList", REG_SZ, sz("ba")),
        ("a", REG_SZ, sz("notepad\\1")),
        ("b", REG_SZ, sz("cmd\\1")),
    ], last_written=datetime(2026, 9, 4, 22, 9, 50, tzinfo=utc))
    typedpaths_key = key("TypedPaths", values=[
        ("url1", REG_SZ, sz("E:\\tools")),
        ("url2", REG_SZ, sz("C:\\Users\\student\\Documents")),
    ], last_written=datetime(2026, 9, 4, 22, 9, 30, tzinfo=utc))
    browsed = datetime(2026, 9, 4, 22, 9, 31, tzinfo=utc)
    end = b"\x00\x00"
    bagmru_key = key("BagMRU", values=[mru(0), ("0", REG_BINARY, root_item() + end)], subkeys=[
        key("0", values=[mru(0), ("0", REG_BINARY, volume_item("E:\\") + end)], subkeys=[
            key("0", values=[mru(0), ("0", REG_BINARY, file_item(
                "tools", datetime(2026, 9, 4, 22, 10, 4, tzinfo=utc), folder=True) + end)],
                last_written=browsed)], last_written=browsed)], last_written=browsed)

    explorer = key("Explorer", subkeys=[userassist_key, recentdocs_key, runmru_key, typedpaths_key])
    path_down = key("Software", subkeys=[key("Microsoft", subkeys=[key("Windows", subkeys=[
        key("CurrentVersion", subkeys=[explorer]),
        key("Shell", subkeys=[bagmru_key])])])])
    return key("ROOT", subkeys=[path_down, key("Console", values=[
        ("QuickEdit", REG_DWORD, struct.pack("<I", 1))])])


def build_hive(dirty=False, extra_values=()):
    return HiveWriter().build(sample_tree(extra_values), dirty=dirty)


def build_system_hive(windows7=False):
    """A SYSTEM hive with one USB drive that has a serial number and one without."""
    utc = timezone.utc

    def dates(**times):
        keys = []
        for label, when in times.items():
            number, data = registry.USB_DATES[label], struct.pack("<Q", to_filetime(when))
            if windows7:
                keys.append(key(f"{number:08X}", subkeys=[
                    key("00000000", values=[("Data", REG_BINARY, data)])]))
            else:
                keys.append(key(f"{number:04X}", values=[("", REG_BINARY, data)]))
        return [key("Properties", subkeys=[key(registry.USB_DATES_GUID.lower(), subkeys=keys)])]

    usbstor = key("USBSTOR", subkeys=[
        key("Disk&Ven_Kingston&Prod_DataTraveler_3.0&Rev_PMAP", subkeys=[
            key("60A44C413C5FE2A0&0", values=[
                ("FriendlyName", REG_SZ, sz("Kingston DataTraveler 3.0 USB Device"))],
                subkeys=dates(first_install=datetime(2026, 9, 4, 22, 8, 55, tzinfo=utc),
                              last_connected=datetime(2026, 9, 4, 22, 8, 55, tzinfo=utc),
                              last_removed=datetime(2026, 9, 4, 22, 14, 20, tzinfo=utc)))]),
        key("Disk&Ven_Generic&Prod_Flash_Disk&Rev_8.07", subkeys=[key("6&1f3b2c4d&0")]),
    ])
    return HiveWriter().build(key("ROOT", subkeys=[
        key("Select", values=[("Current", REG_DWORD, struct.pack("<I", 1))]),
        key("ControlSet001", subkeys=[key("Enum", subkeys=[usbstor])])]))


def build_log(old, new, sequence, page_size=512):
    """A transaction log whose single entry turns hive `old` into `new`."""
    start = hivelog.BASE_BLOCK_SIZE
    old_body, new_body = old[start:].ljust(len(new) - start, b"\x00"), new[start:]
    changed = [o for o in range(0, len(new_body), page_size)
               if old_body[o:o + page_size] != new_body[o:o + page_size]]
    body = b"".join(struct.pack("<II", o, page_size) for o in changed)
    body += b"".join(new_body[o:o + page_size] for o in changed)
    size = (hivelog.ENTRY_HEADER_SIZE + len(body) + 511) // 512 * 512
    body = body.ljust(size - hivelog.ENTRY_HEADER_SIZE, b"\x00")
    header = struct.pack("<4s5IQ", b"HvLE", size, 0, sequence, len(new_body), len(changed),
                         hivelog.marvin32(body))
    return old[:hivelog.LOG_HEADER_SIZE] + header + struct.pack("<Q", hivelog.marvin32(header)) + body


if __name__ == "__main__":
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "samples")
    out_dir.mkdir(exist_ok=True)
    (out_dir / "NTUSER_SYNTHETIC.DAT").write_bytes(build_hive())
    (out_dir / "SYSTEM").write_bytes(build_system_hive())
    print(f"Wrote samples to {out_dir}/")
