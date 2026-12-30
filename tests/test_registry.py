import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from winartifacts import registry
from tests.build_hive import (
    REG_BINARY, build_hive, build_log, build_system_hive, userassist_value)


def parse_bytes(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "NTUSER.DAT"
        path.write_bytes(data)
        return registry.parse_registry(path)


def hive_from_bytes(data):
    return registry.Hive(data, "test")


class TestHiveReader(unittest.TestCase):
    def test_navigates_keys_case_insensitively(self):
        hive = hive_from_bytes(build_hive())
        key = hive.root.find("software\\MICROSOFT\\Windows\\CurrentVersion\\Explorer")
        self.assertIsNotNone(key)
        self.assertEqual(sorted(k.name for k in key.subkeys()), ["RecentDocs", "RunMRU", "TypedPaths", "UserAssist"])

    def test_inline_dword_value(self):
        value = hive_from_bytes(build_hive()).root.find("Console").value("QuickEdit")
        self.assertEqual(value.data, b"\x01\x00\x00\x00")

    def test_big_data_value(self):
        big = ("BigValue", REG_BINARY, bytes(range(256)) * 100)  # 25,600 bytes
        hive = hive_from_bytes(build_hive(extra_values=[big]))
        count = hive.root.find(registry.USERASSIST_PATH).subkeys()[0].subkey("Count")
        self.assertEqual(count.value("BigValue").data, big[2])

    def test_rejects_non_hive(self):
        with self.assertRaises(registry.RegistryParseError):
            parse_bytes(b"\x00" * 8192)

    def test_dirty_hive_flagged(self):
        self.assertFalse(parse_bytes(build_hive())["dirty"])
        self.assertTrue(parse_bytes(build_hive(dirty=True))["dirty"])


class TestUserAssist(unittest.TestCase):
    def setUp(self):
        self.entries = {e["raw_name"]: e for e in parse_bytes(build_hive())["userassist"]}

    def test_rot13_names_decoded_and_session_skipped(self):
        self.assertIn("E:\\tools\\payload_tool.exe", self.entries)
        self.assertFalse(any(name.startswith("UEME_") for name in self.entries))

    def test_counts_and_last_run(self):
        entry = self.entries["E:\\tools\\payload_tool.exe"]
        self.assertEqual(entry["run_count"], 3)
        self.assertEqual(entry["focus_count"], 3)
        self.assertEqual(entry["focus_seconds"], 95.0)
        self.assertEqual(entry["last_run"], "2026-09-04T22:11:40+00:00")
        self.assertEqual(entry["type"], "Executable")

    def test_known_folder_resolved(self):
        entry = self.entries["{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe"]
        self.assertEqual(entry["entry"], "C:\\Windows\\System32\\cmd.exe")

    def test_shortcut_type(self):
        word = next(e for e in self.entries.values() if e["entry"].endswith("Word.lnk"))
        self.assertEqual(word["type"], "Shortcut")
        self.assertEqual(word["run_count"], 41)


class TestRecentDocs(unittest.TestCase):
    def setUp(self):
        self.entries = parse_bytes(build_hive())["recentdocs"]

    def test_mru_order(self):
        top = [e["entry"] for e in self.entries if e["key"] == "RecentDocs"]
        self.assertEqual(top, ["case_notes.docx", "tools"])

    def test_only_most_recent_gets_timestamp(self):
        top = [e for e in self.entries if e["key"] == "RecentDocs"]
        self.assertEqual(top[0]["last_opened"], "2026-09-05T18:30:27+00:00")
        self.assertIsNone(top[1]["last_opened"])

    def test_extension_subkeys(self):
        docx = [e for e in self.entries if e["key"] == "RecentDocs\\.docx"]
        self.assertEqual(docx[0]["entry"], "case_notes.docx")


class TestTimeline(unittest.TestCase):
    def test_records_are_deduplicated(self):
        records = registry.to_timeline_records(parse_bytes(build_hive()))
        recent = [r for r in records if r["artifact"] == "RecentDocs"]
        self.assertEqual(len(recent), 2)  # case_notes.docx once, tools folder once
        self.assertEqual(len([r for r in records if r["artifact"] == "UserAssist"]), 3)


class TestTypedInput(unittest.TestCase):
    def setUp(self):
        self.parsed = parse_bytes(build_hive())

    def test_runmru_order_and_suffix_removed(self):
        entries = self.parsed["runmru"]
        self.assertEqual([e["entry"] for e in entries], ["cmd", "notepad"])
        self.assertEqual(entries[0]["last_used"], "2026-09-04T22:09:50+00:00")
        self.assertIsNone(entries[1]["last_used"])

    def test_typedpaths(self):
        self.assertEqual([e["entry"] for e in self.parsed["typedpaths"]],
                         ["E:\\tools", "C:\\Users\\student\\Documents"])


class TestShellBags(unittest.TestCase):
    def test_full_paths_and_times(self):
        bags = parse_bytes(build_hive())["shellbags"]
        self.assertEqual([b["entry"] for b in bags],
                         ["This PC", "This PC\\E:\\", "This PC\\E:\\tools"])
        self.assertEqual(bags[2]["last_interacted"], "2026-09-04T22:09:31+00:00")
        self.assertEqual(bags[2]["folder_modified"], "2026-09-04T22:10:04+00:00")


class TestUsb(unittest.TestCase):
    def test_dates_on_both_layouts(self):
        for windows7 in (False, True):
            device = next(d for d in parse_bytes(build_system_hive(windows7))["usb"]
                          if "Kingston" in d["friendly_name"])
            self.assertEqual(device["serial"], "60A44C413C5FE2A0")
            self.assertTrue(device["serial_is_unique"])
            self.assertEqual(device["first_install"], "2026-09-04T22:08:55+00:00")
            self.assertEqual(device["last_removed"], "2026-09-04T22:14:20+00:00")

    def test_windows_generated_serial_is_flagged(self):
        device = next(d for d in parse_bytes(build_system_hive())["usb"]
                      if "Generic" in d["device"])
        self.assertFalse(device["serial_is_unique"])


class TestTransactionLogs(unittest.TestCase):
    NEW = "C:\\new_tool.exe"

    def parse_with_log(self, damage=False, use_logs=True):
        old = build_hive(dirty=True)
        extra = userassist_value(self.NEW, 1, datetime(2026, 9, 6, tzinfo=timezone.utc))
        log = bytearray(build_log(old, build_hive(extra_values=[extra]), sequence=2))
        if damage:
            log[600] ^= 0xFF
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "NTUSER.DAT"
            path.write_bytes(old)
            (Path(tmp) / "ntuser.dat.LOG1").write_bytes(log)
            parsed = registry.parse_registry(path, use_logs)
            self.assertEqual(path.read_bytes(), old)  # evidence is never changed
        return parsed, [e["entry"] for e in parsed["userassist"]]

    def test_log_brings_back_newest_activity(self):
        parsed, names = self.parse_with_log()
        self.assertEqual(parsed["log_entries_applied"], 1)
        self.assertIn(self.NEW, names)
        self.assertNotIn(self.NEW, self.parse_with_log(use_logs=False)[1])

    def test_damaged_log_entry_is_ignored(self):
        parsed, names = self.parse_with_log(damage=True)
        self.assertEqual(parsed["log_entries_applied"], 0)
        self.assertNotIn(self.NEW, names)


if __name__ == "__main__":
    unittest.main()
