import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from winartifacts import report, shellitems, xpress
from winartifacts.__main__ import find_files, main
from tests.build_hive import build_hive, build_system_hive
from tests.build_lnk import build_lnk
from tests.build_pf import build_pf
from tests.build_xpress import compress_literals, encode


class TestXpress(unittest.TestCase):
    def test_literals(self):
        data = bytes(range(256)) * 3
        self.assertEqual(xpress.decompress(compress_literals(data), len(data)), data)

    def test_overlapping_match(self):
        # "ab", then a match of length 6 (3 + 3) at distance 2 (1 offset bit, 0)
        block = encode([(ord("a"), 9), (ord("b"), 9), (256 + (1 << 4) + 3, 9), (0, 1)])
        self.assertEqual(xpress.decompress(block, 8), b"abababab")

    def test_match_before_start_is_rejected(self):
        with self.assertRaises(xpress.XpressError):
            xpress.decompress(encode([(256, 9)]), 3)


class TestShellItems(unittest.TestCase):
    def test_unknown_and_damaged_items_do_not_crash(self):
        for item in (b"\x03\x00\x99", b"\x04\x00\x31\x00", b"\x04\x00\x1f\x50"):
            self.assertEqual(shellitems.parse_item(item)["type"], "Unknown")

    def test_invalid_fat_date(self):
        self.assertIsNone(shellitems.fat_to_iso(0x0000FFFF))


class TestReportAndCli(unittest.TestCase):
    def test_html_escapes_untrusted_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.html"
            report.write_html([{"description": "<script>alert(1)</script>"}], ["description"], out)
            page = out.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert(1)", page)

    def test_all_merges_every_parser_in_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "a.LNK").write_bytes(build_lnk())
            (folder / "b.pf").write_bytes(build_pf())
            (folder / "ntuser.dat").write_bytes(build_hive())
            (folder / "SYSTEM").write_bytes(build_system_hive())
            self.assertEqual(len(find_files(folder, ("ntuser*.dat", "system"))), 2)
            out = folder / "timeline.csv"
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(main(["all", tmp, "-f", "csv", "-o", str(out)]), 0)
            lines = out.read_text(encoding="utf-8").splitlines()[1:]
        times = [line.split(",")[0] for line in lines]
        self.assertEqual(times, sorted(times))
        found = {line.split(",")[1] for line in lines}
        self.assertEqual(found, {"LNK", "Prefetch", "UserAssist", "RecentDocs", "RunMRU",
                                 "TypedPaths", "ShellBags", "USB"})


if __name__ == "__main__":
    unittest.main()
