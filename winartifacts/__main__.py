"""Command-line interface.

    python -m winartifacts lnk <file-or-folder>
    python -m winartifacts prefetch <file-or-folder>
    python -m winartifacts registry <hive-or-folder>
    python -m winartifacts all <folder>        one timeline from every parser
"""

import argparse
import sys
from fnmatch import fnmatch
from pathlib import Path

from . import lnk, prefetch, registry, report

# name -> (file patterns, parse function, flat rows, timeline records, error type)
PARSERS = {
    "lnk": (("*.lnk",), lnk.parse_lnk, lambda p: [lnk.summary(p)],
            lnk.to_timeline_records, lnk.LnkParseError),
    "prefetch": (("*.pf",), prefetch.parse_prefetch, lambda p: [prefetch.summary(p)],
                 prefetch.to_timeline_records, prefetch.PrefetchParseError),
    "registry": (("ntuser*.dat", "usrclass*.dat", "system"), registry.parse_registry,
                 registry.summary_rows, registry.to_timeline_records,
                 registry.RegistryParseError),
}


def find_files(path, patterns):
    """List matching files, ignoring case because evidence may be on Linux."""
    path = Path(path)
    if path.is_dir():
        return sorted(p for p in path.rglob("*")
                      if p.is_file() and any(fnmatch(p.name.lower(), x) for x in patterns))
    return [path]


def parse_files(artifact, path):
    """Run one parser over a file or folder, skipping files it cannot read."""
    patterns, parse, _, to_records, error = PARSERS[artifact]
    parsed_all, records = [], []
    for file in find_files(path, patterns):
        try:
            parsed = parse(file)
        except (error, OSError) as exc:
            print(f"[!] skipped {exc}", file=sys.stderr)
            continue
        parsed_all.append(parsed)
        records.extend(to_records(parsed))
    return parsed_all, records


def run(args):
    if args.artifact == "all":
        if not Path(args.path).is_dir():
            print("'all' needs a folder to search.", file=sys.stderr)
            return 1
        names, timeline = list(PARSERS), True
    else:
        names, timeline = [args.artifact], args.timeline

    parsed_all, records, counts = [], [], []
    for name in names:
        parsed, found = parse_files(name, args.path)
        parsed_all += parsed
        records += found
        counts.append(f"{len(parsed)} {name} file(s)")

    if not parsed_all:
        print("No matching files were parsed.", file=sys.stderr)
        return 1

    if timeline:
        records.sort(key=lambda r: r["timestamp"])
        rows = full = records
    else:
        summarize = PARSERS[args.artifact][2]
        rows = [row for p in parsed_all for row in summarize(p)]
        full = parsed_all

    if not rows:
        print("Files parsed, but they contained no entries.", file=sys.stderr)
        return 0

    fields = report.TIMELINE_FIELDS if timeline else list(rows[0].keys())
    if args.format == "csv":
        report.write_csv(rows, fields, args.output)
    elif args.format == "html":
        title = "Windows artifact timeline" if timeline else f"{args.artifact} report"
        report.write_html(rows, fields, args.output, title)
    elif args.format == "json":
        report.write_json(full, args.output)  # JSON keeps nested detail
    else:
        for row in rows:
            report.print_details(row)
    print("[+] parsed " + ", ".join(counts), file=sys.stderr)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="winartifacts",
        description="Parse Windows forensic artifacts into reports and timelines.",
    )
    sub = parser.add_subparsers(dest="artifact", required=True)
    helps = {
        "lnk": "parse Windows shortcut (.lnk) files",
        "prefetch": "parse Prefetch (.pf) files",
        "registry": "parse NTUSER.DAT, UsrClass.dat and SYSTEM hives",
        "all": "run every parser on a folder and merge the results into one timeline",
    }
    for name, help_text in helps.items():
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("path", help="a file or a folder to search recursively")
        cmd.add_argument("-f", "--format", choices=["text", "csv", "json", "html"], default="text")
        cmd.add_argument("-o", "--output", help="write to this file instead of the console")
        if name != "all":
            cmd.add_argument("-t", "--timeline", action="store_true",
                             help="output one sorted record per timestamp")

    args = parser.parse_args(argv)
    if args.format == "text" and args.output:
        parser.error("--output needs --format csv, json or html")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
