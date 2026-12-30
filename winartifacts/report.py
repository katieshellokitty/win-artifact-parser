"""Output helpers shared by every artifact parser."""

import csv
import html
import json
import sys

TIMELINE_FIELDS = ["timestamp", "artifact", "event", "description", "source_file"]


def write_csv(rows, fields, out=None):
    handle = open(out, "w", newline="", encoding="utf-8") if out else sys.stdout
    try:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    finally:
        if out:
            handle.close()


def write_json(rows, out=None):
    text = json.dumps(rows, indent=2, ensure_ascii=False)
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)


def print_details(parsed):
    """Readable console view of one parsed artifact, skipping empty fields."""
    width = max(len(key) for key in parsed)
    for key, value in parsed.items():
        if value not in (None, ""):
            print(f"  {key:<{width}}  {value}")
    print()


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
body {{ font: 15px/1.45 system-ui, sans-serif; margin: 2rem; color: #2b2230; background: #fff; }}
h1 {{ font-size: 1.5rem; margin: 0 0 .25rem; }}
p {{ color: #6a5a68; margin: 0 0 1rem; }}
input {{ font: inherit; width: 100%; max-width: 32rem; padding: .5rem; margin-bottom: 1rem;
  border: 1px solid #b999ad; border-radius: 6px; box-sizing: border-box; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ text-align: left; vertical-align: top; padding: .45rem .6rem;
  border-bottom: 1px solid #eadfe6; overflow-wrap: anywhere; }}
th {{ position: sticky; top: 0; background: #fbeaf2; }}
th:nth-child(2), td:nth-child(2) {{ white-space: nowrap; }}
td:first-child {{ white-space: nowrap; font-variant-numeric: tabular-nums; }}
</style>
</head>
<body>
<h1>{title}</h1>
<p>{count} records. All times are UTC.</p>
<input id="filter" type="search" placeholder="Filter by any text" aria-label="Filter records">
<table>
<thead><tr>{headings}</tr></thead>
<tbody>
{rows}
</tbody>
</table>
<script>
const rows = [...document.querySelectorAll("tbody tr")];
document.getElementById("filter").addEventListener("input", event => {{
  const text = event.target.value.toLowerCase();
  for (const row of rows) row.hidden = !row.textContent.toLowerCase().includes(text);
}});
</script>
</body>
</html>
"""


def write_html(rows, fields, out=None, title="Windows artifact timeline"):
    """One self-contained page with no outside files.

    Every value is escaped, because names found in evidence are untrusted and
    could contain HTML or script.
    """
    def cells(tag, values):
        return "".join(f"<{tag}>{html.escape(str(v))}</{tag}>" for v in values)

    text = HTML_PAGE.format(
        title=html.escape(title), count=len(rows),
        headings=cells("th", (f.replace("_", " ").capitalize() for f in fields)),
        rows="\n".join(
            "<tr>" + cells("td", ("" if row.get(f) is None else row[f] for f in fields)) + "</tr>"
            for row in rows))
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        print(text)
