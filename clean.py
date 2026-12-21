"""Deterministic CSV cleaning for agents. Stdlib only, no network, no keys.

Input is CSV text (not a file path or URL): the caller keeps custody of the
data and nothing is fetched. Output is cleaned CSV text plus a report an
agent can branch on: rows in/out, duplicates and empty rows removed, ragged
rows, and per-column inferred type / nulls / unique counts.
"""
import csv
import io
import re

MAX_CHARS = 200_000
MAX_ROWS = 5_000
DEFAULT_NULL_TOKENS = {"", "null", "NULL", "None", "none", "N/A", "n/a", "NA"}
_INT = re.compile(r"^[+-]?\d+$")
_FLOAT = re.compile(r"^[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?$")


def _sniff_delimiter(text):
    sample = text[:8192]
    try:
        return csv.Sniffer().sniff(sample, delimiters=",;\t|").delimiter
    except csv.Error:
        first = sample.splitlines()[0] if sample.splitlines() else ""
        counts = {d: first.count(d) for d in ",;\t|"}
        best = max(counts, key=counts.get)
        return best if counts[best] else ","


def _normalize_header(raw, index, seen):
    name = re.sub(r"[^a-z0-9]+", "_", (raw or "").strip().lower()).strip("_")
    if not name:
        name = "col_%d" % (index + 1)
    if name in seen:
        seen[name] += 1
        name = "%s_%d" % (name, seen[name])
    else:
        seen[name] = 1
    return name


def _infer_type(values):
    vals = [v for v in values if v != ""]
    if not vals:
        return "empty"
    if all(v.lower() in ("true", "false") for v in vals):
        return "bool"
    if all(_INT.match(v) for v in vals):
        return "int"
    if all(_FLOAT.match(v) for v in vals):
        return "float"
    if all(_DATE.match(v) for v in vals):
        return "date"
    return "string"


def clean_csv(csv_text, dedupe=True, drop_empty_rows=True, trim=True,
              normalize_headers=True, null_tokens=None):
    if not isinstance(csv_text, str) or not csv_text.strip():
        raise ValueError("csv_text must be a non-empty string")
    if len(csv_text) > MAX_CHARS:
        raise ValueError("csv_text exceeds %d chars" % MAX_CHARS)
    nulls = set(DEFAULT_NULL_TOKENS if null_tokens is None else null_tokens)
    delimiter = _sniff_delimiter(csv_text)
    rows = list(csv.reader(io.StringIO(csv_text), delimiter=delimiter))
    if not rows:
        raise ValueError("no rows parsed")
    header_raw = rows[0]
    width = len(header_raw)
    seen = {}
    if normalize_headers:
        header = [_normalize_header(h, i, seen) for i, h in enumerate(header_raw)]
    else:
        header = [(h.strip() if trim else h) or "col_%d" % (i + 1)
                  for i, h in enumerate(header_raw)]
    data = rows[1:]
    if len(data) > MAX_ROWS:
        raise ValueError("data rows exceed %d" % MAX_ROWS)
    rows_in = len(data)
    empty_removed = duplicates_removed = ragged = 0
    kept, seen_rows = [], set()
    for row in data:
        if len(row) != width:
            ragged += 1
            row = (row + [""] * width)[:width]
        cells = []
        for cell in row:
            value = cell.strip() if trim else cell
            if value in nulls:
                value = ""
            cells.append(value)
        if drop_empty_rows and all(c == "" for c in cells):
            empty_removed += 1
            continue
        key = tuple(cells)
        if dedupe and key in seen_rows:
            duplicates_removed += 1
            continue
        seen_rows.add(key)
        kept.append(cells)
    columns = []
    for i, name in enumerate(header):
        values = [r[i] for r in kept]
        columns.append({
            "name": name,
            "original": header_raw[i],
            "type": _infer_type(values),
            "nulls": sum(1 for v in values if v == ""),
            "unique": len(set(values)),
        })
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(kept)
    report = {
        "delimiter": delimiter,
        "rows_in": rows_in,
        "rows_out": len(kept),
        "duplicates_removed": duplicates_removed,
        "empty_rows_removed": empty_removed,
        "ragged_rows": ragged,
        "columns": columns,
    }
    return {"cleaned_csv": out.getvalue(), "report": report}


def profile_csv(csv_text, **kwargs):
    """Report only: same analysis, no cleaned payload returned."""
    result = clean_csv(csv_text, **kwargs)
    return {"report": result["report"]}
