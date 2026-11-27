"""Report writers (Markdown, JSON, CSV). Pure Python."""

import csv
import io
import json

from . import __version__


def _addr(ea):
    return "0x%X" % ea


def to_json(hotspots, meta=None):
    doc = {
        "tool": "hotspots",
        "version": __version__,
        "meta": meta or {},
        "functions": [h.to_dict() for h in hotspots],
    }
    return json.dumps(doc, indent=2, sort_keys=False)


def to_csv(hotspots):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["rank", "address", "name", "score", "relative", "tags", "top_reasons"])
    for h in hotspots:
        w.writerow([h.rank, _addr(h.ea), h.name, h.score, h.relative,
                    " ".join(h.tags), h.summary(3)])
    return buf.getvalue()


def _md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(hotspots, meta=None, top=30, details=10):
    meta = meta or {}
    lines = []
    title = meta.get("input") or "database"
    lines.append("# Hotspots report: %s" % _md_escape(title))
    lines.append("")
    info = []
    for key in ("input", "arch", "functions_total", "functions_scored", "elapsed"):
        if key in meta:
            info.append("- **%s**: %s" % (key.replace("_", " "), _md_escape(meta[key])))
    if info:
        lines += info
        lines.append("")
    # tag histogram
    hist = {}
    for h in hotspots:
        for t in h.tags:
            hist[t] = hist.get(t, 0) + 1
    if hist:
        lines.append("**Tags:** " + ", ".join("%s (%d)" % (t, n) for t, n in
                                              sorted(hist.items(), key=lambda kv: (-kv[1], kv[0]))))
        lines.append("")
    lines.append("## Top %d functions" % min(top, len(hotspots)))
    lines.append("")
    lines.append("| # | Address | Function | Score | Rel | Tags | Why |")
    lines.append("|---:|---|---|---:|---:|---|---|")
    for h in hotspots[:top]:
        lines.append("| %d | `%s` | `%s` | %.1f | %d | %s | %s |" % (
            h.rank, _addr(h.ea), _md_escape(h.name), h.score, h.relative,
            _md_escape(" ".join(h.tags)), _md_escape(h.summary(3))))
    lines.append("")
    if details:
        lines.append("## Details")
        lines.append("")
        for h in hotspots[:details]:
            lines.append("### %d. `%s` at `%s` (score %.1f)" % (h.rank, _md_escape(h.name), _addr(h.ea), h.score))
            lines.append("")
            for r in sorted(h.reasons, key=lambda r: -r.points):
                lines.append("- +%.1f **%s**: %s" % (r.points, r.category, _md_escape(r.detail)))
            lines.append("")
    return "\n".join(lines)


def write(path, hotspots, meta=None, top=30):
    """Write a report; the format is chosen by the file extension."""
    lower = path.lower()
    if lower.endswith(".json"):
        text = to_json(hotspots, meta)
    elif lower.endswith(".csv"):
        text = to_csv(hotspots)
    else:
        text = to_markdown(hotspots, meta, top=top)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def explain_text(h):
    lines = ["%s at 0x%X" % (h.name, h.ea),
             "score %.1f%s" % (h.score, ("  (rank %d)" % h.rank) if h.rank else ""), ""]
    if not h.reasons:
        lines.append("Nothing stands out in this function.")
    for r in sorted(h.reasons, key=lambda r: -r.points):
        lines.append("+%5.1f  %-16s %s" % (r.points, r.category, r.detail))
    return "\n".join(lines)
