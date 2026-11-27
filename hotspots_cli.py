#!/usr/bin/env python3
"""Headless batch triage with idalib.

    python hotspots_cli.py sample.exe --top 40 -o sample.hotspots.md
    python hotspots_cli.py sample.i64 --json -o sample.json --tag crypto

Requires IDA 9.x with idalib set up (`pip install <IDADIR>/idalib/python`
and `py-activate-idalib.py`). `import idapro` must happen before any ida_*
module is imported.
"""

import argparse
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Rank functions worth reversing first (idalib).")
    ap.add_argument("input", help="binary or existing IDA database")
    ap.add_argument("-o", "--output", help="report path (.md, .json or .csv); default: stdout Markdown")
    ap.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    ap.add_argument("--top", type=int, default=30, help="rows in the Markdown table (default 30)")
    ap.add_argument("--tag", help="only keep functions with this tag (e.g. crypto, network, injection)")
    ap.add_argument("--annotate", type=int, default=0, metavar="N",
                    help="also write comments on the top N functions and save the database")
    args = ap.parse_args(argv)

    import idapro  # noqa: F401  (must be first)
    if idapro.open_database(args.input, True) != 0:
        print("could not open %s" % args.input, file=sys.stderr)
        return 2
    try:
        import ida_auto
        ida_auto.auto_wait()
        from hotspots import collect, report, scoring
        t0 = time.time()
        facts = collect.collect_all(progress=False)
        hs = scoring.rank(facts)
        if args.tag:
            hs = scoring.filter_by_tag(hs, args.tag)
        meta = {"input": os.path.basename(args.input), "functions_total": len(facts),
                "functions_scored": len(hs), "elapsed": "%.1fs" % (time.time() - t0)}
        if args.output:
            report.write(args.output, hs, meta, top=args.top)
            print("wrote %s (%d functions)" % (args.output, len(hs)))
        elif args.json:
            print(report.to_json(hs, meta))
        else:
            print(report.to_markdown(hs, meta, top=args.top))
        if args.annotate:
            import ida_funcs
            for h in hs[:args.annotate]:
                f = ida_funcs.get_func(h.ea)
                if f:
                    ida_funcs.set_func_cmt(f, "[hotspots] #%d score %.1f: %s" % (h.rank, h.score, h.summary(3)), True)
    finally:
        idapro.close_database(bool(args.annotate))
    return 0


if __name__ == "__main__":
    sys.exit(main())
