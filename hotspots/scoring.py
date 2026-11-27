"""Explainable scoring of functions.

`FunctionFacts` is a plain record that the IDA layer (collect.py) fills in.
`score_function` turns it into a `Hotspot` with a total score and a list of
human readable reasons, each worth a number of points. Nothing here imports
IDA, so the ranking logic is fully unit-testable.
"""

import math

from . import rules

DEFAULT_WEIGHTS = {
    "api": 1.0,          # multiplier for API sink points
    "behavior": 1.0,     # multiplier for multi-API behaviour patterns
    "crypto": 12.0,      # points per detected crypto/hash algorithm
    "strings": 1.0,      # multiplier for string pattern points
    "complexity": 0.35,  # points per unit of cyclomatic complexity (capped)
    "complexity_cap": 40,
    "loops": 1.5,        # points per loop (capped)
    "loops_cap": 8,
    "xor": 0.6,          # points per non-zeroing XOR (capped), only in loops
    "xor_cap": 20,
    "fan_in": 1.5,       # points per log2(callers)
    "unnamed": 1.0,      # small bonus: nobody looked at sub_XXXX yet
    "indirect_calls": 1.0,
    "indirect_cap": 6,
}


class FunctionFacts(object):
    """Facts extracted from one function. All fields are plain Python data."""

    __slots__ = (
        "ea", "name", "size", "blocks", "edges", "loops", "calls", "indirect_calls",
        "immediates", "strings", "data_blobs", "xor_nonzero", "callers",
        "is_library", "is_thunk",
    )

    def __init__(self, ea, name, size=0, blocks=1, edges=0, loops=0, calls=None,
                 indirect_calls=0, immediates=None, strings=None, data_blobs=None,
                 xor_nonzero=0, callers=0, is_library=False, is_thunk=False):
        self.ea = ea
        self.name = name
        self.size = size
        self.blocks = blocks
        self.edges = edges
        self.loops = loops
        self.calls = list(calls or [])          # callee symbol names
        self.indirect_calls = indirect_calls
        self.immediates = list(immediates or [])
        self.strings = list(strings or [])      # referenced string literals
        self.data_blobs = list(data_blobs or [])  # first bytes of referenced data
        self.xor_nonzero = xor_nonzero
        self.callers = callers
        self.is_library = is_library
        self.is_thunk = is_thunk

    @property
    def cyclomatic(self):
        return max(1, self.edges - self.blocks + 2)

    def to_dict(self):
        d = {k: getattr(self, k) for k in self.__slots__}
        d["data_blobs"] = [b.hex() for b in self.data_blobs]
        return d


class Reason(object):
    __slots__ = ("category", "detail", "points")

    def __init__(self, category, detail, points):
        self.category = category
        self.detail = detail
        self.points = round(float(points), 2)

    def __repr__(self):
        return "Reason(%r, %r, %r)" % (self.category, self.detail, self.points)

    def to_dict(self):
        return {"category": self.category, "detail": self.detail, "points": self.points}


class Hotspot(object):
    __slots__ = ("facts", "score", "reasons", "tags", "rank", "relative")

    def __init__(self, facts, score, reasons, tags):
        self.facts = facts
        self.score = round(score, 2)
        self.reasons = reasons
        self.tags = tags
        self.rank = 0
        self.relative = 0  # 0..100, relative to the top function

    @property
    def ea(self):
        return self.facts.ea

    @property
    def name(self):
        return self.facts.name

    def summary(self, n=3):
        top = sorted(self.reasons, key=lambda r: -r.points)[:n]
        return "; ".join(r.detail for r in top)

    def to_dict(self):
        return {
            "rank": self.rank,
            "ea": self.facts.ea,
            "name": self.facts.name,
            "score": self.score,
            "relative": self.relative,
            "tags": list(self.tags),
            "reasons": [r.to_dict() for r in self.reasons],
            "size": self.facts.size,
            "cyclomatic": self.facts.cyclomatic,
            "loops": self.facts.loops,
            "callers": self.facts.callers,
        }


def _api_reasons(facts, w):
    per_cat = {}
    for callee in facts.calls:
        cat = rules.classify_api(callee)
        if cat:
            per_cat.setdefault(cat, set()).add(rules.normalize_api_name(callee))
    out = []
    for cat, names in sorted(per_cat.items()):
        pts, cap, desc = rules.API_CATEGORIES[cat]
        total = min(cap, pts * len(names)) * w["api"]
        out.append(Reason(cat, "%s: %s" % (desc, ", ".join(sorted(names))), total))
    all_names = {rules.normalize_api_name(c) for c in facts.calls}
    for behav, pts, matched in rules.match_behaviors(all_names):
        out.append(Reason("behavior", "%s (%s)" % (behav, " + ".join(sorted(matched))),
                          pts * w["behavior"]))
    return out


def _crypto_reasons(facts, w):
    algos = dict(rules.match_crypto_constants(facts.immediates))
    for blob in facts.data_blobs:
        for algo in rules.match_crypto_bytes(blob):
            algos.setdefault(algo, [])
    out = []
    for algo in sorted(algos):
        hits = algos[algo]
        if hits:
            detail = "%s constants (%s)" % (algo, ", ".join("0x%08X" % h for h in hits[:3]))
        else:
            detail = "%s table referenced" % algo
        out.append(Reason("crypto", detail, w["crypto"]))
    return out


def _string_reasons(facts, w):
    per_kind = {}
    for s in facts.strings:
        for kind in rules.classify_string(s):
            per_kind.setdefault(kind, []).append(s)
    out = []
    for kind, items in sorted(per_kind.items()):
        _rx, pts, cap = rules.STRING_PATTERNS[kind]
        uniq = sorted(set(items))
        sample = uniq[0]
        if len(sample) > 40:
            sample = sample[:37] + "..."
        more = " (+%d more)" % (len(uniq) - 1) if len(uniq) > 1 else ""
        out.append(Reason("string:" + kind, "%s string %r%s" % (kind, sample, more),
                          min(cap, pts * len(uniq)) * w["strings"]))
    return out


def _structure_reasons(facts, w):
    out = []
    cc = facts.cyclomatic
    if cc >= 5:
        out.append(Reason("complexity", "cyclomatic complexity %d" % cc,
                          min(cc, w["complexity_cap"]) * w["complexity"]))
    if facts.loops:
        out.append(Reason("loops", "%d loop%s" % (facts.loops, "s" if facts.loops > 1 else ""),
                          min(facts.loops, w["loops_cap"]) * w["loops"]))
    if facts.xor_nonzero >= 4 and facts.loops:
        out.append(Reason("xor", "%d non-zeroing XORs inside looping code (decoder/cipher?)" % facts.xor_nonzero,
                          min(facts.xor_nonzero, w["xor_cap"]) * w["xor"]))
    if facts.callers >= 4:
        out.append(Reason("fan-in", "called from %d sites" % facts.callers,
                          math.log(facts.callers, 2) * w["fan_in"]))
    if facts.indirect_calls:
        out.append(Reason("indirect", "%d indirect call%s" % (facts.indirect_calls, "s" if facts.indirect_calls > 1 else ""),
                          min(facts.indirect_calls, w["indirect_cap"]) * w["indirect_calls"]))
    return out


def score_function(facts, weights=None):
    """Score one function. Returns a Hotspot (score may be 0)."""
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update(weights)
    reasons = []
    reasons += _api_reasons(facts, w)
    reasons += _crypto_reasons(facts, w)
    reasons += _string_reasons(facts, w)
    reasons += _structure_reasons(facts, w)
    # Only reward "unreviewed" when something else is interesting already.
    if reasons and facts.name.startswith(("sub_", "fn_", "FUN_")):
        reasons.append(Reason("unnamed", "not yet renamed", w["unnamed"]))
    score = sum(r.points for r in reasons)
    tags = []
    for r in sorted(reasons, key=lambda r: -r.points):
        tag = r.category.split(":")[-1]
        if tag not in tags and tag not in ("unnamed",):
            tags.append(tag)
    return Hotspot(facts, score, reasons, tags)


def rank(facts_list, weights=None, include_zero=False, skip_library=True):
    """Score and rank many functions. Returns a list of Hotspot, best first."""
    hs = []
    for f in facts_list:
        if skip_library and (f.is_library or f.is_thunk):
            continue
        h = score_function(f, weights)
        if h.score > 0 or include_zero:
            hs.append(h)
    hs.sort(key=lambda h: (-h.score, h.facts.ea))
    top = hs[0].score if hs and hs[0].score > 0 else 1.0
    for i, h in enumerate(hs, 1):
        h.rank = i
        h.relative = int(round(100.0 * h.score / top)) if top else 0
    return hs


def filter_by_tag(hotspots, tag):
    tag = tag.lower()
    return [h for h in hotspots if any(t.lower().startswith(tag) for t in h.tags)]
