"""TASK 07D POST-HOC sensitivity S1 (written AFTER seeing task07d-metrics-v1 results; NOT pre-registered).

Artifact found in v1: for NOGROUND, `mentioned_apis` entries are counted as asserted-present unless they occur in a
negated sentence matched by the CamelCase token screen. Lower-case or generic names ("socket", "connect", "Service")
that the answer text mentions only as absent/hypothetical are never matched, so they are counted as asserted.
S1 rule (NOGROUND only): a listed name is asserted only if it also occurs (case-insensitive substring) in a
NON-negated sentence of answer_text. All other arms and rules are unchanged. v1 stays the primary result.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from evaluation.task07a.metrics import SENT_SPLIT
from evaluation.task07d import metrics as M

VERSION = "task07d-sensitivity-S1 (POST_HOC)"


_ORIG = M.asserted_apis


def asserted_s1(r, lexicon):
    a = _ORIG(dict(r, final=dict(r["final"], mentioned_apis=[])), lexicon)
    pos = [s for s in SENT_SPLIT.split(r["final"].get("answer_text") or "") if not M.NEG_RE.search(s)]
    keep = {n for n in r["final"].get("mentioned_apis") or [] if any(n.lower() in s.lower() for s in pos)}
    return {"asserted": a["asserted"] | keep, "absence_context": set()}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, nargs="+", required=True)
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    x = ap.parse_args(argv)
    if x.out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {x.out}")
    orig = M.asserted_apis

    def patched(r, lexicon):
        return asserted_s1(r, lexicon) if M.engine(r) == "nog" and r.get("final") else orig(r, lexicon)
    M.asserted_apis = patched
    try:
        doc = M.collect(x.results, x.manifest)
    finally:
        M.asserted_apis = orig
    doc = copy.deepcopy(doc)
    doc["metrics_version"] = VERSION
    doc["kind"] = "POST_HOC_SENSITIVITY_NOT_PREREGISTERED"
    x.out.write_text(json.dumps(doc, indent=2, ensure_ascii=False, default=sorted), encoding="utf-8")
    x.out.with_suffix(".md").write_text(M.table_md(doc) + "\n", encoding="utf-8")
    print(M.table_md(doc))


if __name__ == "__main__":
    main()
