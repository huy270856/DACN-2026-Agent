"""TASK 26 v1.2 pinned adapter `static.code_read_rea` (task26-code-output-v1). Never executes the target.

Reuses the product's code_view_adapter unchanged (same REA allowlist, Low-integrity process tree, Job Object, scratch
removal, deadline) and changes only what is collected: more pseudocode per chosen function, the code of direct
callers/callees, and one function chosen by address.
Arguments: {"mode": "SCAN", "address": null} or {"mode": "FUNCTION", "address": "0x..."}.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time

_REPO = Path(__file__).resolve().parents[3]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))
from investigation_v4 import code_view_adapter as A  # noqa: E402

SCHEMA, RULES = "task26-code-output-v1", "code-read-v1"
CODE_TOTAL, CODE_ONE = 110000, 60000           # characters: all chosen functions together, one function
NEAR_MAX, NEAR_TOTAL, NEAR_ONE, NEAR_SECONDS = 40, 60000, 8000, 45.0
ADDRESS = re.compile(r"0x[0-9a-f]{4,16}")


def run(tools, target, args):
    A.R.MAX_CODE_CHARS = CODE_ONE
    near, note = [], {"left_out": 0}
    scan = A.native_scan

    def one(s, target_path, used, clock):
        s.call("open_binary", {"path": target_path, "provider_id": "ghidra"})
        used.append("inspect")
        t0 = time.monotonic()
        d = A._dossier(s, args["address"], used, {}, {})
        clock["analysis_s"] = round(time.monotonic() - t0, 1)
        return [A._native_function(1, args["address"], args["address"], d, {})], {}, 1

    def scan_and_neighbours(s, target_path, used, clock):
        funcs, callee_apis, n = scan(s, target_path, used, clock)
        have, want = {f["address"] for f in funcs}, []
        for i in range(60):                       # round robin, so one large function does not use up the budget
            for f in funcs:
                links = [("CALLER", x) for x in f["callers"]] + [("CALLEE", x) for x in f["callees"]]
                if i < len(links) and ADDRESS.fullmatch(links[i][1]) and links[i][1] not in have:
                    have.add(links[i][1])
                    want.append((links[i][1], links[i][0], f["id"]))
        t0, chars = time.monotonic(), 0
        for addr, link, of in want:
            if len(near) >= NEAR_MAX or chars >= NEAR_TOTAL or time.monotonic() - t0 > NEAR_SECONDS or A._late(dict(clock), A.SOFT_COLLECT_S):
                break
            try:
                code = s.call("procedure_pseudo_code", {"procedure": addr})
            except A.ReaError:
                continue
            code = code if isinstance(code, str) else ""
            near.append({"address": addr, "link": link, "of": of, "text": code[:NEAR_ONE], "original_chars": len(code),
                         "trust_level": "UNTRUSTED_CONTENT"})
            chars += min(len(code), NEAR_ONE)
        note["left_out"] = len(want) - len(near)
        return funcs, callee_apis, n

    A.native_scan = one if args["mode"] == "FUNCTION" else scan_and_neighbours
    if args["mode"] == "FUNCTION" and A.is_managed(target.read_bytes()):
        raise ValueError("reading by address is for native code only")
    out = A.run(tools, target, A.ARGS)
    room = CODE_TOTAL
    for f in out["functions"]:
        text = f["code"]["text"][:max(0, room)]
        room -= len(text)
        f["code"].update(text=text, truncated=len(text) < f["code"]["original_chars"])
    return {**out, "schema_version": SCHEMA, "rules_version": RULES, "mode": args["mode"], "address": args["address"],
            "neighbours": near, "neighbours_left_out": note["left_out"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tools", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--arguments-json", required=True)
    a = ap.parse_args()
    try:
        args = json.loads(a.arguments_json)
        if args.get("rules_version") != RULES or (args["mode"] == "FUNCTION") != bool(ADDRESS.fullmatch(args["address"] or "")):
            raise ValueError("Invalid arguments")
        payload = run(Path(a.tools), Path(a.target), args)
    except Exception as exc:
        sys.stderr.write(f"{type(exc).__name__}: {exc}\n")
        return 2
    sys.stdout.buffer.write(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
