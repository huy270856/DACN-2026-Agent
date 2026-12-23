"""Fixed opening turns of A07, A08, B07, B08 on the locked rules and the locked 4B (3 seeds). Needs Ollama; no participant data."""
import json, sys
from collect import HERE, S, expect, first_files, scenario, world
import slm_arms as slm
from lock import read_lock, runtime_problems
from poc import run_case

lock, llm = read_lock(), slm.Client("qwen3.5:4b")
assert not runtime_problems(lock, llm.info, lock["seeds"])
llm.warm_up()
out = {}
for s in ("A07", "A08", "B07", "B08"):
    dummy = {"say": "-x-", "files": ["none"], "action": "OTHER", "reply_time": "", "reply_which": ""}
    sc = scenario("P1" if s[0] == "A" else "P2", s, dummy)
    sc["user"] = sc["user"][:1]
    out[s] = {"B1": run_case("B1", sc)["score"]["success"], "B2": [run_case("B2", sc, x, llm)["score"]["success"] for x in lock["seeds"]]}
print(json.dumps(out))
(HERE / "openings.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
