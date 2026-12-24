"""Second half of the locked run. run_v12.py stopped after all 69 answers of 4B, before the first question to 9B: its last
line per model asked Ollama for /api/ps, which the product's endpoint allowlist refuses. Nothing is asked twice and no
locked file changes; that one bookkeeping call is skipped (video memory comes from the one-second samples).

    python evaluation/task26/v12/resume_9b.py          runs 9B, then joins both halves in results.json
"""
import json
import sys

import run_v12 as R

if json.loads(R.LOCK.read_text(encoding="utf-8")) != json.loads(json.dumps(R.lock_data())):
    sys.exit("LOCK differs")
out, first, second = R.HOME / "results.json", R.HOME / "results_4B.json", R.HOME / "results_9B.json"
rows = json.loads(out.read_text(encoding="utf-8"))
if first.exists() or len(rows) != 69 or {r["model"] for r in rows} != {"4B"}:
    sys.exit("not the expected state")
out.rename(first)
locked, call = R.lock_data(), R.NEW.local_ollama_json
R.lock_data = lambda: locked
R.MODELS = {"9B": R.MODELS["9B"]}
R.NEW.local_ollama_json = lambda host, path, **kw: {"models": []} if path == "/api/ps" else call(host, path, **kw)
sys.stdout.reconfigure(encoding="utf-8")
R.run()
out.rename(second)
out.write_text(json.dumps(rows + json.loads(second.read_text(encoding="utf-8")), ensure_ascii=False, indent=1), encoding="utf-8")
