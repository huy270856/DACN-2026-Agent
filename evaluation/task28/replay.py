"""TASK 28 step A: a real replay of the research AI on questions seen before. DEV data only, not a research result.

    .venv\\Scripts\\python.exe evaluation/task28/replay.py --files N V --label r1

The files must be benign programs that are already on this machine; they are read, never run. The case is made here the way a
scan makes it (Node B, detector, file location), because the product code only opens cases that exist. Everything is written
under dacn_data/task28_dev, which is never committed.
"""
import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import case_manager as cm  # noqa: E402
from dacn import application as app, investigation as inv  # noqa: E402
from dacn.config import AppConfig  # noqa: E402
from dacn.file_chat import render as R  # noqa: E402
from dacn.file_chat.agent import Agent, Session  # noqa: E402
from dacn.file_chat.case_tools import ScanCase  # noqa: E402
from dacn.file_chat.log import Log  # noqa: E402
from dacn.file_chat.model import DEFAULT, MODELS, LocalModel  # noqa: E402
from investigation_v4 import evidence_tools as ET  # noqa: E402
from investigation_v4.application_v5 import _call  # noqa: E402

HOME = ROOT / "dacn_data" / "task28_dev"
QUESTIONS = ROOT / "evaluation" / "task26" / "v21" / "questions.json"
LOCATION = "context.file_location"


def scan(config, path):
    """Node B, the detector and the file location: what a scan leaves in the case. -> case id"""
    intake = app.intake_file(str(path), config)
    case = Path(cm.case_path(config.cases_dir, intake["case_id"]))
    state = lambda: cm.validate_case(cm.read_json(case))  # noqa: E731
    registry, orch = inv.build_detector_backend(config, evidence_tools=(LOCATION,), original_path=ET.original_path_of(state()))
    rec = inv.run_static_prediction(config, orch, case, state())
    if rec.outcome != "SUCCESS":
        raise SystemExit(f"detector: {rec.outcome} {rec.reason_code}")
    spec = next(s for s in registry.list_tools() if s["tool_id"] == LOCATION)
    orch.run_tool_call(_call(state(), spec, ET.arguments(LOCATION), ET.LIMITS), case)
    return intake["case_id"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", nargs="+", default=["N", "V"])
    ap.add_argument("--only", nargs="*", default=[], help="question ids, in the order of the file")
    ap.add_argument("--model", choices=list(MODELS), default=DEFAULT)
    ap.add_argument("--label", required=True)
    a = ap.parse_args()
    out = HOME / "replay" / a.label
    out.mkdir(parents=True, exist_ok=False)                  # an earlier run is never overwritten
    model, rows, text = LocalModel(a.model), [], [f"# Replay {a.label}, {a.model}, {datetime.now(timezone.utc).isoformat(timespec='seconds')}, DEV data"]
    for f in json.loads(QUESTIONS.read_text(encoding="utf-8"))["files"]:
        if f["id"] not in a.files:
            continue
        if hashlib.sha256(Path(f["path"]).read_bytes()).hexdigest() != f["sha256"]:
            raise SystemExit(f"{f['id']}: this is not the file of the question set")
        config = AppConfig.from_home(HOME / a.label / f["id"])
        config.ensure_dirs()
        case_id = scan(config, f["path"])
        session, log = Session(case_id), Log(out / "log.jsonl")
        for q in f["questions"]:
            if a.only and q["id"] not in a.only:
                continue
            case = ScanCase(config, case_id)                 # each question as its own job: the chat is made again from the case
            agent = Agent(case, model, Session.load(json.loads(json.dumps(session.dump())), case), log=log)
            t0 = time.monotonic()
            r = agent.ask(q["question"], on_step=lambda s: print(f"   {s['label']} {s['state']} {s.get('result', '')}", flush=True))
            session = agent.session
            rows.append({"id": q["id"], **r})
            text += [f"\n## {q['id']} {q['question']}", f"[{r['status']}, {r['stop']['code']}, {time.monotonic() - t0:.0f} s, context_full={r['context_full']}]",
                     *(f"step {s['n']}: {s['tool'] or '-'} {s['value']!r} {s['result']} +{s['added']} {s['seconds']} s" for s in r["steps"]), "", R.plain_text(r)]
            print(f"{q['id']} {r['status']} {r['stop']['code']} {r['seconds']} s", flush=True)
            (out / "results.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
            (out / "transcript.md").write_text("\n".join(text) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
