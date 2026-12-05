"""TASK 13A-1 Bậc 1a step 1: is the detector raw score BIT-IDENTICAL when the native thread pools are pinned to 1
(OPENBLAS_NUM_THREADS / OMP_NUM_THREADS / MKL_NUM_THREADS = 1) in the analyzer environment? DEV check, not an evaluation.

Every comparison runs the same code in two child processes that differ ONLY in those 3 environment variables:
  A = orchestrator.execution_control.clean_environment as in c7c1bb6 (no thread variables)
  B = A + the 3 thread variables
1. RAW_PE: the 19 DEV System32 files of ram_measure.py through the real d5_adapter.py and structure_adapter.py;
   stdout bytes must be identical (the score is the JSON repr of a float, so equal bytes = equal bits).
2. FEATURE_RECORD_REPLAY: 1000 EMBER2018 test records (every 200th line of test_features.jsonl, model and threshold
   locked by the manifest). One child per environment scores every record exactly as record_predict_adapter.py does
   (parse_bytes -> process_raw_record -> booster.predict on one row); float.hex() compared one by one.
   The first 30 records also go through the real record_predict_adapter.py in both environments (stdout bytes).
Files are only read, never executed. Staged records live in a temp folder, never committed.
Usage: python -m evaluation.task13.threads_equivalence [out.json] [--venv=<venv python.exe>]
With --venv (TASK 13B, execution-control-v1.1): A = base interpreter, B = the venv interpreter, both with the
v1.1 environment (threads pinned); everything else as above.
"""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
THREAD_VARS = {"OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1", "MKL_NUM_THREADS": "1"}
EMBER_TEST = Path("D:/datasets/ember2018-v2/test_features.jsonl")
N_RECORDS, STEP, N_REAL_ADAPTER = 1000, 200, 30


def _envs(workdir):
    from orchestrator import execution_control as EC
    base = EC.clean_environment(workdir)
    for k in THREAD_VARS:
        base.pop(k, None)   # A must be the pre-change environment even after the change lands
    return {"A": base, "B": {**base, **THREAD_VARS}}


def _run(argv, env, cwd):
    p = subprocess.run(argv, env=env, cwd=cwd, capture_output=True, timeout=300)
    return p.returncode, p.stdout


def _describe(py):
    code = ("import importlib.metadata as m, json, sys; print(json.dumps({'python': sys.version.split()[0], "
            "**{p: m.version(p) for p in ('numpy', 'scipy', 'lightgbm', 'lief', 'scikit-learn')}}))")
    info = json.loads(subprocess.run([py, "-I", "-c", code], capture_output=True, text=True, timeout=60).stdout)
    return dict(info, path=str(Path(py).absolute()).replace(str(Path.home().absolute()), "~"))


def score_batch(list_file, model, out_file):
    """Child mode: same steps as record_predict_adapter.main for each staged record."""
    sys.path.insert(0, str(REPO))
    import lightgbm as lgb
    from investigation_v4 import feature_record
    from research.independent_static_ml import ember_v2
    booster = lgb.Booster(model_file=model)
    out = []
    for path in Path(list_file).read_text(encoding="utf-8").split("\n"):
        if path:
            data = Path(path).read_bytes()
            vec = ember_v2.process_raw_record(feature_record.features(feature_record.parse_bytes(data)))
            out.append(float(booster.predict(vec.reshape(1, -1))[0]).hex())
    Path(out_file).write_text(json.dumps(out), encoding="utf-8")


def main():
    sys.path.insert(0, str(REPO))
    from dacn import investigation as inv
    from evaluation.task13.ram_measure import dev_files
    from investigation_v4 import feature_record
    from research.independent_static_ml import FEATURE_VERSION
    py = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())
    m = inv.load_model_manifest()
    model, thr = str(inv.MODEL_PATH.resolve()), repr(float(m["threshold_selection"]["primary_threshold"]))
    tmp = Path(tempfile.mkdtemp(prefix="dacn13a1a_eq_"))
    envs = _envs(tmp)
    venv_py = next((a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--venv=")), None)
    pys = {"A": py, "B": venv_py or py}
    if venv_py:
        envs = {"A": envs["B"], "B": envs["B"]}
    det = [py, "-I", str(inv.ADAPTER_SCRIPT.resolve()), "--model", model, "--expected-model-sha256", m["model_sha256"],
           "--model-id", m["model_id"], "--threshold", thr]
    rec = [py, "-I", str(inv.RECORD_PREDICT_SCRIPT.resolve())] + det[3:]
    structure = [py, "-I", str(REPO / "investigation_v4" / "structure_adapter.py")]
    from investigation_v4 import structure_adapter as SA
    raw_rules = json.dumps({"rules_version": SA.RULES_FOR["RAW_PE"]})
    det_args = json.dumps({"feature_version": FEATURE_VERSION})

    raw = []
    for f in dev_files():
        row = {"file": f.name, "size": f.stat().st_size}
        for tool, argv in (("detector", det + ["--target", str(f), "--arguments-json", det_args]),
                           ("structure", structure + ["--source-format", "RAW_PE", "--target", str(f),
                                                      "--arguments-json", raw_rules])):
            res = {k: _run([pys[k]] + argv[1:], e, tmp) for k, e in envs.items()}
            row[tool] = {"exit": [res["A"][0], res["B"][0]],
                         "stdout_sha256": [hashlib.sha256(res[k][1]).hexdigest() for k in "AB"],
                         "identical": res["A"] == res["B"] and res["A"][0] == 0}
            if tool == "detector" and res["A"][0] == 0:
                row["raw_score_hex"] = float(json.loads(res["A"][1])["raw_score"]).hex()
        raw.append(row)

    staged = tmp / "records"
    staged.mkdir()
    paths, ids = [], []
    with EMBER_TEST.open("r", encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            if i % STEP:
                continue
            obj = json.loads(line)
            p = staged / f"{len(paths):04d}.rec"
            p.write_bytes(feature_record.stage_bytes(obj))
            paths.append(str(p))
            ids.append(obj["sha256"])
            if len(paths) == N_RECORDS:
                break
    lst = tmp / "list.txt"
    lst.write_text("\n".join(paths), encoding="utf-8")
    scores = {}
    for k, e in envs.items():
        out = tmp / f"scores_{k}.json"
        code, _ = _run([pys[k], "-I", str(Path(__file__).resolve()), "--score-batch", str(lst), model, str(out)], e, tmp)
        scores[k] = json.loads(out.read_text(encoding="utf-8")) if code == 0 else None
    diff = [i for i in range(len(paths)) if scores["A"] is None or scores["B"] is None or scores["A"][i] != scores["B"][i]]
    real = []
    for i in range(N_REAL_ADAPTER):
        argv = rec + ["--target", paths[i], "--arguments-json", det_args]
        res = {k: _run([pys[k]] + argv[1:], e, tmp) for k, e in envs.items()}
        real.append({"record_sha256": ids[i], "identical": res["A"] == res["B"] and res["A"][0] == 0,
                     "matches_batch": res["A"][0] == 0 and float(json.loads(res["A"][1])["raw_score"]).hex() == scores["A"][i]})

    out = {"kind": "DEV equivalence check, not an evaluation", "thread_vars": THREAD_VARS,
           "interpreters": {"A": "base", "B": "venv" if venv_py else "base"},
           # review 13B(c) L1: what each interpreter really is (home folder masked, no user name in artifacts)
           "interpreter_details": {k: _describe(v) for k, v in pys.items()},
           "env_A_keys": sorted(envs["A"]), "env_B_keys": sorted(envs["B"]), "model_sha256": m["model_sha256"],
           "threshold": thr, "raw_pe": {"files": len(raw),
                                        "detector_identical": sum(r["detector"]["identical"] for r in raw),
                                        "structure_identical": sum(r["structure"]["identical"] for r in raw),
                                        "rows": raw},
           "feature_record_replay": {"source": str(EMBER_TEST), "selection": f"every {STEP}th line from line 0",
                                     "records": len(paths), "differences": len(diff), "different_indices": diff,
                                     "real_adapter_checked": len(real),
                                     "real_adapter_identical": sum(r["identical"] for r in real),
                                     "real_adapter_matches_batch": sum(r["matches_batch"] for r in real),
                                     "records_sha256": ids, "scores_hex_A": scores["A"]}}
    out["verdict"] = ("IDENTICAL" if out["raw_pe"]["detector_identical"] == out["raw_pe"]["structure_identical"] == len(raw)
                      and not diff and out["feature_record_replay"]["real_adapter_identical"] == len(real)
                      and out["feature_record_replay"]["real_adapter_matches_batch"] == len(real) else "DIFFERENT")
    pos = [a for a in sys.argv[1:] if not a.startswith("--")]
    dest = Path(pos[0]) if pos else Path(__file__).with_name("threads_equivalence.json")
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(out["verdict"], {k: v for k, v in out["raw_pe"].items() if k != "rows"},
          {k: v for k, v in out["feature_record_replay"].items() if k not in ("records_sha256", "scores_hex_A")})


if __name__ == "__main__":
    if sys.argv[1:2] == ["--score-batch"]:
        score_batch(*sys.argv[2:5])
    else:
        main()
