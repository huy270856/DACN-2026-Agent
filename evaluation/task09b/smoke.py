"""TASK 09B DEV smoke: run the 4 evidence tools through D1-D9 on 5 benign PEs + 1 MOTW/masquerade case.

No Qwen. Runtime (cases, staged copies) lives in evaluation/task09b/runtime/ (gitignored).
Writes a compact summary (no PE bytes) to evaluation/task09b/smoke_v1.json.
"""
import copy, json, shutil, sys, uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import case_manager as cm  # noqa: E402
from dacn import application as app, investigation as inv  # noqa: E402
from dacn.config import AppConfig  # noqa: E402
from investigation_v4 import evidence_tools as ET  # noqa: E402

RT = ROOT / "evaluation/task09b/runtime"
S32 = Path("C:/Windows/System32")
BENIGN = [S32 / n for n in ("notepad.exe", "cmd.exe", "whoami.exe", "kernel32.dll", "ping.exe")]


def call(path, tool):
    s = cm.read_json(path)
    return {"schema_version": "d0-v1", "call_id": "CALL-09b-" + uuid.uuid4().hex[:12], "case_id": s["case_id"],
            "expected_revision": s["revision"], "tool_id": tool, "tool_version": ET.VERSION,
            "provider_id": ET.provider_id(tool), "target_ref": copy.deepcopy(s["target_ref"]),
            "arguments": ET.arguments(tool), "reason": "TASK 09B DEV smoke", "requested_by": "workflow",
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "budget": {k: ET.LIMITS[k] for k in ("timeout_ms", "max_output_bytes")}}


def summarize(tool, v):
    if tool == "static.pe_strings":
        return {"items": len(v["items"]), "counts": {k: c for k, c in v["category_counts"].items() if c},
                "run_keys": sum(i["run_key"] for i in v["items"]), "truncated": v["items_truncated"]}
    if tool == "static.signature":
        return {k: v[k] for k in ("status", "signature_type", "signer")}
    if tool == "static.version_info":
        return {"present": v["present"], **v["fields"]}
    return {"bucket": v["location_bucket"], "flags": v["flags"], "zone_id": v["motw"]["zone_id"]}


def main():
    shutil.rmtree(RT, ignore_errors=True)
    RT.mkdir(parents=True)
    masq = RT / "masq" / "svchost.exe"
    masq.parent.mkdir()
    shutil.copyfile(S32 / "notepad.exe", masq)
    with open(str(masq) + ":Zone.Identifier", "w") as f:
        f.write("[ZoneTransfer]\nZoneId=3\n")
    cfg = AppConfig.from_home(RT / "home")
    rows = []
    for target in BENIGN + [masq]:
        path = cm.case_path(cfg.cases_dir, app.intake_file(str(target), cfg)["case_id"])
        st = cm.read_json(path)
        _, orch = inv.build_detector_backend(cfg, evidence_tools=tuple(ET.TOOLS), original_path=ET.original_path_of(st))
        row = {"target": "RUNTIME/masq/svchost.exe" if target == masq else target.name,
               "sha256": st["target_ref"]["verified_digest"]["value"], "tools": {}}
        for t in ET.TOOLS:
            rec = orch.run_tool_call(call(path, t), path)
            row["tools"][t] = {"outcome": rec.outcome, "reason_code": rec.reason_code}
        for e in cm.read_json(path)["evidence"]:
            if e["facet"] in ET.TOOLS and e["status"] == "SUCCESS":
                row["tools"][e["facet"]]["summary"] = summarize(e["facet"], e["value"])
        rows.append(row)
    ok = sum(all(x["outcome"] == "SUCCESS" for x in r["tools"].values()) for r in rows)
    out = {"kind": "DEV smoke (deterministic tools, no LLM)", "track": "RAW_PE_E2E", "denominator": len(rows),
           "all_tools_success": ok, "rows": rows, "created_at": datetime.now(timezone.utc).isoformat()}
    (ROOT / "evaluation/task09b/smoke_v1.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({"all_tools_success": f"{ok}/{len(rows)}"}))


if __name__ == "__main__":
    main()
