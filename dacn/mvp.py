"""TASK 09D MVP flow (trusted): scan / watch -> Node B intake -> Agent v5.2 -> action-policy-v2.1 ->
D8 approval (ApprovalService, authenticated OS subject) -> response.prevention (MOCK / dry-run) + journal + rollback.

Security invariants kept here:
* The model never supplies a path, an approval, an approver or an action. Requests are created by trusted code only:
  requester=AGENT when the TRUSTED policy output is BLOCK_EXECUTION_PROPOSED, requester=USER from the CLI.
* Approval = D8 `record_decision` with an AnalystAuthenticator (LocalOsAuthenticator in the CLI). Any approval /
  approver / human_approved field found in a stored request, case or report is ignored. `--confirm` must equal the
  first 8 hex characters of the action digest; one-time use; D8 expiry.
* Prevention only on a target INSIDE the configured lab root, bound to case_id + revision + SHA-256 (re-hashed by
  response.prevention). Modes: "mock" (persistent simulated rule, no Windows change) and "dry-run" (plan only).
  LIVE NTFS is NOT available in this build (owner policy pending); requesting it fails closed.
* The target is never executed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import case_manager as cm
from d0.validate import digest
from orchestrator.trust import ApprovalService, InMemoryKeyProvider, LocalOsAuthenticator, TrustError

MODES = ("mock", "dry-run")
SCAN_FULL, SCAN_FAST = "FULL_V5", "FAST_T0"   # scan record "scan_mode" (TASK 12); records without it are FULL_V5
ACTION_RANK = {"BLOCK_EXECUTION_PROPOSED": 0, "MANUAL_REVIEW": 1, "MONITOR": 2, "ALLOW": 3}
RISK_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
APPROVAL_TTL_S = 600
SAME_SUBJECT_LIMITATION = "single-user host: requester and approver are the same OS account (no separation of duties)"


class MvpError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat()


def _dir(config, *parts) -> Path:
    d = Path(config.home).joinpath("mvp", *parts)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_new(path: Path, obj) -> None:
    with open(path, "x", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, default=str)


def _journal(config, entry: Dict[str, Any]) -> None:
    with open(_dir(config) / "journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(dict(entry, at=_now()), ensure_ascii=False, default=str) + "\n")


# ----------------------------------------------------------------------------------------------- scan cache
SCAN_CACHE_VERSION = "scan-cache-v2"   # TASK 13: SLM manifest digest/runtime/config snapshots; v1 entries miss


def _ollama_identity(cfg) -> Optional[Dict[str, Any]]:
    """Read local metadata only; no inference, pull, redirect, proxy or tag-only fallback.

    A digest identifies Ollama's model manifest (weights and model configuration), not a
    calibrated/repeatable inference result. Resolve again after metadata and after a scan.
    """
    from agent.planner import local_ollama_json

    def get(endpoint, data=None):
        return local_ollama_json(cfg.ollama_host, endpoint, data=data, timeout=1.0, max_bytes=1024 * 1024)

    def model_digest():
        models = get("/api/tags")["models"]
        if not isinstance(models, list):
            raise ValueError("invalid model list")
        matches = [m for m in models if isinstance(m, dict) and m.get("name") == cfg.model]
        if len(matches) != 1 or matches[0].get("model", cfg.model) != cfg.model:
            raise ValueError("model identity is not unique")
        value = matches[0].get("digest")
        if not isinstance(value, str) or not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", value):
            raise ValueError("model digest unavailable")
        return value.removeprefix("sha256:")

    try:
        before = model_digest()
        version = get("/api/version")["version"]
        show = get("/api/show", {"model": cfg.model})
        if not isinstance(version, str) or not version.strip() or len(version) > 128:
            return None
        if not isinstance(show, dict) or not isinstance(show.get("template"), str):
            return None
        # The model manifest digest already binds these settings; retain a bounded
        # fingerprint as well so an observable configuration change always misses.
        settings = {k: show.get(k) for k in ("template", "parameters", "system", "details", "model_info", "capabilities")}
        if model_digest() != before:
            return None
        return {"model_digest": before, "runtime_version": version, "model_settings_sha256": digest(settings)}
    except Exception:   # cache is optional: unavailable/malformed metadata disables reuse, not the scan
        return None


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:   # read-only; the target is never executed
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _motw_digest(path: str) -> Optional[str]:
    """SHA-256 of the Zone.Identifier ADS (read-only) - part of the v5.2 LOCATION context, so part of the key."""
    try:
        with open(str(path) + ":Zone.Identifier", "rb") as f:
            return hashlib.sha256(f.read(64 * 1024)).hexdigest()
    except OSError:
        return None


def cache_components(path: str) -> Optional[Dict[str, Any]]:
    """Versioned cache inputs; missing identity metadata disables reuse (fail-closed).

    Trusted operator precondition: do not retarget model tags, restart or reconfigure
    Ollama during lookup/scan. Metadata snapshots are not an atomic pin of loaded
    weights; an A-B-A change between reads cannot be excluded. Evaluation keeps cache off.
    """
    from dataclasses import asdict
    from agent.planner import DecodingOptions
    from dacn import investigation as inv
    from investigation_v4 import action_policy, contract, structure_rules, v5_judge, verifier
    from investigation_v4 import application as v43
    from investigation_v4.config import V4Config
    try:
        # scan_file calls application_v5.investigate with its DEFAULT config, not
        # AgentConfig.from_env(). Fingerprint the configuration actually executed.
        cfg = v43.agent_config()
        identity = _ollama_identity(cfg)
        if identity is None:
            return None
        manifest = json.loads(inv.MANIFEST_PATH.read_text(encoding="utf-8"))
        detector = manifest["model_sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return {"cache_version": SCAN_CACHE_VERSION, "target_sha256": _sha256_file(path),
            "path": os.path.normcase(str(Path(path).resolve())), "motw_sha256": _motw_digest(path),
            "slm_model": cfg.model, "slm_identity": identity, "agent_config": asdict(cfg),
            "decoding": asdict(DecodingOptions(seed=42, num_ctx=12288)),
            "v4_config": asdict(V4Config(retrieval_mode="QUERY", contract_version="4.3")),
            "v5_config": asdict(v5_judge.V52_CONFIG), "detector_model_sha256": detector,
            "rules": structure_rules.RULES_VERSION_13, "absence_rules": verifier.ABSENCE_RULES_VERSION,
            "policy": f"{action_policy.POLICY_V21}/{action_policy.FLAG_CLASSES_VERSION}",
            "contract": f"{contract.VERSION_52}/{v5_judge.V52_CONFIG.version}"}


def _cache_key(components: Dict[str, Any]) -> str:
    return digest(components)


def _cache_lookup(config, components) -> Optional[Dict[str, Any]]:
    key = _cache_key(components)
    p = _dir(config, "scan_cache") / f"{key}.json"
    try:
        entry = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if entry.get("key") != key or entry.get("components") != components:
        return None   # stale / tampered / different version -> miss, never a wrong reuse
    return entry


def _cache_store(config, components, rec) -> None:
    key = _cache_key(components)
    entry = {"key": key, "components": components, "stored_at": _now(),
             "record": {k: rec.get(k) for k in _CACHED_FIELDS}, "source_scan_id": rec["scan_id"]}
    try:
        _write_new(_dir(config, "scan_cache") / f"{key}.json", entry)
    except FileExistsError:
        pass   # first entry wins; entries are never overwritten


_CACHED_FIELDS = ("case_id", "overall_status", "detector_verdict", "agent_proposed_action", "effective_action",
                  "risk_assessment", "group_labels", "report_paths")


# ----------------------------------------------------------------------------------------------- scan
def scan_file_fast(config, path: str, *, triage: Optional[Callable] = None, lab_root: Optional[str] = None,
                   source: str = "CLI", intake_wait: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """TASK 12 K1 (opt-in): Node B + detector + T0 (same code as v5), triage-policy-v1.1, Agent deferred.

    No scan cache (its key describes the v5.2 contract) and no prevention request. Every failure is persisted as
    a scan record with an error status, so a file that could not be scanned never disappears or looks clean."""
    t0 = time.monotonic()
    if triage is None:
        from investigation_v4 import application_v5 as v5
        triage = v5.fast_triage
    try:
        res = triage(config, file=str(path))
    except Exception as exc:
        res = {"overall_status": "SCAN_ERROR", "error": f"{type(exc).__name__}: {exc}"}
    rec = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "source": source, "path": str(path), "scanned_at": _now(),
           "scan_mode": SCAN_FAST, "policy": res.get("policy"), "case_id": res.get("case_id"),
           "overall_status": res.get("overall_status"), "error": res.get("error"),
           "detector_verdict": res.get("detector_verdict"), "triage_status": res.get("triage_status") or "ERROR",
           "effective_action": res.get("recommendation_action"), "agent_status": "DEFERRED",
           "agent_proposed_action": None, "risk_assessment": None, "t0_missing": res.get("t0_missing") or [],
           "report_paths": res.get("report_paths") or {}, "lab_root": str(lab_root) if lab_root else None,
           "latency_s": round(time.monotonic() - t0, 2)}
    if res.get("size_bytes") is not None:
        rec["size_bytes"] = res["size_bytes"]   # TASK 13A-1 (1c): NOT_ANALYZED_TOO_LARGE
    if intake_wait:
        rec["intake_wait"] = intake_wait   # TASK 12D: the file was busy before this scan
    _write_new(_dir(config, "scans") / f"{rec['scan_id']}.json", rec)
    return rec


def scan_file(config, path: str, *, investigate: Optional[Callable] = None, lab_root: Optional[str] = None,
              source: str = "CLI", use_cache: bool = False, intake_wait: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Node B intake + Agent v5.2 on one PE; persists a scan record; AGENT request only from TRUSTED policy output.

    use_cache (opt-in, TASK 10): reuse a COMPLETED result whose key (target SHA-256 + path + MOTW + SLM model +
    detector model + rules + policy + contract) matches exactly; the hit is labelled ``cache_hit``. Evaluation
    runs must keep it off."""
    t0 = time.monotonic()
    comps = cache_components(path) if use_cache else None
    hit = _cache_lookup(config, comps) if comps else None
    if hit is not None:
        rec = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "source": source, "path": str(path), "scanned_at": _now(),
               **hit["record"], "cache_hit": True, "cache_key": hit["key"], "cached_from_scan_id": hit["source_scan_id"],
               "latency_s": round(time.monotonic() - t0, 2)}
    else:
        from investigation_v4 import application_v5 as v5
        try:
            res = (investigate or v5.investigate)(config, file=str(path))
        except Exception as exc:   # TASK 12C: a file that could not be scanned is recorded, never dropped
            res = {"overall_status": "SCAN_ERROR", "error": f"{type(exc).__name__}: {exc}"}
        rec = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "source": source, "path": str(path), "scanned_at": _now(),
               "case_id": res.get("case_id"), "overall_status": res.get("overall_status"),
               "detector_verdict": res.get("detector_verdict"), "agent_proposed_action": res.get("agent_proposed_action"),
               "effective_action": res.get("recommendation_action"), "risk_assessment": res.get("risk_assessment"),
               "group_labels": res.get("group_labels"), "report_paths": res.get("report_paths"), "error": res.get("error"),
               "latency_s": round(time.monotonic() - t0, 2)}
        if use_cache:
            rec["cache_hit"] = False
            # bytes must not have changed while the Agent ran; only COMPLETED results are cached
            if comps and rec["overall_status"] == "COMPLETED" and cache_components(path) == comps:
                _cache_store(config, comps, rec)
    rec["scan_mode"], rec["lab_root"] = SCAN_FULL, str(lab_root) if lab_root else None
    if hit is None and res.get("size_bytes") is not None:
        rec["size_bytes"] = res["size_bytes"]   # TASK 13A-1 (1c): NOT_ANALYZED_TOO_LARGE
    if rec["effective_action"]:
        from investigation_v4 import action_policy
        rec["policy"] = action_policy.POLICY_V21
    else:
        rec["policy"] = None
    if intake_wait:
        rec["intake_wait"] = intake_wait   # TASK 12D: the file was busy before this scan
    _write_new(_dir(config, "scans") / f"{rec['scan_id']}.json", rec)
    if rec["effective_action"] == "BLOCK_EXECUTION_PROPOSED" and rec["case_id"]:
        try:
            rec["prevention_request"] = request_block(config, rec["case_id"], requester="AGENT", lab_root=lab_root)["request_id"]
        except MvpError as exc:
            rec["prevention_request"] = f"NOT_CREATED: {exc}"
    return rec


def rank(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deterministic triage order: trusted effective action, then model risk, then path. Not a probability."""
    return sorted(records, key=lambda r: (ACTION_RANK.get(r.get("effective_action"), 9),
                                          RISK_RANK.get(r.get("risk_assessment"), 9), str(r.get("path"))))


def scan_dir(config, folder: str, *, investigate=None, lab_root=None, max_files: int = 50,
             use_cache: bool = False, fast: bool = False) -> Dict[str, Any]:
    if fast and use_cache:
        raise MvpError("FAST_NO_CACHE: --fast cannot be combined with --use-cache")
    files = sorted(p for p in Path(folder).iterdir() if p.is_file() and p.suffix.lower() in (".exe", ".dll"))[:max_files]
    out = []
    for p in files:
        try:
            if fast:
                out.append(scan_file_fast(config, str(p), lab_root=lab_root, source="SCAN_DIR"))
                continue
            out.append(scan_file(config, str(p), investigate=investigate, lab_root=lab_root, source="SCAN_DIR",
                                 use_cache=use_cache))
        except Exception as exc:   # recorded, never hidden
            out.append({"path": str(p), "overall_status": "SCAN_ERROR", "error": f"{type(exc).__name__}: {exc}"})
    return {"folder": str(folder), "n_files": len(files), "ranked": rank(out)}


class InvestigateSink:
    """monitoring NodeBSink adapter: a ScanCandidate path goes to the REAL Node B intake + Agent v5.2.

    TASK 12D: a file that another process still holds open for writing (e.g. a copy in progress) is not scanned
    yet. It waits in a bounded list; a background thread re-checks it about once a second and scans it through
    the same path once it opens and its size has been stable for STABLE_CHECKS checks in a row. If it is still
    busy after BUSY_WAIT_S, or when the watch stops, one SCAN_ERROR record is written (never dropped silently)."""

    BUSY_WAIT_S, POLL_S, STABLE_CHECKS, MAX_WAITING = 120.0, 1.0, 2, 64

    def __init__(self, config, *, investigate=None, lab_root=None, on_result=None, fast=False, busy_probe=None):
        self.config, self.investigate, self.lab_root, self.on_result = config, investigate, lab_root, on_result
        self.fast = fast
        self.results: List[Dict[str, Any]] = []
        self.busy_probe = busy_probe or _busy
        self._waiting: Dict[str, Dict[str, Any]] = {}   # path -> {since, last_size, stable, checks, candidate}
        self._cv = threading.Condition()
        self._scan_lock = threading.RLock()             # one scan at a time, as before
        self._closed = False
        self._thread: Optional[threading.Thread] = None
        self.busy_at_stop = 0
        self.errors = 0   # scans that raised in the retry thread or at close (also added to sink_errors)

    def submit_candidate(self, candidate) -> None:
        path = (candidate.target_ref or {}).get("observed", {}).get("path")
        if candidate.target_kind != "FILE" or not path:
            return
        note = None
        with self._cv:
            if path in self._waiting:
                return   # already waiting for the writer to finish
            if not self._closed and self.busy_probe(path):
                if len(self._waiting) < self.MAX_WAITING:
                    self._waiting[path] = {"since": time.monotonic(), "last_size": None, "stable": 0, "checks": 0,
                                           "candidate": candidate}
                    self._start_thread()
                    self._cv.notify_all()
                    return
                note = {"reason": "too_many_busy_files", "checks": 0, "waited_s": 0.0}
        self._scan(path, candidate, note)   # never while holding _cv

    def _scan(self, path, candidate, note) -> None:
        with self._scan_lock:
            if self.fast:
                r = scan_file_fast(self.config, path, lab_root=self.lab_root, source="WATCH", intake_wait=note)
            else:
                r = scan_file(self.config, path, investigate=self.investigate, lab_root=self.lab_root, source="WATCH",
                              intake_wait=note)
        r["candidate_id"], r["watch_latency_ms"] = candidate.candidate_id, candidate.latency_ms
        self.results.append(r)
        if self.on_result:
            self.on_result(r)

    def _start_thread(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self._retry_loop, name="dacn-busy-retry", daemon=True)
            self._thread.start()

    def _retry_loop(self) -> None:
        while True:
            try:
                if self._retry_once():
                    return
            except Exception as exc:   # an unexpected error must not end the retries; close() still covers the list
                self.errors += 1
                import sys
                print(f"dacn watch error: {type(exc).__name__}: {exc}", file=sys.stderr)
                time.sleep(self.POLL_S)

    def _retry_once(self) -> bool:
        """One pass over the waiting list. Returns True when the sink is closed."""
        with self._cv:
            while not self._waiting and not self._closed:
                self._cv.wait()
            if self._closed:
                return True
            self._cv.wait(self.POLL_S)
            if self._closed:
                return True
            items = list(self._waiting.items())
        ready, expired = [], []
        for path, w in items:
            w["checks"] += 1
            waited = time.monotonic() - w["since"]
            if self.busy_probe(path):
                w["stable"], w["last_size"] = 0, None
            else:
                try:
                    size = os.stat(path).st_size
                except OSError:
                    size = None   # gone or renamed: let the normal scan record what happened
                w["stable"] = w["stable"] + 1 if size is not None and size == w["last_size"] else 0
                w["last_size"] = size
                if size is None or w["stable"] >= self.STABLE_CHECKS - 1:
                    ready.append((path, w, None))
                    continue
            if waited >= self.BUSY_WAIT_S:
                expired.append((path, w, {"reason": "still_open_for_writing", "checks": w["checks"],
                                          "waited_s": round(waited, 1)}))
        for path, w, note in ready + expired:
            with self._cv:
                if self._waiting.pop(path, None) is None:
                    continue
            self._safe_scan(path, w["candidate"], note if note else
                            {"reason": "waited_for_writer", "checks": w["checks"],
                             "waited_s": round(time.monotonic() - w["since"], 1)})
        return False

    def _safe_scan(self, path, candidate, note) -> None:
        """One failing file (record write, on_result, ...) must not stop the others from being scanned."""
        with self._scan_lock:   # held across the check so the consumer thread cannot interleave
            scans = _dir(self.config, "scans")
            before = {p.name for p in scans.glob("SCAN-*.json")}
            try:
                self._scan(path, candidate, note)
                return
            except Exception as exc:
                self.errors += 1
                err = f"{type(exc).__name__}: {exc}"
                import sys
                print(f"dacn watch error: {err}", file=sys.stderr)
            if not any(_record_path_is(p, path) for p in scans.glob("SCAN-*.json") if p.name not in before):
                rec = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "source": "WATCH", "path": str(path),
                       "scanned_at": _now(), "scan_mode": SCAN_FAST if self.fast else SCAN_FULL, "case_id": None,
                       "overall_status": "SCAN_ERROR", "error": err,
                       "detector_verdict": None, "triage_status": "ERROR", "effective_action": None,
                       "t0_missing": [], "lab_root": str(self.lab_root) if self.lab_root else None,
                       "intake_wait": note, "policy": None}
                try:
                    _write_new(scans / f"{rec['scan_id']}.json", rec)
                    self.results.append(rec)
                except Exception:
                    pass   # still counted in errors / sink_errors

    def close(self) -> int:
        """Stop retrying. Files still waiting get one SCAN_ERROR-capable scan now (counted as busy_at_stop)."""
        with self._cv:
            self._closed = True
            self._cv.notify_all()
            left = list(self._waiting.items())
            self._waiting.clear()
        if self._thread is not None:
            self._thread.join(timeout=600)
        for path, w in left:
            waited = {"checks": w["checks"], "waited_s": round(time.monotonic() - w["since"], 1)}
            try:
                still_busy = self.busy_probe(path)
            except Exception:
                still_busy = True   # unknown: treat as not finished, so it is counted and gets a record
            if still_busy:
                self.busy_at_stop += 1
                self._safe_scan(path, w["candidate"], {"reason": "watch_stopped", **waited})
            else:   # the writer finished just before the stop: a normal scan, not a pending file
                self._safe_scan(path, w["candidate"], {"reason": "waited_for_writer", **waited})
        return self.busy_at_stop


def _record_path_is(p: Path, path: str) -> bool:
    try:
        return json.loads(p.read_text(encoding="utf-8")).get("path") == str(path)
    except (OSError, ValueError, AttributeError):
        return False


def _busy(path: str) -> bool:
    """True only when Node B's own Windows open reports another writer (no bytes are read)."""
    import context_collector as cc
    try:
        fd = cc.open_stable_read(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except cc.FileBusy:
        return True
    except OSError:
        return False
    os.close(fd)
    return False


# ----------------------------------------------------------------------------------------------- prevention
def _lab(config, lab_root) -> Path:
    root = Path(lab_root) if lab_root else Path(config.home) / "mvp-lab"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _engine(config, lab_root, mode, authorize):
    from response.prevention.journal import PersistentMockPrevention
    from response.prevention.prototype import Prevention
    if mode == "live":
        raise MvpError("LIVE_NTFS_DISABLED: owner policy (CLAUDE.md §4) not in place; mock / dry-run only")
    if mode not in MODES:
        raise MvpError("MODE_UNSUPPORTED")
    lab = _lab(config, lab_root)
    return PersistentMockPrevention(lab, authorize=authorize) if mode == "mock" else \
        Prevention(lab, mode="dry-run", authorize=authorize)


def _req_path(config, request_id) -> Path:
    if not request_id.startswith("APR-") or any(c in request_id for c in "/\\:."):
        raise MvpError("BAD_REQUEST_ID")
    return _dir(config, "requests") / f"{request_id}.json"


def _load(config, request_id) -> Dict[str, Any]:
    p = _req_path(config, request_id)
    if not p.exists():
        raise MvpError("UNKNOWN_REQUEST")
    return json.loads(p.read_text(encoding="utf-8"))


def _save(config, rec) -> None:
    _req_path(config, rec["request"]["request_id"]).write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")


def _block_request(rec):
    from response.prevention.prototype import BlockRequest
    b = rec["block"]
    return BlockRequest(request_id=rec["request"]["request_id"], case_id=b["case_id"], case_revision=b["case_revision"],
                        target_ref=b["lab_relative_path"], target_sha256=b["target_sha256"])


def request_block(config, case_id: str, *, requester: str, lab_root=None, reason: Optional[str] = None,
                  requester_subject: Optional[str] = None) -> Dict[str, Any]:
    """Create a PENDING D8 approval request for blocking execution of the case target (trusted code only)."""
    if requester not in ("AGENT", "USER"):
        raise MvpError("REQUESTER_UNSUPPORTED")
    state = cm.validate_case(cm.read_json(cm.case_path(config.cases_dir, case_id)))
    tr = state["target_ref"]
    if tr.get("kind") != "FILE" or not (tr.get("verified_digest") or {}).get("value"):
        raise MvpError("CASE_TARGET_NOT_A_VERIFIED_FILE")
    path = Path(tr["observed"]["path"]).resolve()
    lab = _lab(config, lab_root)
    if not path.is_relative_to(lab):
        raise MvpError("TARGET_OUTSIDE_LAB: prevention is limited to the configured lab root")
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    action_id = "ACT-block-" + uuid.uuid4().hex[:12]
    req = svc.create_request(state, action_id=action_id, action_type="BLOCK_FILE_EXECUTION", target_ref=tr,
                             effect_summary=f"Deny execution of {path.name} (sha256 {tr['verified_digest']['value'][:16]}…) "
                                            "inside the lab root; reversible; nothing is executed or deleted",
                             risk="MEDIUM", reason=reason or f"requested by {requester}")
    rec = {"request": req, "action_digest": digest(svc.canonical_action(req)), "requester": requester,
           "requester_subject": "agent:investigation-v5.2" if requester == "AGENT" else
           (requester_subject or LocalOsAuthenticator().authenticate()[0]),
           "block": {"case_id": state["case_id"], "case_revision": int(state["revision"]),
                     "target_sha256": tr["verified_digest"]["value"], "lab_root": str(lab),
                     "lab_relative_path": path.relative_to(lab).as_posix()},
           "state": "PENDING", "event": None, "results": []}
    _write_new(_req_path(config, req["request_id"]), rec)
    _journal(config, {"op": "request", "request_id": req["request_id"], "requester": requester,
                      "case_id": case_id, "action_digest": rec["action_digest"]})
    return {"request_id": req["request_id"], "confirm_code": rec["action_digest"][:8], "expires_at": req["expires_at"],
            "requester": requester, "lab_relative_path": rec["block"]["lab_relative_path"]}


def list_requests(config) -> List[Dict[str, Any]]:
    out = []
    for p in sorted(_dir(config, "requests").glob("APR-*.json")):
        r = json.loads(p.read_text(encoding="utf-8"))
        out.append({"request_id": r["request"]["request_id"], "state": r["state"], "requester": r["requester"],
                    "case_id": r["block"]["case_id"], "target": r["block"]["lab_relative_path"],
                    "confirm_code": r["action_digest"][:8], "expires_at": r["request"]["expires_at"]})
    return out


def _read_journal(config) -> List[Dict[str, Any]]:
    p = _dir(config) / "journal.jsonl"
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def _check_block_bound(rec) -> None:
    """The prevention target must be exactly what the D8 action digest binds (target_ref path + SHA, case, revision)."""
    req, b = rec["request"], rec["block"]
    tr = req["target_ref"]
    if (b["case_id"] != req["case_id"] or b["case_revision"] != req["expected_revision"]
            or b["target_sha256"] != (tr.get("verified_digest") or {}).get("value")
            or (Path(b["lab_root"]) / b["lab_relative_path"]).resolve() != Path(tr["observed"]["path"]).resolve()):
        raise MvpError("BLOCK_NOT_BOUND_TO_APPROVED_ACTION: stored block fields differ from the D8-bound target")


def approve(config, request_id: str, *, confirm: str, authenticator=None, mode: str = "mock", lab_root=None) -> Dict[str, Any]:
    """D8 approval by the AUTHENTICATED subject, then plan + apply + verify (mock) or plan only (dry-run)."""
    rec = _load(config, request_id)
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    req = rec["request"]
    if rec["state"] != "PENDING":
        raise MvpError(f"REQUEST_NOT_PENDING ({rec['state']}): approvals are single-use")
    if digest(svc.canonical_action(req)) != rec["action_digest"]:
        raise MvpError("ACTION_DIGEST_MISMATCH: stored request was altered")
    if not isinstance(confirm, str) or confirm.lower() != rec["action_digest"][:8]:
        raise MvpError("CONFIRM_CODE_MISMATCH")
    if lab_root is not None and str(_lab(config, lab_root)) != rec["block"]["lab_root"]:
        raise MvpError("LAB_ROOT_MISMATCH")
    _check_block_bound(rec)
    if any(j.get("op") == "approve+execute" and j.get("request_id") == request_id for j in _read_journal(config)):
        raise MvpError("REQUEST_ALREADY_USED (journal): approvals are single-use")
    event = svc.record_decision(req, "APPROVED", authenticator or LocalOsAuthenticator())
    state = cm.validate_case(cm.read_json(cm.case_path(config.cases_dir, req["case_id"])))
    try:   # D8 verification: decision, request/action/case binding, digest, expiry, current revision
        auth = svc.authorize_response(state, {"action": "BLOCK_FILE_EXECUTION", "request_id": request_id}, req, event,
                                      InMemoryKeyProvider())
    except TrustError as exc:
        rec["state"] = "REJECTED_BY_D8"
        _save(config, rec)
        _journal(config, {"op": "approve", "request_id": request_id, "outcome": "REJECTED_BY_D8", "reason": str(exc)})
        raise MvpError(f"D8_REJECTED: {exc}") from exc
    same = event["authenticated_subject"] == rec["requester_subject"]
    rec.update(state="APPROVED_USED", event=dict(event, same_subject_approval=same), approver=auth["payload"]["approver"])
    approved = {request_id}
    block = _block_request(rec)
    eng = _engine(config, rec["block"]["lab_root"], mode,
                  lambda r, op: r.request_id in approved and op in ("apply_block", "verify_block"))
    results = [eng.plan_block(block)]
    if mode == "mock" and results[-1]["status"] == "PLANNED":
        results += [eng.apply_block(block), eng.verify_block(block)]
    rec["results"] += results
    rec["mode"] = mode
    _save(config, rec)
    _journal(config, {"op": "approve+execute", "request_id": request_id, "mode": mode, "requester": rec["requester"],
                      "approver": rec["approver"], "same_subject_approval": same,
                      "limitation": SAME_SUBJECT_LIMITATION if same else None,
                      "statuses": [r["status"] for r in results], "reasons": [r["reason_code"] for r in results]})
    return {"request_id": request_id, "approver": rec["approver"], "same_subject_approval": same, "mode": mode,
            "results": results}


def rollback(config, request_id: str, *, confirm: str, authenticator=None, mode: Optional[str] = None) -> Dict[str, Any]:
    """Rollback of an applied MOCK block; requires the same confirm code + an authenticated subject."""
    rec = _load(config, request_id)
    if rec["state"] != "APPROVED_USED":
        raise MvpError(f"NOTHING_TO_ROLL_BACK ({rec['state']})")
    if not isinstance(confirm, str) or confirm.lower() != rec["action_digest"][:8]:
        raise MvpError("CONFIRM_CODE_MISMATCH")
    _check_block_bound(rec)
    subject, method = (authenticator or LocalOsAuthenticator()).authenticate()
    mode = mode or rec.get("mode", "mock")
    if mode == "dry-run":
        result = {"status": "NOTHING_APPLIED", "reason_code": "DRY_RUN_HAD_NO_EFFECT"}
    else:
        block = _block_request(rec)
        eng = _engine(config, rec["block"]["lab_root"], mode, lambda r, op: r.request_id == request_id and op == "rollback_block")
        result = eng.rollback_block(block)
    rec["results"].append(result)
    if result["status"] in ("MOCK_ROLLED_BACK", "NOTHING_APPLIED"):
        rec["state"] = "ROLLED_BACK"
    _save(config, rec)
    _journal(config, {"op": "rollback", "request_id": request_id, "by": subject, "auth": method,
                      "status": result["status"], "reason": result["reason_code"]})
    return {"request_id": request_id, "by": subject, "result": result}
