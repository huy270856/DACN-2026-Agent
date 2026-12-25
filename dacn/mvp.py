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
  LIVE NTFS execution blocking is NOT available in this build (owner policy pending); requesting it fails closed.
* TASK 15C: live QUARANTINE_FILE (response.prevention.live, `prevention-live-v1`): stop the processes started from
  the scanned file, move it into <home>/quarantine and deny Execute; restore needs its own confirmation. Only with
  `--mode live` on a QUARANTINE request; every result is audited into Node C as a signed `response-audit-live-v1`
  receipt (never a lifecycle change). An Agent may only REQUEST it; approval is always the authenticated OS user.
* TASK 20: vault format `prevention-live-v2` (encoded, neutralised - not secret); permanent delete (`purge_quarantine`,
  state PURGED, no D8 dialog: it removes risk) and auto purge after the retention period (`purge_expired`, default 30
  days, 1-365, measured from the vault metadata quarantined_at; run at dashboard start and hourly, no service).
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
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import case_manager as cm
from d0.validate import digest
from orchestrator.trust import ApprovalService, InMemoryKeyProvider, LocalOsAuthenticator, TrustError

MODES = ("mock", "dry-run")   # BLOCK_FILE_EXECUTION modes; "live" is QUARANTINE_FILE only (TASK 15C)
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


def _journal(config, entry: Dict[str, Any]) -> None:   # append-only; readers skip a torn last line
    with open(_dir(config) / "journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(dict(entry, at=_now()), ensure_ascii=False, default=str) + "\n")


# ----------------------------------------------------------------------------------------------- scan cache
SCAN_CACHE_VERSION = "scan-cache-v4"   # TASK 27: + evidence tool rules (signature-v0.2); v3 (TASK 16) entries miss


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
    from investigation_v4 import action_policy, contract, evidence_adapter, structure_rules, v5_judge, verifier
    from investigation_v4 import application as v43
    from investigation_v4.config import V4Config
    try:
        # scan_file calls application_v5.investigate with its DEFAULT config, not
        # AgentConfig.from_env(). Fingerprint the configuration actually executed.
        cfg = v43.agent_config()
        identity = _ollama_identity(cfg)
        if identity is None:
            return None
        det = inv.detector_spec(inv.active_detector())   # TASK 16: key on the detector actually installed
        manifest = json.loads(Path(det["manifest_path"]).read_text(encoding="utf-8"))
        detector = manifest["model_sha256"]
        detector_threshold = manifest["threshold_selection"]["primary_threshold"]
    except (OSError, ValueError, KeyError, TypeError, inv.DetectorUnavailableError):
        return None
    return {"cache_version": SCAN_CACHE_VERSION, "target_sha256": _sha256_file(path),
            "path": os.path.normcase(str(Path(path).resolve())), "motw_sha256": _motw_digest(path),
            "slm_model": cfg.model, "slm_identity": identity, "agent_config": asdict(cfg),
            "decoding": asdict(DecodingOptions(seed=42, num_ctx=12288)),
            "v4_config": asdict(V4Config(retrieval_mode="QUERY", contract_version="4.3")),
            "v5_config": asdict(v5_judge.V52_CONFIG), "detector_model_sha256": detector,
            "detector": det["name"], "detector_threshold": detector_threshold,
            "rules": structure_rules.RULES_VERSION_14, "absence_rules": verifier.ABSENCE_RULES_VERSION,
            "evidence_rules": {t: a["rules_version"] for t, a in evidence_adapter.ARGS.items()},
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
    return cm.read_json(p)   # TASK 15C: bounded sharing retry; atomic generations never read half written


def _save(config, rec) -> None:
    cm.write_atomic(_req_path(config, rec["request"]["request_id"]), rec)   # TASK 15C: was a truncating write_text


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
    _save_new(config, rec)
    _journal(config, {"op": "request", "request_id": req["request_id"], "requester": requester,
                      "case_id": case_id, "action_digest": rec["action_digest"]})
    return {"request_id": req["request_id"], "confirm_code": rec["action_digest"][:8], "expires_at": req["expires_at"],
            "requester": requester, "lab_relative_path": rec["block"]["lab_relative_path"]}


def _save_new(config, rec) -> None:
    p = _req_path(config, rec["request"]["request_id"])
    if p.exists():
        raise MvpError("REQUEST_EXISTS")
    cm.write_atomic(p, rec)


def list_requests(config) -> List[Dict[str, Any]]:
    out = []
    for p in sorted(_dir(config, "requests").glob("APR-*.json")):
        r = cm.read_json(p)
        if r.get("kind") == "QUARANTINE":
            q = r["quarantine"]
            out.append({"request_id": r["request"]["request_id"], "kind": "QUARANTINE", "state": r["state"],
                        "requester": r["requester"], "case_id": q["case_id"], "target": q["target_path"],
                        "processes": q["processes"], "confirm_code": r["action_digest"][:8],
                        "expires_at": r["request"]["expires_at"]})
            continue
        out.append({"request_id": r["request"]["request_id"], "kind": "BLOCK", "state": r["state"], "requester": r["requester"],
                    "case_id": r["block"]["case_id"], "target": r["block"]["lab_relative_path"],
                    "confirm_code": r["action_digest"][:8], "expires_at": r["request"]["expires_at"]})
    return out


def _read_journal(config) -> List[Dict[str, Any]]:
    p = _dir(config) / "journal.jsonl"
    if not p.exists():
        return []
    lines = [x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    out = []
    for i, x in enumerate(lines):
        try:
            out.append(json.loads(x))
        except ValueError:
            if i != len(lines) - 1:   # only a torn LAST line (a writer mid-append) is skipped
                raise
    return out


def _check_block_bound(rec) -> None:
    """The prevention target must be exactly what the D8 action digest binds (target_ref path + SHA, case, revision)."""
    req, b = rec["request"], rec["block"]
    tr = req["target_ref"]
    if (b["case_id"] != req["case_id"] or b["case_revision"] != req["expected_revision"]
            or b["target_sha256"] != (tr.get("verified_digest") or {}).get("value")
            or (Path(b["lab_root"]) / b["lab_relative_path"]).resolve() != Path(tr["observed"]["path"]).resolve()):
        raise MvpError("BLOCK_NOT_BOUND_TO_APPROVED_ACTION: stored block fields differ from the D8-bound target")


def approve(config, request_id: str, *, confirm: str, authenticator=None, mode: str = "mock", lab_root=None,
            confirmer: Optional[Callable[[str], bool]] = None) -> Dict[str, Any]:
    """D8 approval by the AUTHENTICATED subject, then plan + apply + verify (mock) or plan only (dry-run).
    QUARANTINE requests (TASK 15C) need mode="live" explicitly."""
    rec = _load(config, request_id)
    if rec.get("kind") == "QUARANTINE":
        if mode != "live":
            raise MvpError("QUARANTINE_NEEDS_LIVE_MODE: a quarantine request is only approved with --mode live")
        with _request_lock(config, request_id):
            return _approve_quarantine(config, _load(config, request_id), confirm=confirm,
                                       authenticator=authenticator, confirmer=confirmer)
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


def rollback(config, request_id: str, *, confirm: str, authenticator=None, mode: Optional[str] = None,
             confirmer: Optional[Callable[[str], bool]] = None) -> Dict[str, Any]:
    """Rollback of an applied MOCK block; requires the same confirm code + an authenticated subject.
    For a QUARANTINE request (TASK 15C) this restores the file, with its own D8 decision and Node C receipt."""
    rec = _load(config, request_id)
    if rec.get("kind") == "QUARANTINE":
        with _request_lock(config, request_id):
            return _restore_quarantine(config, _load(config, request_id), confirm=confirm,
                                       authenticator=authenticator, confirmer=confirmer)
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


# ------------------------------------------------------------------------------------------- live quarantine
LIVE_RECEIPT = "response-audit-live-v1"


@contextmanager
def _request_lock(config, request_id):
    """One approve / restore per request at a time (TASK 15C review M2). An OS byte-range lock, released by the
    OS if the process dies, so a crash never leaves a stale lock. The loser gets REQUEST_BUSY with no effect."""
    _req_path(config, request_id)   # validates the id before it becomes a file name
    fd = os.open(_dir(config, "locks") / f"{request_id}.lock", os.O_RDWR | os.O_CREAT)
    locked = False
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise MvpError("REQUEST_BUSY: another approve / restore of this request is running") from exc
        yield
    finally:
        if locked and os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, 0)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


@contextmanager
def _case_op_lock(config, case_id: str, wait_s: float = 10.0):
    """TASK 18A review M1: serialises deleting a case with creating / approving a quarantine request for it.
    OS byte-range lock (released if the process dies). Loser waits up to wait_s, then CASE_BUSY with no effect."""
    if not isinstance(case_id, str) or not cm.CASE_RE.fullmatch(case_id):
        raise MvpError("BAD_ID")
    fd = os.open(_dir(config, "locks") / f"{case_id}.lock", os.O_RDWR | os.O_CREAT)
    locked, end = False, time.monotonic() + wait_s
    try:
        while not locked:
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError as exc:
                if time.monotonic() >= end:
                    raise MvpError("CASE_BUSY: the case is being deleted or changed") from exc
                time.sleep(0.05)
        yield
    finally:
        if locked and os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, 0)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def _confirm_text(action: str, q, code: str) -> str:
    procs = "\n".join(f"  - {p.get('name')} (PID {p['pid']})" for p in q["processes"]) or "  (none)"
    if action == "QUARANTINE_FILE":
        return (f"DACN - QUARANTINE (real Windows change)\n\nFile:\n  {q['target_path']}\n\nProcesses that will be "
                f"stopped:\n{procs}\n\nThe file is moved into the DACN quarantine folder and blocked from running.\n"
                f"Confirm code: {code}\n\nOnly click Yes if YOU just asked for this in the DACN dashboard.")
    return (f"DACN - RESTORE from quarantine\n\nFile goes back to:\n  {q['target_path']}\nand may run again.\n"
            f"Confirm code: {code}\n\nOnly click Yes if YOU just asked for this in the DACN dashboard.")


def _native_ok(config, confirmer, action, rec) -> None:
    """Dashboard path: a native desktop dialog must say Yes before any D8 decision or effect (review M1)."""
    if confirmer is None:
        return
    try:
        ok = confirmer(_confirm_text(action, rec["quarantine"], rec["action_digest"][:8])) is True
    except Exception:   # noqa: BLE001  a broken dialog is a refusal
        ok = False
    if not ok:
        _journal(config, {"op": "native_confirm", "request_id": rec["request"]["request_id"], "action": action,
                          "outcome": "DECLINED_OR_TIMEOUT"})
        raise MvpError("NATIVE_CONFIRMATION_DECLINED: nothing was changed (No, closed or no answer in time)")


def _live_engine(config):
    from response.prevention.live import LiveQuarantine
    return LiveQuarantine(config.home, extra_forbidden=[config.cases_dir])


def _live_error(exc) -> MvpError:
    return MvpError(f"{exc.code}: " + {
        "TARGET_CHANGED": "the file changed since it was scanned; scan it again",
        "TARGET_MISSING": "the scanned file is no longer at its path",
        "TARGET_FORBIDDEN_LOCATION": "files under Windows, DACN data or the quarantine folder are never quarantined",
        "TARGET_NOT_LOCAL_ABSOLUTE": "only files on a local fixed disk can be quarantined",
        "REPARSE_POINT_REJECTED": "the path goes through a link or junction",
        "PROTECTED_PROCESS": "a protected Windows process runs from this file",
        "PROCESSES_CHANGED": "processes running from the file differ from the approved list; request again",
        "TERMINATE_FAILED": "a process could not be stopped; the file was NOT moved",
        "ACL_FAILED": "the file was moved but Execute could not be denied; check manually",
        "ALREADY_USED": "this action was already used",
        "ORIGINAL_PATH_OCCUPIED": "another file now exists at the original path; nothing was overwritten",
    }.get(exc.code, "refused"))


def _proc_view(procs) -> List[Dict[str, Any]]:
    return [{"pid": p["pid"], "name": p.get("name"), "create_time": p["create_time"]} for p in procs]


def request_quarantine(config, case_id: str, *, requester: str, reason: Optional[str] = None,
                       requester_subject: Optional[str] = None) -> Dict[str, Any]:
    with _case_op_lock(config, case_id):   # TASK 18A M1: never races a delete of this case
        return _request_quarantine(config, case_id, requester=requester, reason=reason,
                                   requester_subject=requester_subject)


def _request_quarantine(config, case_id: str, *, requester: str, reason: Optional[str] = None,
                        requester_subject: Optional[str] = None) -> Dict[str, Any]:
    """PENDING D8 request to quarantine the scanned file (trusted code only). The effect summary - file path and the
    processes that will be stopped - is part of the approved action digest."""
    from response.prevention.live import LiveError, QuarantineRequest
    if requester not in ("AGENT", "USER"):
        raise MvpError("REQUESTER_UNSUPPORTED")
    state = cm.validate_case(cm.read_json(cm.case_path(config.cases_dir, case_id)))
    tr = state["target_ref"]
    sha = (tr.get("verified_digest") or {}).get("value")
    if tr.get("kind") != "FILE" or not sha:
        raise MvpError("CASE_TARGET_NOT_A_VERIFIED_FILE")
    action_id = "QACT-" + uuid.uuid4().hex
    try:
        plan = _live_engine(config).plan(QuarantineRequest(action_id, state["case_id"], tr["observed"]["path"], sha,
                                                           "pending-approval"))
    except LiveError as exc:
        raise _live_error(exc) from exc
    procs = _proc_view(plan["processes"])
    names = ", ".join(f"{p['name']} (PID {p['pid']})" for p in procs) or "none"
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    req = svc.create_request(state, action_id=action_id, action_type="QUARANTINE_FILE", target_ref=tr,
                             effect_summary=f"Quarantine {plan['target_path']} (sha256 {sha}): stop processes started "
                                            f"from it [{names}], move it into the DACN quarantine folder and deny "
                                            "Execute. Reversible with restore until it is deleted for good (by the user, or "
                                            "automatically after the quarantine retention period); never executed.",
                             risk="HIGH", reason=reason or f"requested by {requester}")
    rec = {"kind": "QUARANTINE", "request": req, "action_digest": digest(svc.canonical_action(req)),
           "requester": requester, "requester_subject": "agent:investigation-v5.2" if requester == "AGENT" else
           (requester_subject or LocalOsAuthenticator().authenticate()[0]),
           "quarantine": {"case_id": state["case_id"], "case_revision": int(state["revision"]), "target_sha256": sha,
                          "target_path": plan["target_path"], "processes": procs},
           "state": "PENDING", "event": None, "results": [], "receipts": []}
    _save_new(config, rec)
    _journal(config, {"op": "request", "kind": "QUARANTINE", "request_id": req["request_id"], "requester": requester,
                      "case_id": case_id, "action_digest": rec["action_digest"]})
    return {"request_id": req["request_id"], "kind": "QUARANTINE", "confirm_code": rec["action_digest"][:8],
            "expires_at": req["expires_at"], "requester": requester, "target": plan["target_path"],
            "processes": procs, "effect_summary": req["effect_summary"]}


def _check_quarantine_bound(rec) -> None:
    req, q = rec["request"], rec["quarantine"]
    tr = req["target_ref"]
    if (q["case_id"] != req["case_id"] or q["case_revision"] != req["expected_revision"]
            or q["target_sha256"] != (tr.get("verified_digest") or {}).get("value")
            or os.path.normcase(os.path.realpath(q["target_path"])) != os.path.normcase(os.path.realpath(tr["observed"]["path"]))
            or req["action_type"] != "QUARANTINE_FILE"):
        raise MvpError("QUARANTINE_NOT_BOUND_TO_APPROVED_ACTION: stored fields differ from the D8-bound target")


def _live_receipt(req, event, *, action, status, original, dest, procs, restores=None) -> Dict[str, Any]:
    from response.prevention.receipt import ENGINE, validate_live_receipt
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    receipt = {"schema_version": LIVE_RECEIPT, "engine_version": ENGINE, "receipt_id": "RCP-" + uuid.uuid4().hex,
               "action_id": req["action_id"], "action": action, "case_id": req["case_id"], "target_ref": req["target_ref"],
               "target_sha256": req["target_ref"]["verified_digest"]["value"],
               "approved_at_revision": int(req["expected_revision"]), "approved_action": svc.canonical_action(req),
               "approval_event": event, "status": status, "original_path": str(original), "quarantine_path": str(dest),
               "processes_stopped": [{"pid": p["pid"], "name": p.get("name"), "create_time": p["create_time"],
                                      "result": p["result"]} for p in procs],
               "restores_receipt_id": restores, "recorded_at": _now()}
    return validate_live_receipt(receipt)


def _deliver_receipt(config, receipt) -> Dict[str, Any]:
    """D9: signed historical receipt into Node C (dedup by receipt_id/action_id under the case lock)."""
    from orchestrator.case_bridge import CaseBridge
    from orchestrator.trust import ResponseAuditSigner
    try:
        out = CaseBridge().commit_response_receipt(cm.case_path(config.cases_dir, receipt["case_id"]), receipt,
                                                   signer=ResponseAuditSigner(InMemoryKeyProvider()))
        return {"state": "IN_NODE_C", "revision": out.get("revision"), "duplicate": bool(out.get("duplicate"))}
    except Exception as exc:   # the OS effect already happened: never hide it behind an audit failure
        return {"state": "AUDIT_PENDING", "error": f"{type(exc).__name__}: {str(exc)[:200]}"}


def _intent_stopped(engine, action_id) -> List[Dict[str, Any]]:
    try:
        intent = json.loads((engine.qdir / f"{action_id}.intent.json").read_text(encoding="utf-8"))
        return [p for p in intent.get("stopped") or [] if isinstance(p, dict)]
    except (OSError, ValueError):
        return []


def _approve_quarantine(config, rec, *, confirm, authenticator, confirmer=None) -> Dict[str, Any]:
    from response.prevention.live import LiveError, QuarantineRequest
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    req, q = rec["request"], rec["quarantine"]
    rid = req["request_id"]
    if rec["state"] != "PENDING":
        raise MvpError(f"REQUEST_NOT_PENDING ({rec['state']}): approvals are single-use")
    if digest(svc.canonical_action(req)) != rec["action_digest"]:
        raise MvpError("ACTION_DIGEST_MISMATCH: stored request was altered")
    if not isinstance(confirm, str) or confirm.lower() != rec["action_digest"][:8]:
        raise MvpError("CONFIRM_CODE_MISMATCH")
    _check_quarantine_bound(rec)
    if any(j.get("op") == "approve+execute" and j.get("request_id") == rid for j in _read_journal(config)):
        raise MvpError("REQUEST_ALREADY_USED (journal): approvals are single-use")
    _native_ok(config, confirmer, "QUARANTINE_FILE", rec)
    event = svc.record_decision(req, "APPROVED", authenticator or LocalOsAuthenticator())
    with _case_op_lock(config, req["case_id"]):   # TASK 18A M1: the case cannot be deleted between check and APPROVED_USED
        state = cm.validate_case(cm.read_json(cm.case_path(config.cases_dir, req["case_id"])))
        try:   # D8 verification before any effect: decision, binding, digest, expiry, current revision
            svc.authorize_response(state, {"action": "QUARANTINE_FILE", "request_id": rid}, req, event, InMemoryKeyProvider())
        except TrustError as exc:
            rec["state"] = "REJECTED_BY_D8"
            _save(config, rec)
            _journal(config, {"op": "approve", "request_id": rid, "outcome": "REJECTED_BY_D8", "reason": str(exc)})
            raise MvpError(f"D8_REJECTED: {exc}") from exc
        approver = event["authenticated_subject"]
        same = approver == rec["requester_subject"]
        rec.update(state="APPROVED_USED", event=dict(event, same_subject_approval=same), approver=approver, mode="live")
        _save(config, rec)   # single use is durable BEFORE the effect
    engine = _live_engine(config)
    qreq = QuarantineRequest(req["action_id"], q["case_id"], q["target_path"], q["target_sha256"], approver)
    receipt = None
    try:
        out = engine.apply(qreq, expected_processes=q["processes"])
        status = out["verification"]["status"]
        result = {"status": status, "reason_code": "APPLIED", "quarantine_path": out["quarantine_path"],
                  "processes_stopped": out["processes_stopped"], "move": out["move"]}
        try:
            receipt = _live_receipt(req, event, action="QUARANTINE_FILE", status=status, original=q["target_path"],
                                    dest=out["quarantine_path"], procs=out["processes_stopped"])
        except ValueError as exc:   # the effect happened: report it, never lose it behind a receipt error
            result["receipt_error"] = str(exc)[:200]
    except LiveError as exc:
        result = {"status": "REFUSED", "reason_code": exc.code, "message": str(_live_error(exc))}
        intent = engine.qdir / f"{req['action_id']}.intent.json"
        if intent.exists():   # something may have happened (processes stopped, file moved): audit as manual check
            result["status"] = "MANUAL_CHECK_REQUIRED"
            try:   # where the bytes really are now (original / quarantine copy)
                v = engine.verify(req["action_id"])
                result.update(original_present=v.get("original_present"), quarantine_present=v.get("quarantine_present"))
            except LiveError:
                pass
            dest = engine.qdir / f"{req['action_id']}.quarantined"
            try:
                receipt = _live_receipt(req, event, action="QUARANTINE_FILE", status="MANUAL_CHECK_REQUIRED",
                                        original=q["target_path"], dest=dest,
                                        procs=[p for p in _intent_stopped(engine, req["action_id"])
                                               if p.get("result") in ("TERMINATED", "KILLED", "ALREADY_EXITED")])
            except ValueError as rexc:
                result["receipt_error"] = str(rexc)[:200]
    audit = _deliver_receipt(config, receipt) if receipt else {"state": "NO_EFFECT"}
    if receipt:
        rec["receipts"].append({"receipt": receipt, "audit": audit})
    rec["results"].append(result)
    if result["status"] != "QUARANTINED_VERIFIED":
        rec["state"] = "FAILED" if result["status"] == "REFUSED" else "MANUAL_CHECK_REQUIRED"
    _save(config, rec)
    _journal(config, {"op": "approve+execute", "kind": "QUARANTINE", "request_id": rid, "mode": "live",
                      "requester": rec["requester"], "approver": approver, "same_subject_approval": same,
                      "limitation": SAME_SUBJECT_LIMITATION if same else None, "status": result["status"],
                      "reason": result["reason_code"], "receipt_id": receipt and receipt["receipt_id"],
                      "audit": audit["state"]})
    return {"request_id": rid, "approver": approver, "same_subject_approval": same, "mode": "live",
            "result": result, "receipt_id": receipt and receipt["receipt_id"], "audit": audit}


def _restore_quarantine(config, rec, *, confirm, authenticator, confirmer=None) -> Dict[str, Any]:
    from response.prevention.live import LiveError
    req, q = rec["request"], rec["quarantine"]
    rid = req["request_id"]
    if rec["state"] != "APPROVED_USED" or not rec["results"] or rec["results"][-1]["status"] != "QUARANTINED_VERIFIED":
        raise MvpError(f"NOTHING_TO_RESTORE ({rec['state']})")
    if not isinstance(confirm, str) or confirm.lower() != rec["action_digest"][:8]:
        raise MvpError("CONFIRM_CODE_MISMATCH")
    _check_quarantine_bound(rec)
    _native_ok(config, confirmer, "RESTORE_FILE", rec)
    state = cm.validate_case(cm.read_json(cm.case_path(config.cases_dir, req["case_id"])))
    svc = ApprovalService(ttl_seconds=APPROVAL_TTL_S)
    rreq = svc.create_request(state, action_id="QACT-" + uuid.uuid4().hex, action_type="RESTORE_FILE",
                              target_ref=state["target_ref"],
                              effect_summary=f"Restore {q['target_path']} from quarantine (request {rid}); remove the "
                                             "Execute deny entry. Nothing is executed.",
                              risk="MEDIUM", reason=f"restore of {rid}")
    event = svc.record_decision(rreq, "APPROVED", authenticator or LocalOsAuthenticator())
    try:
        svc.authorize_response(state, {"action": "RESTORE_FILE", "request_id": rreq["request_id"]}, rreq, event,
                               InMemoryKeyProvider())
    except TrustError as exc:
        raise MvpError(f"D8_REJECTED: {exc}") from exc
    engine = _live_engine(config)
    try:
        out = engine.restore(req["action_id"], event["authenticated_subject"])
    except LiveError as exc:
        _journal(config, {"op": "restore", "request_id": rid, "by": event["authenticated_subject"],
                          "status": "REFUSED", "reason": exc.code})
        raise _live_error(exc) from exc
    status = out["verification"]["status"]
    prior = next((r["receipt"]["receipt_id"] for r in reversed(rec.get("receipts", []))
                  if r["receipt"]["action"] == "QUARANTINE_FILE"), None)
    receipt = None
    if prior:
        try:
            receipt = _live_receipt(rreq, event, action="RESTORE_FILE", status=status, original=q["target_path"],
                                    dest=engine.qdir / f"{req['action_id']}.quarantined", procs=[], restores=prior)
        except ValueError:
            receipt = None
    audit = _deliver_receipt(config, receipt) if receipt else {"state": "NO_QUARANTINE_RECEIPT"}
    if receipt:
        rec["receipts"].append({"receipt": receipt, "audit": audit})
    result = {"status": status, "reason_code": "RESTORED"}
    rec["results"].append(result)
    rec["state"] = "RESTORED" if status == "RESTORED_VERIFIED" else "MANUAL_CHECK_REQUIRED"
    _save(config, rec)
    _journal(config, {"op": "restore", "request_id": rid, "by": event["authenticated_subject"], "status": status,
                      "receipt_id": receipt and receipt["receipt_id"], "audit": audit["state"]})
    return {"request_id": rid, "by": event["authenticated_subject"], "result": result,
            "receipt_id": receipt and receipt["receipt_id"], "audit": audit}


# ------------------------------------------------------------------------------- permanent delete + retention (TASK 20)
RETENTION_VERSION = "quarantine-retention-v1"
RETENTION_DEFAULT_DAYS, RETENTION_MIN_DAYS, RETENTION_MAX_DAYS = 30, 1, 365
RETENTION_REQUESTER = "retention-policy"


def _quarantined(rec) -> bool:
    """Request whose file is in the vault and was verified there (the only state a delete / auto purge accepts)."""
    return (rec.get("kind") == "QUARANTINE" and rec.get("state") == "APPROVED_USED" and bool(rec.get("results"))
            and rec["results"][-1].get("status") == "QUARANTINED_VERIFIED")


def purge_quarantine(config, request_id: str, *, requester: str = "USER", by: Optional[str] = None) -> Dict[str, Any]:
    """TASK 20 "Xóa vĩnh viễn": delete the vault bytes and the key of a quarantined file. No D8 / native dialog:
    deleting the quarantined copy removes risk. The request record and the vault metadata stay as the receipt.
    requester: "USER" (dashboard / CLI; `by` = the OS account) or "retention-policy" (automatic purge)."""
    from response.prevention.live import LiveError
    if requester not in ("USER", RETENTION_REQUESTER):
        raise MvpError("REQUESTER_UNSUPPORTED")
    by = by or (RETENTION_REQUESTER if requester == RETENTION_REQUESTER else LocalOsAuthenticator().authenticate()[0])
    with _request_lock(config, request_id):   # a restore of this request holds it: REQUEST_BUSY, nothing deleted
        rec = _load(config, request_id)
        if rec.get("kind") != "QUARANTINE":
            raise MvpError("NOT_A_QUARANTINE_REQUEST")
        with _case_op_lock(config, rec["quarantine"]["case_id"]):
            rec = _load(config, request_id)   # re-read under both locks
            if not _quarantined(rec):
                raise MvpError(f"NOTHING_TO_DELETE ({rec['state']}): only a file verified in quarantine is deleted")
            _check_quarantine_bound(rec)
            req, q = rec["request"], rec["quarantine"]
            try:
                out = _live_engine(config).purge(req["action_id"], by)
            except LiveError as exc:
                _journal(config, {"op": "purge", "kind": "QUARANTINE", "request_id": request_id, "case_id": q["case_id"],
                                  "requester": requester, "by": by, "status": "REFUSED", "reason": exc.code})
                raise MvpError(f"{exc.code}: the quarantined file was not deleted") from exc
            meta = out["meta"]
            status = out["verification"]["status"]
            purged = {"sha256": meta["sha256"], "original_path": meta["original_path"],
                      "original_name": Path(meta["original_path"]).name, "quarantined_at": meta.get("quarantined_at"),
                      "deleted_at": meta["deleted_at"], "requester": requester, "by": by, "status": status}
            rec["results"].append({"status": status, "reason_code": "PURGED_BY_RETENTION" if requester ==
                                   RETENTION_REQUESTER else "PURGED_BY_USER", "deleted_at": meta["deleted_at"]})
            rec.update(state="PURGED" if status == "PURGED_VERIFIED" else "MANUAL_CHECK_REQUIRED", purged=purged)
            _save(config, rec)
            # Node C audit: not written. response-audit-live-v1 needs a D8 approval event, which a purge (manual or
            # by the retention policy) does not have; a new receipt contract would change Node C. Journal + vault
            # metadata are the receipt (TASK 20 decision, see evaluation/task20/REPORT.md).
            _journal(config, dict({"op": "purge", "kind": "QUARANTINE", "request_id": request_id,
                                   "case_id": q["case_id"]}, **purged))
            return {"request_id": request_id, "state": rec["state"], **purged}


def _retention_path(config) -> Path:
    return _dir(config) / "quarantine_retention.json"


def valid_retention_days(days) -> bool:
    return type(days) is int and RETENTION_MIN_DAYS <= days <= RETENTION_MAX_DAYS


def get_retention(config) -> Dict[str, Any]:
    """{"days": N, "default": bool}; a present but unreadable / out-of-range file raises (auto purge then skips:
    a corrupt setting must never shorten the retention the user chose)."""
    p = _retention_path(config)
    if not p.exists():
        return {"days": RETENTION_DEFAULT_DAYS, "default": True}
    try:
        obj = cm.read_json(p)
    except (OSError, ValueError) as exc:
        raise MvpError("RETENTION_CONFIG_UNREADABLE") from exc
    if not isinstance(obj, dict) or obj.get("version") != RETENTION_VERSION or not valid_retention_days(obj.get("days")):
        raise MvpError("RETENTION_CONFIG_UNREADABLE")
    return {"days": obj["days"], "default": False}


def set_retention(config, days, *, by: Optional[str] = None) -> Dict[str, Any]:
    if not valid_retention_days(days):
        raise MvpError(f"RETENTION_OUT_OF_RANGE: {RETENTION_MIN_DAYS}-{RETENTION_MAX_DAYS} days")
    cm.write_atomic(_retention_path(config), {"version": RETENTION_VERSION, "days": days, "updated_at": _now(),
                                               "updated_by": by or LocalOsAuthenticator().authenticate()[0]})
    _journal(config, {"op": "retention_set", "days": days})
    return {"days": days, "default": False}


def _quarantined_at(config, action_id) -> Optional[datetime]:
    """quarantined_at from the vault item metadata (never a file mtime). None when missing / unparsable / naive."""
    from response.prevention.live import ACTION_ID
    if not isinstance(action_id, str) or not ACTION_ID.fullmatch(action_id):
        return None
    try:
        meta = cm.read_json(Path(config.home) / "quarantine" / f"{action_id}.json")
        t = datetime.fromisoformat(meta["quarantined_at"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return t if t.tzinfo is not None else None


def purge_due(quarantined_at: Optional[datetime], days: int, now: datetime) -> str:
    """"DUE" | "KEEP" | "MISSING_TIMESTAMP" | "FUTURE_TIMESTAMP". Due when now - quarantined_at >= days."""
    if quarantined_at is None:
        return "MISSING_TIMESTAMP"
    if quarantined_at > now:
        return "FUTURE_TIMESTAMP"
    return "DUE" if now - quarantined_at >= timedelta(days=days) else "KEEP"


def purge_expired(config, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """TASK 20 auto purge: delete every verified-quarantined file older than the retention period. Runs at dashboard
    start and hourly while it runs (no background service). Each purge is journalled like a manual delete with
    requester "retention-policy". Items with a missing / future quarantined_at are skipped and reported."""
    from response.prevention.live import LiveError
    now = now or datetime.now(timezone.utc)
    try:
        days = get_retention(config)["days"]
    except MvpError as exc:
        return {"days": None, "purged": [], "skipped": [], "errors": [{"error": str(exc)}]}
    purged, skipped, errors = [], [], []
    for p in sorted(_dir(config, "requests").glob("APR-*.json")):
        try:
            rec = cm.read_json(p)
            if not _quarantined(rec):
                continue
            rid, aid = rec["request"]["request_id"], rec["request"]["action_id"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append({"request_id": p.stem, "error": f"{type(exc).__name__}"})
            continue
        engine = _live_engine(config)
        try:   # review M3: a purge a crash left half done (vault meta PURGING / PURGED) is completed whatever its age
            vstate = cm.read_json(engine.qdir / f"{aid}.json").get("state")
        except (OSError, ValueError, AttributeError):
            vstate = None
        if vstate not in ("PURGING", "PURGED"):
            due = purge_due(_quarantined_at(config, aid), days, now)
            if due == "KEEP":
                continue
            if due != "DUE":
                skipped.append({"request_id": rid, "reason": due})
                continue
        try:
            if vstate not in ("PURGING", "PURGED") and engine.verify(aid)["status"] != "QUARANTINED_VERIFIED":
                skipped.append({"request_id": rid, "reason": "NOT_VERIFIED"})
                continue
            purged.append(purge_quarantine(config, rid, requester=RETENTION_REQUESTER))
        except (MvpError, LiveError, OSError, ValueError) as exc:
            errors.append({"request_id": rid, "error": str(exc)[:200]})
    return {"days": days, "purged": purged, "skipped": skipped, "errors": errors}


# ----------------------------------------------------------------------------------------------- delete scans (TASK 18A)
DELETE_MAX_IDS = 500
_SCAN_RE = re.compile(r"SCAN-[0-9a-f]{16}")
_RUN_RE = re.compile(r"RUN-[0-9a-f]{32}")
_COL_RE = re.compile(r"COL-[0-9a-f]{32}")
_REPORT_RE = re.compile(r"(CASE-[0-9a-f]{32})-v5-[0-9a-f]{8}\.(json|md)")
_ACTIVE_JOB = ("QUEUED", "RUNNING", "STOPPING")
REASON_VI = {"QUARANTINE_ACTIVE": "Có yêu cầu cách ly đang chờ hoặc file đang trong kho cách ly. Hãy Khôi phục hoặc Xóa vĩnh viễn trước.",
             "JOB_RUNNING": "Đang có tác vụ quét hoặc AI chạy. Hãy chờ xong, hoặc dừng câu hỏi ở phần «Trợ lý AI» của file đó.",
             "CASE_LOCKED": "Hồ sơ đang được ghi.",
             "REQUESTS_UNREADABLE": "Không đọc được danh sách yêu cầu cách ly nên không xóa.",
             "LAB_BLOCK_ACTIVE": "File đang bị chặn trong môi trường lab. Hãy gỡ chặn trước.",
             "NOT_FOUND": "Không còn kết quả này."}


def _contained(parent: Path, name: str, pattern) -> Optional[Path]:
    """parent/name only if the id matches, nothing on the way is a link/junction and it resolves under parent."""
    if not isinstance(name, str) or not pattern.fullmatch(name):
        raise MvpError("BAD_ID")
    p = parent / name
    if not os.path.lexists(p):
        return None
    if p.is_symlink() or os.path.isjunction(p) or parent.is_symlink() or os.path.isjunction(parent):
        raise MvpError(f"LINK_REFUSED: {parent.name}/{name}")
    if p.resolve(strict=True).parent != parent.resolve(strict=True):
        raise MvpError(f"OUTSIDE_PARENT: {parent.name}/{name}")
    return p


def _remove(p: Optional[Path]) -> None:
    import shutil
    if p is None:
        return
    if p.is_dir():
        shutil.rmtree(p)   # 3.12: inner links/junctions are unlinked, never followed
    else:
        p.unlink()


def _home_dir(config, name: str) -> Path:
    home = Path(config.home).resolve(strict=True)
    d = home / name
    if os.path.lexists(d) and (d.is_symlink() or os.path.isjunction(d) or d.resolve().parent != home):
        raise MvpError(f"LINK_REFUSED: {name}")
    return d


def _case_refs(state) -> tuple:
    runs, cols = set(), set(c for c in state.get("collection_ids") or [] if isinstance(c, str) and _COL_RE.fullmatch(c))
    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k == "tool_run_id" and isinstance(v, str) and _RUN_RE.fullmatch(v):
                    runs.add(v)
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
    walk(state.get("tool_runs")); walk(state.get("evidence")); walk(state.get("action_history"))
    return runs, cols


_QUARANTINE_HOLDS = ("APPROVED_USED", "MANUAL_CHECK_REQUIRED")   # never PURGED / RESTORED / FAILED / EXPIRED


def _quarantine_busy_cases(config) -> set:
    """Cases whose quarantine/prevention request is live, applied (file in the vault) or uncertain. Unreadable -> raise.
    TASK 20: PURGED (vault bytes and key deleted) and RESTORED no longer hold the case."""
    busy = set()
    for p in sorted(_dir(config, "requests").glob("APR-*.json")):
        r = cm.read_json(p)
        sub = r.get("quarantine") or r.get("block") or {}
        state, exp = r["state"], datetime.fromisoformat(r["request"]["expires_at"])
        if (state == "PENDING" and exp > datetime.now(timezone.utc)) or state in _QUARANTINE_HOLDS:
            busy.add(sub["case_id"])
    return busy


def _lab_block_active(config, cid) -> bool:
    """Review M2: a LAB_REAL block needs its case for rollback. Read-only snapshot; unreadable -> treated as active."""
    if not (Path(config.home) / "lab-control" / "control.sqlite3").is_file():
        return False
    try:
        from dacn.commands import lab_snapshot
        return any(a.get("active_block") for a in lab_snapshot(config, cid).get("actions", []))
    except Exception:
        return True


def _job_rows(config):
    from dacn.work_lock import WorkStore
    store = WorkStore(config.home)
    with store.read() as db:
        try:
            return [(row["id"], row["state"], json.loads(row["payload"])) for row in
                    db.execute("SELECT id, state, payload FROM user_jobs").fetchall()]
        except Exception as exc:
            if "no such table" in str(exc):
                return []
            raise


def clear_finished_jobs(config, case_ids: Optional[set] = None) -> int:
    """Remove finished user jobs (all, or AI jobs of the given cases). Active jobs are never touched."""
    from dacn.user_jobs import TERMINAL
    from dacn.work_lock import WorkStore
    rows = _job_rows(config)
    ids = [jid for jid, st, pl in rows if st in TERMINAL and
           (case_ids is None or pl.get("case_id") in case_ids)]
    if ids:
        with WorkStore(config.home).tx() as db:
            for jid in ids:
                db.execute("DELETE FROM user_jobs WHERE id=? AND state IN (%s)" % ",".join("?" * len(TERMINAL)),
                           (jid, *sorted(TERMINAL)))
    return len(ids)


def _delete_case_data(config, cid, cases_dir, cols_dir, arts_dir, reports_dir) -> None:
    case_dir = _contained(cases_dir, cid, cm.CASE_RE)
    runs, cols = set(), set()
    if case_dir is not None and (case_dir / "case_state.json").exists():
        state = cm.read_json(case_dir / "case_state.json")
        if state.get("case_id") != cid:
            raise MvpError("CASE_ID_MISMATCH")
        runs, cols = _case_refs(state)
        sha = (((state.get("target_ref") or {}).get("verified_digest")) or {}).get("value")
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{64}", sha):   # TASK 28: what the research chat remembered about this file
            _remove(_contained(_home_dir(config, "file_chat") / "code_failed", sha + ".json", re.compile(r"[0-9a-f]{64}\.json")))
    _remove(_contained(_home_dir(config, "file_chat") / "cases", cid, cm.CASE_RE))   # TASK 28: its conversation and log
    if arts_dir.is_dir():
        for d in arts_dir.iterdir():
            if _RUN_RE.fullmatch(d.name) and d.name not in runs and (d / "execution_receipt.json").is_file():
                try:
                    if json.loads((d / "execution_receipt.json").read_text(encoding="utf-8")).get("case_id") == cid:
                        runs.add(d.name)
                except (OSError, ValueError):
                    pass
    for run in sorted(runs):
        d = _contained(arts_dir, run, _RUN_RE)
        if d is not None and (d / "execution_receipt.json").is_file():
            try:
                owner = json.loads((d / "execution_receipt.json").read_text(encoding="utf-8")).get("case_id")
            except (OSError, ValueError):
                owner = cid
            if owner != cid:
                continue   # not certainly this case's run
        _remove(d)
    for col in sorted(cols):
        _remove(_contained(cols_dir, col, _COL_RE))
    if reports_dir.is_dir():
        for f in reports_dir.iterdir():
            m = _REPORT_RE.fullmatch(f.name)
            if m and m.group(1) == cid:
                _remove(_contained(reports_dir, f.name, _REPORT_RE))
    _remove(case_dir)
    _remove(_contained(_home_dir(config, "file_chat") / "cases", cid, cm.CASE_RE))   # once more, for what a question that just ended wrote meanwhile


def delete_scans(config, scan_ids: Optional[List[str]] = None, *, all: bool = False, busy_cases=()) -> Dict[str, Any]:
    """TASK 18A: permanently delete scan results and the runtime data that belongs only to them.

    The research chat of a case (TASK 28) goes with it.
    Keeps the append-only journal/run ledger, per-case D0 audit ledgers, quarantine vault and requests.
    Refuses (fail-closed, per item) live/applied quarantine, running jobs and locked cases."""
    scans_dir = _dir(config, "scans")
    if all:
        if scan_ids:
            raise MvpError("BAD_ID")
        scan_ids = sorted(p.stem for p in scans_dir.glob("SCAN-*.json") if _SCAN_RE.fullmatch(p.stem))
    if not isinstance(scan_ids, list) or not scan_ids or (not all and len(scan_ids) > DELETE_MAX_IDS):
        raise MvpError("BAD_ID")
    for s in scan_ids:
        if not isinstance(s, str) or not _SCAN_RE.fullmatch(s):
            raise MvpError("BAD_ID")
    scan_ids = list(dict.fromkeys(scan_ids))

    records = {}
    for p in scans_dir.glob("SCAN-*.json"):
        try:
            records[p.stem] = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            records[p.stem] = {}
    try:
        quarantined = _quarantine_busy_cases(config)
    except (OSError, ValueError, KeyError, TypeError):
        quarantined = None
    rows = _job_rows(config)
    scan_running = any(st in _ACTIVE_JOB and pl.get("schema_version") == "user-scan-command-v1" for _, st, pl in rows)
    ai_cases = {pl.get("case_id") for _, st, pl in rows if st in _ACTIVE_JOB} | set(busy_cases)

    deleted, skipped, errors = [], [], []
    def refuse(sid, code):
        skipped.append({"scan_id": sid, "reason": code, "reason_text": REASON_VI[code]})
    todo = []
    for sid in scan_ids:
        if sid not in records:
            refuse(sid, "NOT_FOUND"); continue
        cid = records[sid].get("case_id")
        cid = cid if isinstance(cid, str) and cm.CASE_RE.fullmatch(cid) else None
        if quarantined is None:
            refuse(sid, "REQUESTS_UNREADABLE")
        elif scan_running or (cid and cid in ai_cases):
            refuse(sid, "JOB_RUNNING")
        elif cid and cid in quarantined:
            refuse(sid, "QUARANTINE_ACTIVE")
        elif cid and os.path.lexists(config.cases_dir / cid / "case_state.json.lock"):
            refuse(sid, "CASE_LOCKED")
        else:
            todo.append((sid, cid))

    removed_cases = []
    cases_dir, cols_dir, arts_dir, reports_dir = (_home_dir(config, n) for n in ("cases", "collections", "artifacts", "reports"))
    cache_dir = _dir(config, "scan_cache")
    gone = {sid for sid, _ in todo}
    cases = sorted({cid for _, cid in todo if cid})
    blocked = {}   # case -> reason found on the re-check under the case lock
    for cid in cases:
        try:
            with _case_op_lock(config, cid):
                # Re-check under the lock (review M1): a request / job / scan may have appeared since the snapshot.
                try:
                    if cid in _quarantine_busy_cases(config):
                        blocked[cid] = "QUARANTINE_ACTIVE"; continue
                except (OSError, ValueError, KeyError, TypeError):
                    blocked[cid] = "REQUESTS_UNREADABLE"; continue
                if _lab_block_active(config, cid):
                    blocked[cid] = "LAB_BLOCK_ACTIVE"; continue
                rows = _job_rows(config)
                if any(st in _ACTIVE_JOB and (pl.get("case_id") == cid or pl.get("schema_version") == "user-scan-command-v1")
                       for _, st, pl in rows) or cid in set(busy_cases):
                    blocked[cid] = "JOB_RUNNING"; continue
                if os.path.lexists(config.cases_dir / cid / "case_state.json.lock"):
                    blocked[cid] = "CASE_LOCKED"; continue
                def referenced():
                    for p in scans_dir.glob("SCAN-*.json"):
                        if p.stem in gone:
                            continue
                        try:
                            if json.loads(p.read_text(encoding="utf-8")).get("case_id") == cid:
                                return True
                        except (OSError, ValueError):
                            return True   # unreadable record: cannot prove it does not point here
                    return False
                if referenced():
                    continue   # shared case: only the SCAN records go
                # Drop cache entries, so no new cache hit can point a fresh SCAN here; then look once more.
                for f in cache_dir.glob("*.json"):
                    try:
                        entry = json.loads(f.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if (entry.get("record") or {}).get("case_id") == cid:
                        _remove(_contained(cache_dir, f.name, re.compile(r"[0-9a-f]{64}\.json")))
                if referenced():
                    continue
                _delete_case_data(config, cid, cases_dir, cols_dir, arts_dir, reports_dir)
                removed_cases.append(cid)
        except (OSError, MvpError, ValueError) as exc:
            errors.append({"case_id": cid, "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
    failed_cases = {e["case_id"] for e in errors if "case_id" in e}
    # SCAN records last (review L1): a failure above never leaves case data without its record.
    for sid, cid in todo:
        if cid in blocked:
            refuse(sid, blocked[cid]); continue
        if cid in failed_cases:
            continue
        try:
            _remove(_contained(scans_dir, sid + ".json", re.compile(r"SCAN-[0-9a-f]{16}\.json")))
            deleted.append(sid)
        except (OSError, MvpError) as exc:
            errors.append({"scan_id": sid, "error": f"{type(exc).__name__}: {str(exc)[:200]}"})
    jobs_removed = clear_finished_jobs(config, set(removed_cases)) if removed_cases else 0
    if all and not errors:
        jobs_removed += clear_finished_jobs(config)
    _journal(config, {"op": "SCANS_DELETED", "count": len(deleted), "scan_ids": deleted, "cases": removed_cases,
                      "skipped": [{"scan_id": s["scan_id"], "reason": s["reason"]} for s in skipped],
                      "errors": len(errors)})
    return {"deleted": deleted, "skipped": skipped, "errors": errors, "cases_removed": removed_cases,
            "jobs_removed": jobs_removed}
