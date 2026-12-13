"""Unified CLI: ``python -m dacn <intake|inspect|smoke> ...``.

Calls the real Node B/C/D APIs via :mod:`dacn.application`. Errors are reported
as clean messages with non-zero exit codes, never raw stack traces. The ``smoke``
command exposes NO way to pass an adapter command, executable path or policy.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from dataclasses import replace
from typing import Any, Dict

from .config import AppConfig
from . import application as app

# TASK 10 contract freeze: product contracts = v5 (investigation-v5.2: scan/watch/investigate) and v4.3 (Q&A).
# Older modes stay runnable (no code deleted) but are opt-in and warn on stderr.
PRODUCT_AGENT_MODES = ("v5", "v4.3")
LEGACY_AGENT_MODES = ("v1", "multistep", "multistep-repair")


def _print(result: Dict[str, Any]) -> None:
    text = json.dumps(result, ensure_ascii=False, indent=2)
    try:
        print(text)
    except UnicodeEncodeError:  # legacy Windows console code page (e.g. cp1252): keep output, escape non-ASCII
        print(json.dumps(result, ensure_ascii=True, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dacn", description="DACN unified application CLI")
    parser.add_argument("--home", default=None,
                        help="Application storage root (default: $DACN_HOME or ./dacn_data). "
                             "Place before the subcommand.")
    parser.add_argument("--detector", choices=("ember2024", "ember2018"), default=None,
                        help="Static detector (TASK 16). Default: $DACN_DETECTOR or ember2024. "
                             "Place before the subcommand.")
    sub = parser.add_subparsers(dest="command", required=True)

    pi = sub.add_parser("intake", help="Collect context (Node B) and persist a case (Node C)")
    target = pi.add_mutually_exclusive_group(required=True)
    target.add_argument("--file", help="Path to a file target (read-only; never executed)")
    target.add_argument("--pid", type=int, help="PID of a running process target")
    pi.add_argument("--case-id", default=None,
                    help="Append this collection to an existing case instead of creating one")
    pi.add_argument("--include-backing-file", action="store_true",
                    help="For --pid: also collect the executable backing file")
    pi.add_argument("--hash-timeout", type=float, default=None,
                    help="Best-effort SHA-256 time budget in seconds")
    pi.add_argument("--progress", action="store_true", help="Hash progress on stderr")

    ps = sub.add_parser("inspect", help="Read a persisted CaseState (Node C)")
    ps.add_argument("--case-id", required=True, help="Case id, e.g. CASE-<32 hex>")

    sub.add_parser("smoke", help="Initialize and exercise D1-D9 with a benign mock analyzer (Windows)")

    pv = sub.add_parser("investigate",
                        help="Real EMBER/LightGBM prediction + Qwen assessment + report (Windows)")
    pvt = pv.add_mutually_exclusive_group(required=True)
    pvt.add_argument("--file", help="Path to a PE file to investigate (read-only; never executed)")
    pvt.add_argument("--case-id", help="Investigate an existing case id instead of a new file")
    pv.add_argument("--max-iters", type=int, default=None, help="Max investigation iterations")
    pv.add_argument("--worker-ticket", default=None, help=argparse.SUPPRESS)
    pv.add_argument("--think", action="store_true", help="Enable Qwen thinking mode")
    pv.add_argument("--no-agent", action="store_true",
                    help="Run detector + report only, skip the SLM assessment")
    pv.add_argument("--agent-mode", choices=("v1", "multistep", "multistep-repair", "v4.3", "v5"), default="v5",
                    help="Default v5 (investigation-v5.2 product contract, TASK 10). "
                         "v1/multistep/multistep-repair = LEGACY opt-in (stderr warning); "
                         "v4.3 = imports query + PE structure facts + two-step final (TASK 09A); "
                         "v5 = evidence-first: 09B tools + per-group k-vote judgments + action-policy-v1 (TASK 09C)")

    # TASK 09D MVP (scan -> Agent v5.2 -> D8 approval -> prevention MOCK/dry-run). Never executes targets.
    sc = sub.add_parser("scan", help="Scan PE file(s) with Node B + Agent v5.2; --dir ranks results (read-only)")
    sct = sc.add_mutually_exclusive_group(required=True)
    sct.add_argument("--file", help="PE file to scan (never executed)")
    sct.add_argument("--dir", help="Folder: scan every .exe/.dll (non-recursive) and print a ranked summary")
    sc.add_argument("--lab-root", default=None, help="Lab root for prevention requests (default <home>/mvp-lab)")
    sc.add_argument("--max-files", type=int, default=50)
    sc.add_argument("--use-cache", action="store_true",
                    help="Reuse a prior COMPLETED result keyed by SHA-256 + path + MOTW + models + rules + contract "
                         "(scan-cache-v1; hits are labelled cache_hit). Keep off for evaluation runs")
    sc.add_argument("--fast", action="store_true",
                    help="Stop after Node B + LightGBM + T0 tools (triage-policy-v1.1); the Agent is NOT called and can be "
                         "run later with investigate --case-id. No block request is created. Not with --use-cache")
    w = sub.add_parser("watch", help="Watch a folder; new PE files go to Node B + Agent v5.2")
    w.add_argument("--dir", required=True)
    w.add_argument("--lab-root", default=None)
    w.add_argument("--fast", action="store_true",
                   help="Stop after Node B + LightGBM + T0 tools (triage-policy-v1.1); the Agent is NOT called and can be "
                         "run later with investigate --case-id. No block request is created")
    w.add_argument("--duration", type=float, default=120.0, help="Seconds to watch (bounded)")
    w.add_argument("--drain-timeout", type=float, default=5.0,
                   help="On stop, seconds to wait for accepted jobs (default: 5; maximum: 30); "
                        "files left are reported as pending_at_stop")
    db = sub.add_parser("dashboard", help="Local web dashboard on 127.0.0.1 (read-only; can only ask for an investigation)")
    db.add_argument("--port", type=int, default=8765, help="Loopback port (default 8765; 0 = any free port)")
    db.add_argument("--launcher-handshake", action="store_true", help=argparse.SUPPRESS)
    db.add_argument("--demo-replay", action="store_true",
                    help="Also show one illustrative alert case replayed read-only from a frozen TASK 08 trace")
    pr = sub.add_parser("prevention", help="Block / quarantine requests: list / request / quarantine / approve / rollback")
    prs = pr.add_subparsers(dest="pcmd", required=True)
    prs.add_parser("list")
    rq = prs.add_parser("request", help="USER-initiated block request for a scanned case (D8 approval still required)")
    rq.add_argument("--case", required=True)
    rq.add_argument("--lab-root", default=None)
    rq.add_argument("--reason", default=None)
    qr = prs.add_parser("quarantine", help="TASK 15C: request a LIVE quarantine of a scanned file (stops its processes, "
                                           "moves it, denies Execute). D8 approval with --mode live is still required")
    qr.add_argument("--case", required=True)
    qr.add_argument("--reason", default=None)
    ap = prs.add_parser("approve", help="Approve as the authenticated local OS account (D8); one-time; needs --confirm")
    ap.add_argument("--request", required=True)
    ap.add_argument("--confirm", required=True, help="First 8 hex chars of the action digest shown by list/request")
    ap.add_argument("--mode", choices=("mock", "dry-run", "live"), default="mock",
                    help="block requests: mock = simulated rule (no Windows change), dry-run = plan only (live block = DISABLED); "
                         "quarantine requests: live only (real Windows change)")
    rb = prs.add_parser("rollback", help="Undo a MOCK block, or restore a quarantined file (needs --confirm)")
    rb.add_argument("--request", required=True)
    rb.add_argument("--confirm", required=True)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.detector:   # trusted operator choice; child workers (dashboard jobs) inherit it through the environment
        os.environ["DACN_DETECTOR"] = args.detector
    if args.command not in ("scan", "investigate"):
        return _main(argv)
    from dacn.work_lock import WorkStore
    import uuid
    config, owner = AppConfig.from_home(args.home), "CLI-" + uuid.uuid4().hex
    store = WorkStore(config.home)
    delegated = getattr(args, "worker_ticket", None)
    if delegated:
        if not store.redeem_ticket(delegated, args.case_id):
            print("dacn: invalid or replayed worker delegation", file=sys.stderr)
            return 8
        return _main(argv)   # parent retains/releases the heavy claim
    if not store.claim(owner):
        print("dacn: another scan/investigation is running; try again when it finishes", file=sys.stderr)
        return 8
    try:
        return _main(argv)
    finally:
        store.release(owner)


def _main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan" and args.fast and args.use_cache:
        parser.error("--fast cannot be combined with --use-cache (the scan cache holds v5.2 results only)")
    config = AppConfig.from_home(args.home)

    try:
        if args.command == "intake":
            if args.pid is not None and args.pid <= 0:
                parser.error("--pid must be positive")
            if args.hash_timeout is not None and not (0 < args.hash_timeout < float("inf")):
                parser.error("--hash-timeout must be a finite positive number")
            if args.include_backing_file and args.pid is None:
                parser.error("--include-backing-file only applies to --pid")
            if args.file is not None:
                result = app.intake_file(args.file, config, case_id=args.case_id,
                                         hash_timeout=args.hash_timeout, progress=args.progress)
            else:
                result = app.intake_pid(args.pid, config, case_id=args.case_id,
                                        include_backing_file=args.include_backing_file,
                                        hash_timeout=args.hash_timeout, progress=args.progress)
            _print(result)
            # A failed collection (e.g. missing file) still persists a case; signal via status.
            return 0 if result.get("collection_status") != "FAILED" else 2

        if args.command == "inspect":
            _print(app.inspect_case(args.case_id, config))
            return 0

        if args.command == "smoke":
            result = app.smoke(config)
            _print(result)
            if not result.get("supported", False):
                return 3  # unsupported platform - explicit, not a fake pass
            return 0 if result.get("outcome") in ("SUCCESS", "PARTIAL") else 4

        if args.command == "investigate":
            acfg = _validated_env_agent_config()
            if args.max_iters is not None:
                acfg = replace(acfg, max_iterations=args.max_iters)
            if args.think:
                acfg = replace(acfg, think=True)
            if args.agent_mode in LEGACY_AGENT_MODES and not args.no_agent:
                print(f"dacn warning: --agent-mode {args.agent_mode} is LEGACY (kept for reproducing old runs); "
                      f"product contracts are v5 (investigation-v5.2, scan/watch) and v4.3 (Q&A). "
                      f"See docs/CONTRACTS.md.", file=sys.stderr)
            if args.agent_mode == "v5" and not args.no_agent:
                from investigation_v4 import application as v43, application_v5 as v5
                result = v5.investigate(config, file=args.file, case_id=args.case_id,
                                        agent_config_=v43.agent_config(acfg, args.max_iters))
            elif args.agent_mode == "v4.3" and not args.no_agent:
                from investigation_v4 import application as v43
                result = v43.investigate(config, file=args.file, case_id=args.case_id,
                                         agent_config_=v43.agent_config(acfg, args.max_iters))
            elif args.agent_mode in {"multistep", "multistep-repair"} and not args.no_agent:
                from investigation_v3.application import investigate
                repaired = args.agent_mode == "multistep-repair"
                acfg = replace(acfg, max_iterations=args.max_iters or (5 if repaired else 3), max_context_chars=24000)
                result = investigate(config, file=args.file, case_id=args.case_id, agent_config=acfg, **({"repair": True} if repaired else {}))
            else:
                result = app.investigate_real(config, file=args.file, case_id=args.case_id,
                                              agent_config=acfg, run_agent=not args.no_agent)
            # Avoid dumping the full nested report object twice; print a summary + paths.
            summary = {k: v for k, v in result.items() if k != "report"}
            _print(summary)
            if not result.get("supported", False):
                return 3
            return 0 if result.get("overall_status") == "COMPLETED" else 4

        if args.command == "dashboard":
            if not 0 <= args.port <= 65535:
                parser.error("--port must be 0..65535")
            from .web.server import serve   # optional layer: the rest of the CLI never imports it
            return serve(config, args.port, demo_replay=args.demo_replay, launcher_handshake=args.launcher_handshake)

        if args.command in ("scan", "watch", "prevention"):
            return _mvp(args, config)

    except app.ApplicationError as exc:
        print(f"dacn error: {exc}", file=sys.stderr)
        return 5
    parser.error("no command")  # unreachable (required=True)
    return 1


def _validated_env_agent_config():
    from urllib.parse import urlsplit
    from agent.config import AgentConfig
    try:
        cfg = AgentConfig.from_env()
        port = urlsplit(cfg.ollama_host).port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Invalid Ollama port")
        return cfg
    except ValueError as exc:
        raise app.ApplicationError(f"Invalid agent configuration: {exc}") from exc


def _mvp(args, config) -> int:
    return _mvp_command(args, config)


def _mvp_command(args, config) -> int:
    from dacn import mvp
    from dacn.commands import scan_one, scan_folder
    try:
        if args.command == "scan":
            if not args.fast:
                from investigation_v4 import application as v43
                env_cfg = _validated_env_agent_config()
                actual_cfg = v43.agent_config()
                if (env_cfg.model, env_cfg.ollama_host, env_cfg.think) != (actual_cfg.model, actual_cfg.ollama_host, actual_cfg.think):
                    print(
                        f"dacn warning: `scan` uses pinned v5.2 defaults (model={actual_cfg.model}, "
                        f"host={actual_cfg.ollama_host}, think={actual_cfg.think}); environment override "
                        f"(model={env_cfg.model}, host={env_cfg.ollama_host}, think={env_cfg.think}) is ignored by `scan` "
                        f"(use `investigate` for env config).",
                        file=sys.stderr,
                    )
            if args.file and args.fast:
                rec = scan_one(config, args.file, fast=True, lab_root=args.lab_root)
                _print(rec)
                return 0 if rec["overall_status"] == "COMPLETED" else 4
            if args.file:
                _print(scan_one(config, args.file, lab_root=args.lab_root, use_cache=args.use_cache))
                return 0
            res = scan_folder(config, args.dir, lab_root=args.lab_root, max_files=args.max_files,
                               use_cache=args.use_cache, fast=args.fast)
            print(f"Ranked triage of {res['n_files']} file(s) in {res['folder']} (trusted action, then model risk):")
            print(f"{'#':>2}  {'effective':<26} {'risk':<6} {'detector':<9} {'agent proposed':<26} file")
            for i, r in enumerate(res["ranked"], 1):
                print(f"{i:>2}  {str(r.get('effective_action')):<26} {str(r.get('risk_assessment')):<6} "
                      f"{str(r.get('detector_verdict')):<9} {str(r.get('agent_proposed_action')):<26} {Path(r['path']).name}")
            _print({"ranked": res["ranked"], "counts": res["counts"]})
            return 0
        if args.command == "watch":
            import time as _t
            import math
            from dacn.user_jobs import UserJobs
            from dacn.watch import WatchManager
            if not math.isfinite(args.duration) or not 0<args.duration<=86400 or not math.isfinite(args.drain_timeout) or not 0<=args.drain_timeout<=30:
                raise ValueError("watch duration must be 0..86400 seconds; drain timeout 0..30")
            jobs=UserJobs(config,picker=lambda _:str(Path(args.dir).absolute()))
            watches=WatchManager(jobs,lab_root=args.lab_root)
            chosen=jobs.pick("FOLDER")["selection"]["selection_id"]
            watching=watches.start(chosen,"FAST" if args.fast else "FULL","cli-watch-"+__import__('uuid').uuid4().hex)
            if watching["state"]=="FAILED":
                _print(watching);jobs.shutdown();return 1
            print(f"watching {args.dir} for {args.duration:.0f} s (Ctrl+C to stop)", flush=True)
            try:
                end = _t.monotonic() + args.duration
                while _t.monotonic() < end:
                    _t.sleep(0.2)
            except KeyboardInterrupt:
                pass
            finally:
                watches.stop(watching["watch_id"])
                deadline=_t.monotonic()+args.drain_timeout
                while watches.get(watching["watch_id"])["pending_jobs"] and _t.monotonic()<deadline:_t.sleep(.1)
                _print(watches.get(watching["watch_id"]))
                jobs.shutdown()
            return 0
        if args.pcmd == "list":
            _print({"requests": mvp.list_requests(config)})
        elif args.pcmd == "request":
            _print(mvp.request_block(config, args.case, requester="USER", lab_root=args.lab_root, reason=args.reason))
        elif args.pcmd == "quarantine":
            _print(mvp.request_quarantine(config, args.case, requester="USER", reason=args.reason))
        elif args.pcmd == "approve":
            _print(mvp.approve(config, args.request, confirm=args.confirm, mode=args.mode))
        else:
            _print(mvp.rollback(config, args.request, confirm=args.confirm))
        return 0
    except mvp.MvpError as exc:
        print(f"dacn prevention error: {exc}", file=sys.stderr)
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
