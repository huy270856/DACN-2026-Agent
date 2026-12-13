"""Planner interface + local local Qwen (Ollama) and deterministic Mock planners.

The planner returns the model's RAW text; the Controller parses/validates it.
The planner never executes anything and talks only to the local Ollama loopback
endpoint. On any model/transport error it raises PlannerError and NEVER silently
falls back to a different model.
"""
from __future__ import annotations

import json
import math
import time
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Protocol

from .config import AgentConfig
from .schema import OLLAMA_FORMAT_SCHEMA


class PlannerError(Exception):
    """Model/transport failure. Treated as an error, never as a benign result.

    `payload` (TASK 07B, additive): when a response body WAS received but is unusable (empty
    content), the raw model fields are attached for provenance. `str(exc)` and the type are
    unchanged; `payload` is None for transport failures.
    """
    payload = None

    def __init__(self, *args, payload=None):
        super().__init__(*args)
        self.payload = payload


class Planner(Protocol):
    def decide(self, context: Mapping[str, Any]) -> "PlanResult": ...


class PlanResult:
    def __init__(self, raw: str, latency_s: float, meta: Optional[Dict[str, Any]] = None):
        self.raw = raw
        self.latency_s = latency_s
        self.meta = meta or {}


@dataclass(frozen=True)
class DecodingOptions:
    """Additive, opt-in Ollama decoding knobs (TASK 07A, D3).

    The defaults reproduce the frozen request body byte-for-byte (num_ctx 8192,
    seed 42, no top_p/top_k/presence_penalty keys). Optional sampling keys are sent
    ONLY when not None. Kept in planner.py (not AgentConfig) because agent/config.py
    is pinned by the 06A frozen-baseline guard (evaluation/task06a/tests/test_controls.py).
    """
    num_ctx: int = 8192
    seed: int = 42
    top_p: Optional[float] = None
    top_k: Optional[int] = None
    presence_penalty: Optional[float] = None

    def __post_init__(self):
        def is_int(v):
            return isinstance(v, int) and not isinstance(v, bool)

        def is_num(v):
            return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)

        if not is_int(self.num_ctx) or not 2048 <= self.num_ctx <= 65536:
            raise ValueError("Invalid decoding option: num_ctx")
        if not is_int(self.seed) or not 0 <= self.seed < 2 ** 31:
            raise ValueError("Invalid decoding option: seed")
        if self.top_p is not None and (not is_num(self.top_p) or not 0 < self.top_p <= 1):
            raise ValueError("Invalid decoding option: top_p")
        if self.top_k is not None and (not is_int(self.top_k) or not 1 <= self.top_k <= 1000):
            raise ValueError("Invalid decoding option: top_k")
        if self.presence_penalty is not None and (not is_num(self.presence_penalty)
                                                  or not -2 <= self.presence_penalty <= 2):
            raise ValueError("Invalid decoding option: presence_penalty")

    def options(self, temperature: float, num_predict: int) -> Dict[str, Any]:
        out: Dict[str, Any] = {"temperature": temperature, "seed": self.seed,
                               "num_predict": num_predict, "num_ctx": self.num_ctx}
        for key in ("top_p", "top_k", "presence_penalty"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        return out


DEFAULT_DECODING = DecodingOptions()


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    """No Ollama request may forward evidence to a redirected endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Refuse before urllib can construct a request to the redirect target.
        raise PlannerError("Ollama redirects are forbidden")


def local_ollama_json(host: str, endpoint: str, *, data=None, timeout: float = 2.0,
                      max_bytes: Optional[int] = None):
    """Proxy-free, redirect-free local transport shared by inference and cache metadata.

    Validate the actual URL at every send, not only when a config was constructed.
    Endpoint names are trusted constants; callers cannot use this as a URL proxy.
    """
    try:
        from types import SimpleNamespace
        local = AgentConfig.is_local_loopback(SimpleNamespace(ollama_host=host))
        port = urlsplit(host).port
        local = local and (port is None or 1 <= port <= 65535)
    except (ValueError, TypeError, AttributeError):
        local = False
    if not local:
        raise PlannerError("Ollama host must be a local loopback address")
    if endpoint not in ("/api/chat", "/api/tags", "/api/version", "/api/show"):
        raise PlannerError("Ollama endpoint is not allowlisted")
    req = urllib.request.Request(host.rstrip("/") + endpoint,
                                 data=None if data is None else json.dumps(data).encode("utf-8"),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), _RejectRedirects()).open(
            req, timeout=timeout) as resp:
        raw = resp.read() if max_bytes is None else resp.read(max_bytes + 1)
        if max_bytes is not None and len(raw) > max_bytes:
            raise PlannerError("Ollama metadata exceeds its output budget")
        return json.loads(raw.decode("utf-8"))


class OllamaPlanner:
    """Local local Qwen via Ollama /api/chat with JSON-schema-constrained output."""

    def __init__(self, cfg: AgentConfig, decoding: Optional[DecodingOptions] = None):
        if not cfg.is_local_loopback():
            raise PlannerError("Ollama host must be a local loopback address")
        if decoding is not None and not isinstance(decoding, DecodingOptions):
            raise PlannerError("decoding must be a DecodingOptions instance")
        self._cfg = cfg
        self._decoding = decoding or DEFAULT_DECODING

    def decide(self, context: Mapping[str, Any]) -> PlanResult:
        # Request body stays compatible; all entry points enforce the same transport boundary.
        return self._decide(context, OLLAMA_FORMAT_SCHEMA)

    def decide_with_schema(self, context: Mapping[str, Any], format_schema: Mapping[str, Any]) -> PlanResult:
        """Explicit schema transport for v2; fail closed before any HTTP object/IO.

        Check the actual config again at the send boundary, including configs
        constructed without __post_init__ or mutated after planner construction.
        Use the trusted implementation, not a caller-supplied validator override.
        """
        try:
            local = AgentConfig.is_local_loopback(self._cfg)
        except (ValueError, TypeError, AttributeError):
            local = False
        if not local:
            raise PlannerError("Ollama host must be a local loopback address")
        return self._decide(context, format_schema)

    def _decide(self, context: Mapping[str, Any], format_schema: Mapping[str, Any]) -> PlanResult:
        cfg = self._cfg
        body = {
            "model": cfg.model,
            "messages": [
                {"role": "system", "content": context["system"] + "\nRequired output contract: " + json.dumps(format_schema)},
                {"role": "user", "content": context["user"]},
            ],
            "stream": False,
            "think": cfg.think,
            "format": format_schema,   # constrained decoding when supported
            "options": self._decoding.options(cfg.temperature, min(cfg.num_predict, context.get("output_token_limit", cfg.num_predict))),
        }
        t0 = time.time()
        try:
            payload = local_ollama_json(cfg.ollama_host, "/api/chat", data=body,
                                       timeout=min(cfg.inference_timeout_s, context.get("remaining_s", cfg.inference_timeout_s)))
        except Exception as exc:  # transport/timeout/http
            raise PlannerError(f"Ollama inference failed: {type(exc).__name__}: {exc}") from exc
        latency = round(time.time() - t0, 2)
        message = payload.get("message") or {}
        content = message.get("content")
        thinking = message.get("thinking")
        reported_model = payload.get("model")
        if not isinstance(content, str) or not content.strip():
            raw = {"content": content, "thinking": thinking, "done_reason": payload.get("done_reason"),
                   "eval_count": payload.get("eval_count"), "prompt_eval_count": payload.get("prompt_eval_count")}
            if isinstance(reported_model, str) and reported_model.strip():
                raw["reported_model"] = reported_model
                if reported_model != cfg.model:
                    raw["model_mismatch"] = True
            if isinstance(thinking, str) and thinking:
                # Diagnostic only (no fallback): thinking consumed the output without content.
                raise PlannerError(f"Ollama returned empty content (thinking_chars={len(thinking)}, "
                                   f"done_reason={payload.get('done_reason')}, eval_count={payload.get('eval_count')})",
                                   payload=raw)
            raise PlannerError("Ollama returned empty content", payload=raw)
        meta = {"model": cfg.model, "think": cfg.think,
                "eval_count": payload.get("eval_count"), "prompt_eval_count": payload.get("prompt_eval_count"), "done_reason": payload.get("done_reason")}
        if isinstance(reported_model, str) and reported_model.strip():
            meta["reported_model"] = reported_model
            if reported_model != cfg.model:
                meta["model_mismatch"] = True
        if isinstance(thinking, str):
            # Model-authored reasoning text, recorded verbatim for audit; never trusted evidence.
            meta.update(thinking=thinking, thinking_chars=len(thinking))
        return PlanResult(content, latency, meta)


class MockPlanner:
    """MOCK_LLM planner for deterministic tests. NOT a real AI agent.

    Returns a fixed sequence of action JSON strings; raises if exhausted.
    """

    is_mock = True

    def __init__(self, scripted_actions: List[Dict[str, Any]]):
        self._queue = list(scripted_actions)
        self._i = 0

    def decide(self, context: Mapping[str, Any]) -> PlanResult:
        if self._i >= len(self._queue):
            raise PlannerError("MockPlanner script exhausted")
        action = dict(self._queue[self._i])
        self._i += 1
        # A realistic planner reads the current case_id/revision from the context;
        # the mock fills them so scripted actions stay revision-correct across turns.
        facts = context.get("facts", {})
        action.setdefault("case_id", facts.get("case_id"))
        action["case_id"] = facts.get("case_id", action.get("case_id"))
        action["case_revision"] = facts.get("case_revision", action.get("case_revision"))
        return PlanResult(json.dumps(action), 0.0, {"mock": True})
