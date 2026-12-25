"""The local SLM behind the research AI: Ollama on this machine only, pinned by digest, JSON answers only (`model-v2`)."""
import json
import re
import time
import urllib.error

from agent.config import AgentConfig
from agent.planner import PlannerError, local_ollama_json

VERSION = "model-v2"                                         # v2: not enough memory has its own code
MODELS = {"qwen3.5:9b": "56671c2ab938", "qwen3.5:4b": "d8b0f5e9760c"}
DEFAULT = "qwen3.5:9b"
NUM_CTX = 16384
CHARS_PER_TOKEN = 2.6                                        # a careful start for Vietnamese with names and code (measured: 3.2 to 3.5)


# What Ollama 0.40 says when a model does not fit: "model requires more system memory (8.1 GiB) than is available (3.0 GiB)", and the words of
# the runner behind it. Only the code goes on, never the text.
NO_MEMORY = re.compile(r"more system memory|out of memory|not enough memory|insufficient memory|(?:failed|unable) to allocate|cannot allocate|alloc\w* failed", re.I)


class ModelProblem(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


class LocalModel:
    def __init__(self, name=DEFAULT, *, seed=42, host=None, timeout=10):
        if name not in MODELS:
            raise ModelProblem("MODEL_NOT_ALLOWED", "Model này không nằm trong danh sách được dùng.")
        self.name, self.seed, self.ratio = name, seed, CHARS_PER_TOKEN
        try:
            self.host = host or AgentConfig.from_env().ollama_host             # the setting of the product; the client refuses anything but this machine
            tags = local_ollama_json(self.host, "/api/tags", timeout=timeout)["models"]
        except (PlannerError, OSError, ValueError, KeyError) as exc:
            raise ModelProblem("OLLAMA_NOT_RUNNING", "Chưa kết nối được với Ollama trên máy này.") from exc
        self.digest = next((m["digest"] for m in tags if m.get("name") == name), "")
        if not self.digest.startswith(MODELS[name]):
            raise ModelProblem("MODEL_MISSING" if not self.digest else "MODEL_CHANGED", f"Cần model {name} đúng phiên bản đã khóa ({MODELS[name]}).")

    def room(self, system, num_predict):
        """Characters left for the user part of a prompt"""
        return max(0, int((NUM_CTX - num_predict - 200) * self.ratio) - len(system))

    def ask(self, system, user, schema, num_predict, timeout):
        """-> (parsed JSON object or None, {"seconds", "prompt_tokens", "output_tokens", "cut"}). `thinking` is off and never read."""
        body = {"model": self.name, "stream": False, "think": False, "format": schema, "options": {"temperature": 0.1, "seed": self.seed, "num_ctx": NUM_CTX, "num_predict": num_predict},
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        t0 = time.monotonic()
        try:
            r = local_ollama_json(self.host, "/api/chat", data=body, timeout=max(1.0, timeout))
            text = r["message"]["content"]
        except TimeoutError as exc:
            raise ModelProblem("MODEL_TIMEOUT", "Model không trả lời kịp.") from exc
        except (PlannerError, OSError, ValueError, KeyError, TypeError) as exc:
            if isinstance(exc, urllib.error.HTTPError) and NO_MEMORY.search(exc.read(4000).decode("utf-8", "replace")):
                raise ModelProblem("MODEL_NO_MEMORY", "Máy không đủ bộ nhớ trống để chạy AI. Hãy đóng bớt chương trình đang mở rồi hỏi lại.") from exc
            raise ModelProblem("MODEL_FAILED", "Model trên máy này không trả lời được. Hãy hỏi lại; nếu vẫn lỗi thì mở lại Ollama.") from exc
        used = r.get("prompt_eval_count")
        if used:                                             # only ever more careful, never less
            self.ratio = min(self.ratio, 0.97 * (len(system) + len(user)) / used)
        try:
            out = json.loads(text)
        except (ValueError, TypeError):
            out = None
        return out if isinstance(out, dict) else None, {"seconds": round(time.monotonic() - t0, 2), "prompt_tokens": used, "output_tokens": r.get("eval_count"), "cut": r.get("done_reason") == "length"}
