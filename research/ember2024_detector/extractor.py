"""Read-only EMBER feature version 3 extraction through the vendored, SHA-pinned thrember code.

Fail closed: a non-PE or a file pefile cannot parse is NOT scored (thrember itself would still build a partial
vector from byte statistics; the product must not score that as if it were a PE). Same admission rule as the
TASK 14 / EMBER2024 POC runner (``evaluation/ember2024_poc/run.py::admit``), so product scores match run_001.
"""
from __future__ import annotations

import hashlib
import importlib.util
from dataclasses import dataclass
from typing import Optional

from . import FEATURE_COUNT, FEATURES_PATH, FEATURES_SHA256, WARNINGS_PATH, WARNINGS_SHA256

MAX_TARGET_BYTES = 16 * 1024 * 1024  # TASK 24 (task24-v1): 16 MiB; the 2018 extractor stays at 8 MiB
_MODULE = None


class ExtractorIntegrityError(RuntimeError):
    """The vendored thrember files differ from the pinned official source."""


def _sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_features_module():
    """Load the vendored features.py after checking both pinned files (features + pefile warning list)."""
    global _MODULE
    if _MODULE is not None:
        return _MODULE
    if _sha256(FEATURES_PATH) != FEATURES_SHA256:
        raise ExtractorIntegrityError("vendored thrember features.py differs from the pinned official source")
    if _sha256(WARNINGS_PATH) != WARNINGS_SHA256:
        raise ExtractorIntegrityError("vendored thrember pefile_warnings.txt differs from the pinned official source")
    spec = importlib.util.spec_from_file_location("dacn_vendor_thrember_features", FEATURES_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _MODULE = module
    return module


@dataclass
class Extraction:
    sha256: Optional[str]
    status: str            # OK | NOT_PE | PARSE_FAILED | TOO_LARGE | ERROR
    vector: object = None  # numpy float32 (FEATURE_COUNT,) when status == OK
    error: Optional[str] = None


def admit(data: bytes) -> str:
    import pefile
    if not data.startswith(b"MZ"):
        return "NOT_PE"
    try:
        pe = pefile.PE(data=data)
        pe.close()
        return "OK"
    except (pefile.PEFormatError, AttributeError):
        return "PARSE_FAILED"


def extract_from_file(path, max_bytes: int = MAX_TARGET_BYTES) -> Extraction:
    import os
    import numpy as np
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size > max_bytes:
            return Extraction(None, "TOO_LARGE", error=f"target exceeds {max_bytes} bytes; not read")
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:   # grew after the size check
        return Extraction(None, "TOO_LARGE", error=f"target exceeds {max_bytes} bytes; not read")
    sha = hashlib.sha256(data).hexdigest()
    status = admit(data)
    if status != "OK":
        return Extraction(sha, status, error=f"pefile admission: {status}")
    try:
        module = load_features_module()
        vector = np.asarray(module.PEFeatureExtractor().feature_vector(data))
    except ExtractorIntegrityError:
        raise
    except Exception as exc:  # thrember feature code raised on this file
        return Extraction(sha, "ERROR", error=f"{type(exc).__name__}: {exc}"[:300])
    if vector.shape != (FEATURE_COUNT,) or vector.dtype != np.float32 or not np.isfinite(vector).all():
        return Extraction(sha, "ERROR", error="feature dimensions/dtype/finite validation failed")
    return Extraction(sha, "OK", vector=vector)
