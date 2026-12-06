"""Synthetic diagnostic outputs; never read the dataset or frozen artifacts."""
import json

import numpy as np
import pytest

from research.independent_static_ml import parity_check as check


def test_diagnostic_labels_compatibility_and_preserves_existing_output(tmp_path, monkeypatch):
    import lightgbm

    class Model:
        def __init__(self, **kwargs): pass
        def predict(self, x): return np.array([0.1, 0.9])
        def num_feature(self): return 2381

    monkeypatch.setattr(lightgbm, "Booster", Model)
    monkeypatch.setattr(check.dataset, "vectorize_files",
                        lambda *a, **kw: (np.zeros((2, 2381)), np.array([0, 1]), [], [], {}))
    monkeypatch.setattr(check.manifests, "sha256_file", lambda *a: "a" * 64)
    out = tmp_path / "new-sanity.json"
    args = ["--data", "unused", "--official-model", "unused", "--n", "2", "--out", str(out)]
    assert check.main(args) == 0
    raw = out.read_bytes()
    report = json.loads(raw)
    assert report["check_version"] == "feature-compatibility-sanity-v1"
    assert report["independent_features_vs_official_model_auc"] == 1.0
    assert "does not prove coordinate-wise feature equality" in report["interpretation"]
    with pytest.raises(FileExistsError):
        check.main(args)
    assert out.read_bytes() == raw
