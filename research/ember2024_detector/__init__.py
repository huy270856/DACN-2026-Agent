"""TASK 16: EMBER2024 product detector (official EMBER2024_PE LightGBM model + thrember feature version 3).

The official thrember feature code is vendored unmodified under ``vendor/thrember`` (Apache-2.0, upstream revision
SOURCE_REVISION) and pinned by SHA-256. Only ``features.py`` and its data file are used; the rest of the thrember
package (training, download helpers, polars/matplotlib/huggingface dependencies) is not needed for inference.
The model file lives outside Git and is located through ``artifacts/model_manifest.json``.
"""
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
VENDOR_DIR = PACKAGE_DIR / "vendor" / "thrember"
FEATURES_PATH = VENDOR_DIR / "features.py"
WARNINGS_PATH = VENDOR_DIR / "pefile_warnings.txt"

SOURCE_REPO = "https://github.com/FutureComputing4AI/EMBER2024"
SOURCE_REVISION = "0ef753e81d98bf209f71b03cd331dfc190b5b54d"
# Same digests as evaluation/ember2024_poc/source_file_manifest.json (official source zip at SOURCE_REVISION).
FEATURES_SHA256 = "58a085e9ad307aa2c52e165985ff80db8fd5b763891c0cba2d1758a4825f7273"
WARNINGS_SHA256 = "a23a9d0a7a938b19390a75fe0eb024dbc9bad7a134bb1511a2913f365a52e5fb"

FEATURE_VERSION = 3
FEATURE_COUNT = 2568
EXTRACTOR_NAME = "thrember"
EXTRACTOR_VERSION = "0ef753e8"
SCHEMA_VERSION = "static-prediction-v2"
DETECTOR_ID = "ember2024"
