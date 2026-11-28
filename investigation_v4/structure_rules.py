"""TASK 08: deterministic structure facts `pe-structure-rules-v1` over an EMBER-raw-shaped feature dict.

Both sources (a staged EMBER feature record, or LIEF raw features of a real PE via
research.independent_static_ml.pe_extractor) are reduced to the SAME EMBER v2 raw shape, so the
facts are computed by one function. A fact is an OBSERVATION with the measured value; it is NOT a
verdict. Rules never read labels or detector output.
"""
from __future__ import annotations

from typing import Any, Dict, List

RULES_VERSION = "pe-structure-rules-v1"        # TASK 08 replay (frozen results use this)
RULES_VERSION_11 = "pe-structure-rules-v1.1"   # TASK 09A: RAW_PE; timestamp rule fixed (see HDR_TIMESTAMP_UNUSUAL)
VERSIONS = (RULES_VERSION, RULES_VERSION_11)
HIGH_ENTROPY = 7.2
VSIZE_RATIO = 10.0
FEW_FUNCTIONS = 10
TS_MIN, TS_MAX = 631152000, 1546300800   # 1990-01-01 .. 2019-01-01 (EMBER2018 collection window end)
MAX_FACTS = 40
STANDARD_SECTIONS = frozenset({".text", ".data", ".rdata", ".rsrc", ".reloc", ".pdata", ".idata", ".edata",
                               ".tls", ".bss", ".crt", ".didat", ".gfids", ".00cfg", "code", "data", ".xdata",
                               ".sxdata", ".textbss", ".orpc", ".ndata", "init", "page", ".itext", ".wpp_sf"})
DESCRIPTIONS = {
    "SEC_WX": "section is both writable and executable",
    "SEC_HIGH_ENTROPY": f"section byte entropy >= {HIGH_ENTROPY}",
    "SEC_NAME_UNUSUAL": "section name is empty or not a common linker section name",
    "SEC_VSIZE_RATIO": f"section virtual size >= {VSIZE_RATIO:g}x its raw size",
    "ENTRY_NOT_CODE": "entry point section is missing or not marked as code",
    "IMP_NONE": "no imported functions declared",
    "IMP_FEW": f"<= {FEW_FUNCTIONS} imported functions declared",
    "IMP_DYNAMIC_RESOLVE": "declares both a LoadLibrary* and GetProcAddress import",
    "GEN_TLS": "has a TLS directory",
    "GEN_NO_SIGNATURE": "no Authenticode signature directory present",
    "HDR_RELOCS_STRIPPED": "COFF RELOCS_STRIPPED characteristic set",
    "HDR_TIMESTAMP_UNUSUAL": "COFF timestamp is 0 or outside 1990-01-01..2019-01-01",
    "STR_URLS": "printable strings contain URL-like substrings (count)",
    "STR_REGISTRY": "printable strings contain registry-path-like substrings (count)",
    "STR_PATHS": "printable strings contain Windows-path-like substrings (count)",
    "STR_EMBEDDED_MZ": "more than one 'MZ' string occurrence (possible embedded PE)",
    "EXP_PRESENT": "declares exported functions (count)",
}
RULE_IDS = tuple(DESCRIPTIONS)
# v1.1 (core fix, TASK 09A): v1's upper bound 2019-01-01 fired on every PE built after 2019. For a real PE
# the timestamp is unusual only when it is 0 or later than the analysis time.
DESCRIPTIONS_11 = dict(DESCRIPTIONS, HDR_TIMESTAMP_UNUSUAL="COFF timestamp is 0 or later than the analysis time")


def descriptions(version: str = RULES_VERSION):
    if version not in VERSIONS:
        raise ValueError("unknown rules version")
    return DESCRIPTIONS_11 if version == RULES_VERSION_11 else DESCRIPTIONS


def _functions(imports: Dict[str, List[str]]) -> List[str]:
    return [f for fs in imports.values() for f in fs]


def profile(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Small trusted summary shown alongside the facts (counts only)."""
    g, imports = raw["general"], raw["imports"] or {}
    return {"section_count": len(raw["section"]["sections"]), "entry_section": raw["section"]["entry"],
            "dll_count": len(imports), "function_count": len(_functions(imports)),
            "export_count": len(raw["exports"] or []), "size": g.get("size"), "vsize": g.get("vsize"),
            "has_signature": bool(g.get("has_signature")), "has_tls": bool(g.get("has_tls")),
            "has_debug": bool(g.get("has_debug")), "has_resources": bool(g.get("has_resources")),
            "has_relocations": bool(g.get("has_relocations")),
            "machine": raw["header"]["coff"].get("machine"), "subsystem": raw["header"]["optional"].get("subsystem")}


def facts(raw: Dict[str, Any], version: str = RULES_VERSION, now_ts: int = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    desc = descriptions(version)
    if version == RULES_VERSION_11 and now_ts is None:
        import time
        now_ts = int(time.time())

    def add(rule, observed):
        out.append({"rule_id": rule, "kind": "INDICATOR", "observed": observed, "description": desc[rule]})

    secs = raw["section"]["sections"]
    for s in secs:
        props, name = s.get("props") or [], s.get("name") or ""
        if "MEM_WRITE" in props and "MEM_EXECUTE" in props:
            add("SEC_WX", {"section": name, "props": sorted(props)})
    for s in secs:
        if s.get("size", 0) > 0 and s.get("entropy", 0) >= HIGH_ENTROPY:
            add("SEC_HIGH_ENTROPY", {"section": s.get("name") or "", "entropy": round(float(s["entropy"]), 3)})
    for s in secs:
        name = s.get("name") or ""
        if not name.strip() or name.strip().lower() not in STANDARD_SECTIONS:
            add("SEC_NAME_UNUSUAL", {"section": name})
    for s in secs:
        size, vsize = int(s.get("size", 0)), int(s.get("vsize", 0))
        if vsize > 4096 and (size == 0 or vsize / size >= VSIZE_RATIO):
            add("SEC_VSIZE_RATIO", {"section": s.get("name") or "", "size": size, "vsize": vsize})
    entry = raw["section"]["entry"]
    match = [s for s in secs if s.get("name") == entry]
    if not match or "CNT_CODE" not in (match[0].get("props") or []):
        add("ENTRY_NOT_CODE", {"entry_section": entry, "section_found": bool(match)})
    imports = raw["imports"] or {}
    fn = _functions(imports)
    if not fn:
        add("IMP_NONE", {"dll_count": len(imports), "function_count": 0})
    elif len(fn) <= FEW_FUNCTIONS:
        add("IMP_FEW", {"dll_count": len(imports), "function_count": len(fn)})
    loads = sorted({f for f in fn if f.startswith("LoadLibrary")})
    if loads and "GetProcAddress" in fn:
        add("IMP_DYNAMIC_RESOLVE", {"symbols": loads + ["GetProcAddress"]})
    g = raw["general"]
    if g.get("has_tls"):
        add("GEN_TLS", {"has_tls": True})
    if not g.get("has_signature"):
        add("GEN_NO_SIGNATURE", {"has_signature": False})
    coff = raw["header"]["coff"]
    if "RELOCS_STRIPPED" in (coff.get("characteristics") or []):
        add("HDR_RELOCS_STRIPPED", {"characteristic": "RELOCS_STRIPPED"})
    ts = int(coff.get("timestamp") or 0)
    if (ts == 0 or ts > now_ts) if version == RULES_VERSION_11 else (ts == 0 or ts < TS_MIN or ts > TS_MAX):
        add("HDR_TIMESTAMP_UNUSUAL", {"timestamp": ts})
    st = raw["strings"]
    for rule, key in (("STR_URLS", "urls"), ("STR_REGISTRY", "registry"), ("STR_PATHS", "paths")):
        if int(st.get(key, 0)) > 0:
            add(rule, {"count": int(st[key])})
    if int(st.get("MZ", 0)) > 1:
        add("STR_EMBEDDED_MZ", {"count": int(st["MZ"])})
    if raw["exports"]:
        add("EXP_PRESENT", {"count": len(raw["exports"])})
    out = out[:MAX_FACTS]
    for i, f in enumerate(out, 1):
        f["id"] = f"F{i}"
    return [{"id": f["id"], **{k: f[k] for k in ("rule_id", "kind", "observed", "description")}} for f in out]
