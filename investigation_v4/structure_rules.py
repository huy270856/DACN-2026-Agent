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
RULES_VERSION_12 = "pe-structure-rules-v1.2"   # TASK 09A (Owner): RAW_PE; sourced section names, weak timestamp
RULES_VERSION_13 = "pe-structure-rules-v1.3"   # TASK 10 (Owner 2026-12-01): v1.2 minus now_ts in fact content
RULES_VERSION_14 = "pe-structure-rules-v1.4"   # TASK 15B (Planner 2026-12-12): v1.3 minus STR_EMBEDDED_MZ
VERSIONS = (RULES_VERSION, RULES_VERSION_11, RULES_VERSION_12, RULES_VERSION_13, RULES_VERSION_14)
_NOW_RULES = (RULES_VERSION_11, RULES_VERSION_12, RULES_VERSION_13, RULES_VERSION_14)
# v1.4: EMBER `strings.MZ` counts the two bytes "MZ" ANYWHERE in the file, so it matches by chance about once per
# 64 KiB (notepad.exe: 7 hits, only offset 0 is a real PE header). It is not evidence of an embedded PE, so v1.4
# emits no STR_EMBEDDED_MZ fact. Frozen v1..v1.3 results keep their version and behaviour.
_NO_MZ_RULES = (RULES_VERSION_14,)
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


# v1.2 (TASK 09A, Owner decision 2026-11-28; RAW_PE only):
# * SEC_NAME_UNUSUAL: adds ONLY names listed in Microsoft "PE Format" documentation, section "Special Sections"
#   (https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#special-sections): .bss .cormeta .data
#   .debug$F .debug$P .debug$S .debug$T .drective .edata .idata .idlsym .pdata .rdata .reloc .rsrc .sbss .sdata
#   .srdata .sxdata .text .tls .tls$ .vsdata .xdata. Names merely seen in smoke files are NOT added. Known
#   limitation: Windows sections such as `fothk` and `.imrsiv` have no citable public documentation here, so
#   they still count as unusual.
# * HDR_TIMESTAMP_UNUSUAL: kept as a fact but WEAK: Windows reproducible builds store a hash in this field;
#   observed records now_ts so the decision is reproducible. Not part of STRONG_V12.
# * GEN_NO_SIGNATURE: wording only; catalog signing is not checked (and never assumed).
PE_SPEC_SECTIONS = frozenset({".bss", ".cormeta", ".data", ".debug$f", ".debug$p", ".debug$s", ".debug$t",
                              ".drective", ".edata", ".idata", ".idlsym", ".pdata", ".rdata", ".reloc", ".rsrc",
                              ".sbss", ".sdata", ".srdata", ".sxdata", ".text", ".tls", ".tls$", ".vsdata", ".xdata"})
STANDARD_SECTIONS_12 = STANDARD_SECTIONS | PE_SPEC_SECTIONS
DESCRIPTIONS_12 = dict(
    DESCRIPTIONS,
    SEC_NAME_UNUSUAL="section name is empty or not in the v1 list / Microsoft PE Format special sections",
    HDR_TIMESTAMP_UNUSUAL=("COFF timestamp is 0 or later than the analysis time (weak indicator: may be a "
                           "reproducible-build hash, not a date)"),
    GEN_NO_SIGNATURE=("no embedded Authenticode signature; system files may be catalog-signed "
                      "(catalog signing not checked in v1.2)"))
DESCRIPTIONS_14 = {k: v for k, v in DESCRIPTIONS_12.items() if k != "STR_EMBEDDED_MZ"}
STRONG_V12 = frozenset({"SEC_WX", "SEC_HIGH_ENTROPY", "SEC_VSIZE_RATIO", "ENTRY_NOT_CODE", "IMP_NONE", "IMP_FEW",
                        "IMP_DYNAMIC_RESOLVE", "STR_EMBEDDED_MZ"})   # informational; no product decision uses it yet


def descriptions(version: str = RULES_VERSION):
    if version not in VERSIONS:
        raise ValueError("unknown rules version")
    return {RULES_VERSION_11: DESCRIPTIONS_11, RULES_VERSION_12: DESCRIPTIONS_12,
            RULES_VERSION_13: DESCRIPTIONS_12, RULES_VERSION_14: DESCRIPTIONS_14}.get(version, DESCRIPTIONS)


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
    # v1.3: same trigger as v1.2 (ts == 0 or ts > analysis time) but the analysis time is NOT part of the fact
    # content (it made every prompt differ per second -> non-repeatable decisions, TASK 10 A11). The analysis time stays
    # in provenance as the D1-D9 tool-run timestamps (pe-structure-output-v1 schema unchanged).
    if version in _NOW_RULES and now_ts is None:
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
        std = STANDARD_SECTIONS_12 if version in (RULES_VERSION_12, RULES_VERSION_13, RULES_VERSION_14) else STANDARD_SECTIONS
        if not name.strip() or name.strip().lower() not in std:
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
    if (ts == 0 or ts > now_ts) if version in _NOW_RULES else (ts == 0 or ts < TS_MIN or ts > TS_MAX):
        add("HDR_TIMESTAMP_UNUSUAL", {"timestamp": ts, "now_ts": now_ts} if version == RULES_VERSION_12 else {"timestamp": ts})
    st = raw["strings"]
    for rule, key in (("STR_URLS", "urls"), ("STR_REGISTRY", "registry"), ("STR_PATHS", "paths")):
        if int(st.get(key, 0)) > 0:
            add(rule, {"count": int(st[key])})
    if int(st.get("MZ", 0)) > 1 and version not in _NO_MZ_RULES:
        add("STR_EMBEDDED_MZ", {"count": int(st["MZ"])})
    if raw["exports"]:
        add("EXP_PRESENT", {"count": len(raw["exports"])})
    out = out[:MAX_FACTS]
    for i, f in enumerate(out, 1):
        f["id"] = f"F{i}"
    return [{"id": f["id"], **{k: f[k] for k in ("rule_id", "kind", "observed", "description")}} for f in out]
