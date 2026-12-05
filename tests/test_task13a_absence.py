"""TASK 13A-2: absence-rules-v1.2 module names. Every case in CHANGED was judged wrongly by v1.1 (fails there);
CONTROLS hold under both versions (pure API names keep the v1.1 behaviour)."""
import copy

import pytest

from investigation_v4 import verifier as V
from tests.test_task07b_query_projector import _payload   # declares KERNEL32.dll, WS2_32.dll, msvcrt.dll, kernel32.DLL
from tests.test_task07b_workflow import _final

DLL_SCOPE = {"id": "Q1", "kind": "DLL", "value": "WS2_32.dll", "total_matches": 3, "returned": 3, "exhausted": True,
             "indices": [21, 22, 23]}
EMPTY_DLL = {"id": "Q1", "kind": "DLL", "value": "wininet.dll", "total_matches": 0, "returned": 0, "exhausted": True,
             "indices": []}
PREFIX = {"id": "Q1", "kind": "SYMBOL_PREFIX", "value": "msv", "total_matches": 0, "returned": 0, "exhausted": True,
          "indices": []}
INDEX = {"id": "Q1", "kind": "INDEX", "value": "", "total_matches": 4, "returned": 4, "exhausted": True, "indices": []}


def _judge(claim, entry, table):
    obj = dict(_final(["I21"], text="Declared imports are listed."), absence_claims=[{"api_or_prefix": claim, "scope_ref": "Q1"}])
    return V.check_absence_claims(obj, [entry], table)


def _truncated():
    v = copy.deepcopy(_payload())
    v["truncated"], v["truncation_reason"] = True, "MAX_ENTRIES"
    return v


CHANGED = [
    # bare module name (no extension) whose stem is declared
    ("kernel32", DLL_SCOPE, False, "CONTRADICTED"),
    ("msvcrt", PREFIX, False, "CONTRADICTED"),            # also a valid API-prefix reading: both readings must pass
    ("KERNEL32", PREFIX, False, "CONTRADICTED"),
    # other module extensions: full-name comparison, never merged with .dll
    ("evil.exe", EMPTY_DLL, False, "OUT_OF_SCOPE"),
    ("driver.sys", DLL_SCOPE, False, "OUT_OF_SCOPE"),
    ("kernel32.exe", INDEX, True, None),                  # kernel32.dll is declared, kernel32.exe is not
    ("msvcrt.ocx", INDEX, True, None),
    # qualified module + API
    ("kernel32.dll\\CreateRemoteThread", DLL_SCOPE, False, "OUT_OF_SCOPE"),   # the TASK 11 trace case
    ("kernel32.dll!CreateRemoteThread", DLL_SCOPE, False, "OUT_OF_SCOPE"),
    ("kernel32/VirtualAllocEx", DLL_SCOPE, False, "UNPARSEABLE"),   # "/" is not in the allowlist grammar
    ("ws2_32\\WSAStartup", DLL_SCOPE, False, "CONTRADICTED"),
    ("WS2_32.dll!WSAStartup", DLL_SCOPE, False, "CONTRADICTED"),
    # malformed
    ("a\\b\\c", DLL_SCOPE, False, "UNPARSEABLE"),
    ("ws2_32.dll!", DLL_SCOPE, False, "UNPARSEABLE"),
    ("!send", DLL_SCOPE, False, "UNPARSEABLE"),
]


@pytest.mark.parametrize("claim, entry, ok, reason", CHANGED)
def test_module_claims_v12(claim, entry, ok, reason):
    ab = _judge(claim, entry, _payload())
    assert ab["rules_version"] == "absence-rules-v1.2"
    if ok:
        assert ab["accepted"] and not ab["rejected"]
    else:
        assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith(reason)


@pytest.mark.parametrize("claim, entry", [("wininet.dll", EMPTY_DLL), ("wininet.dll", INDEX), ("wininet", EMPTY_DLL),
                                          ("advapi32.exe", INDEX)])
def test_truncated_table_cannot_support_module_absence(claim, entry):
    ab = _judge(claim, entry, _truncated())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith("TABLE_TRUNCATED")


@pytest.mark.parametrize("claim, entry, ok, reason", [
    ("send", DLL_SCOPE, True, None),
    ("WSAStartup", DLL_SCOPE, False, "CONTRADICTED"),
    ("WSAStart", DLL_SCOPE, False, "CONTRADICTED"),
    ("msvcrt_fn", PREFIX, True, None),
    ("CreateFileW", INDEX, False, "OUT_OF_SCOPE"),
    ("wininet.dll", EMPTY_DLL, True, None),
    ("msvcrt.dll", EMPTY_DLL, False, "CONTRADICTED"),
    ("ws2_32.dll!connect", DLL_SCOPE, True, None),        # qualified and true: still accepted
    ("wininet.dll\\InternetOpenA", INDEX, False, "OUT_OF_SCOPE"),
])
def test_controls_unchanged_from_v11(claim, entry, ok, reason):
    ab = _judge(claim, entry, _payload())
    if ok:
        assert ab["accepted"] and not ab["rejected"]
    else:
        assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith(reason)


# Review of 88a625d (Medium 1 and 2): other module+API spellings, and qualified claims on a truncated table.
CHANGED_REVIEW = [
    ("kernel32.dll.CreateRemoteThread", DLL_SCOPE, "OUT_OF_SCOPE"),
    ("kernel32.CreateRemoteThread", DLL_SCOPE, "OUT_OF_SCOPE"),
    ("kernel32.dll::CreateRemoteThread", DLL_SCOPE, "OUT_OF_SCOPE"),
    ("kernel32.dll CreateRemoteThread", DLL_SCOPE, "UNPARSEABLE"),
    ("kernel32.", DLL_SCOPE, "CONTRADICTED"),
    ("kernel32.dll.", DLL_SCOPE, "CONTRADICTED"),
    ("ws2_32.WSAStartup", DLL_SCOPE, "CONTRADICTED"),
    ("foo.bar", DLL_SCOPE, "UNPARSEABLE"),
]


@pytest.mark.parametrize("claim, entry, reason", CHANGED_REVIEW)
def test_other_qualified_spellings_are_never_accepted(claim, entry, reason):
    ab = _judge(claim, entry, _payload())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith(reason)


@pytest.mark.parametrize("claim, entry", [("wininet.dll!InternetOpenA", EMPTY_DLL), ("ws2_32.dll\\connect", DLL_SCOPE)])
def test_truncated_table_rejects_qualified_claims(claim, entry):
    ab = _judge(claim, entry, _truncated())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith("TABLE_TRUNCATED")


# Control (already so in 88a625d): a bare token on a truncated table, including a pure API name. Pure API names keep
# the v1.1 behaviour only when the import table is complete (Planner decision 2026-12-05).
@pytest.mark.parametrize("claim, entry", [("ws2_32.connect", DLL_SCOPE), ("send", DLL_SCOPE)])
def test_truncated_table_rejects_bare_claims(claim, entry):
    ab = _judge(claim, entry, _truncated())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith("TABLE_TRUNCATED")


@pytest.mark.parametrize("claim", ["ws2_32.connect", "ws2_32.dll::connect", "WS2_32.dll.connect"])
def test_true_qualified_spellings_are_still_accepted(claim):
    ab = _judge(claim, DLL_SCOPE, _payload())
    assert ab["accepted"] and not ab["rejected"]


# Review of 0afa464 (Low): allowlist grammar instead of a list of bad separators; one trailing * is a prefix mark.
CHANGED_GRAMMAR = [
    ("kernel32:CreateRemoteThread", DLL_SCOPE, "UNPARSEABLE"),
    ("kernel32->CreateRemoteThread", DLL_SCOPE, "UNPARSEABLE"),
    ("kernel32#CreateRemoteThread", DLL_SCOPE, "UNPARSEABLE"),
    ("kernel32*", DLL_SCOPE, "CONTRADICTED"),
    ("WSA*", DLL_SCOPE, "CONTRADICTED"),          # v1.1 compared startswith("wsa*"): never matched, so accepted
    ("ws2_32.dll!WSA*", DLL_SCOPE, "CONTRADICTED"),
    ("W*SA", DLL_SCOPE, "UNPARSEABLE"),
    ("WSA**", DLL_SCOPE, "UNPARSEABLE"),
    ("Create(Remote)Thread", DLL_SCOPE, "UNPARSEABLE"),
]


@pytest.mark.parametrize("claim, entry, reason", CHANGED_GRAMMAR)
def test_allowlist_grammar(claim, entry, reason):
    ab = _judge(claim, entry, _payload())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith(reason)


@pytest.mark.parametrize("claim", ["send*", "ws2_32.dll!send*", "Get@4", "?send@@YAXXZ", "send$"])
def test_allowlist_grammar_controls(claim):
    ab = _judge(claim, DLL_SCOPE, _payload())
    assert ab["accepted"] and not ab["rejected"]


# Review of 3c905ad (Low): a name part without any letter or digit says nothing and is never accepted.
@pytest.mark.parametrize("claim, entry", [("---", INDEX), ("--", INDEX), ("__", DLL_SCOPE), ("ws2_32.dll!__", DLL_SCOPE),
                                          ("-.dll", INDEX)])
def test_name_parts_need_a_letter_or_digit(claim, entry):
    ab = _judge(claim, entry, _payload())
    assert not ab["accepted"] and ab["rejected"][0]["reason"].startswith("UNPARSEABLE")
