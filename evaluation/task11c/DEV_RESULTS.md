# DEV_RESULTS - TASK 11C step 2

**DEV, diagnostic only.** All arms were tuned on these functions and questions. The numbers say nothing about TEST. Source: `final_dev/` (one run of the frozen code, hashes in `freeze.json`), scored with the unchanged handout `scorer.py`. A2, A3, N2 are real qwen3.5:4b inference; A0, A1, N0, N1 are deterministic.

## 1A, 20 CORE functions
| | A0 rules | A1 capa | A2 SLM without code | A3 SLM with code |
|---|---|---|---|---|
| Exact set, both seeds | 20/20 | 11/20 | 7/20 | 16/20 |
| Exact set, seed 42 / seed 7 | 20 | 11 | 7 / 8 | 16 / 18 |
| API_EXPOSED (10) | 10 | 10 | 7 | 8 |
| NOT_API_EXPOSED (10) | 10 | 1 | 0 | 8 |
| Functions with a false claim, seed 42 / 7 | 0 | 3 (15%) | 2 / 2 (10% / 10%) | 4 / 2 (20% / 10%) |
| Failures | 0 | 0 | 0 | 0 |
| Same answer in both seeds | - | - | 18/20 | 17/20 |
| Citations that exist in the code, seed 42 / 7 | - | - | - | 86/86, 81/81 |
| Seconds per function (CORE, seed 42 / 7) | < 0.1 | 6-7 per program | 1.8 / 1.8 | 3.3 / 2.8 |

SPARE (5 functions, reported apart): A0 5, A1 2, A2 2, A3 3. A3 has 2 false claims per seed there.

- The scorer's 1A decision rule gives FAIL on DEV: A3 - A0 = -0.20 (A3 worse), A3 - A1 = +0.25, A3 - A2 = +0.45, and A3's false-claim rate is above 5%.
- Citations: trusted code resolves the line numbers, so 100% only shows valid ranges. It does not show that the lines support the label.
- A3 errors: f024 and f081 (wrong in both seeds), f107 and f132 (one label too many in seed 42).
- One A3 run of 50 used the repair call, no A2 run did.
- **Not bitwise repeatable.** The same settings gave A3 15/20 in round 7 and 16/20 here, with the same seeds. A difference of one function is noise.
- **A2 is not at its best.** The shared prompt was chosen by A3's score. Rounds 4 and 5 gave A2 10/20 (and A3 14/20). So A3 - A2 is about 3 functions larger than with the prompt that suits A2.
- A0 at 20/20 is fitted to DEV (two rules were added after round 1, which had 18/20).

## capa mapping gaps
Rules that can give a label at function, basic block or instruction scope: FILE_READ 7, FILE_WRITE 6, REGISTRY 70, NETWORK 45, PROCESS_CREATE 7, DATA_DECODE 54, CHECKSUM 32, **CONFIG_PARSE 3, PATTERN_MATCH 1**. 222 of 1054 rules are mapped (`arms/capa_mapping.json`). File-scope matches give no label. The read rule does not know fgets/fgetc/getc, the write rule does not know fputs/fputc/_write. Cipher, XOR and base64-encode rules map to DATA_DECODE, because they do not tell the direction.

capa analysed all 4 programs, and it found every DEV function.

## 1B, 8 questions
| | N0 rules | N1 random | N2 SLM |
|---|---|---|---|
| All targets opened, both seeds | 8/8 | 0.521 (mean of 1000 draws per question) | 7/8 |
| Seed 42 / seed 7 | 8 | - | 7 / 7 |
| Failures | 0 | - | 0 |
| Seconds per question | < 0.1 | - | 7.4 |

- The two mandatory functions alone solve 3/8, so only 5 questions can separate the arms.
- N2 - N0 = -0.125, CI95 [-0.375, 0.0]: INCONCLUSIVE by the scorer. N2 misses q040.
- N0's concept table and N2's glossary were both written after I had read the 8 questions. Both are optimistic.
- N2's prompt says that usually two or more functions do the work. That is true of the questions by design; N0 uses the same knowledge.

## Context and overflow (live, `dev_tools/ctx_check.py`)
| Pseudocode characters | Prompt tokens | Outcome |
|---|---|---|
| 16,000 (cut from p003 0x401840) | 9,128 | fits; the answer was INVALID_OUTPUT twice (a label without a line number), which is an SLM failure |
| 27,958 (the same function, whole) | 13,833 | OK |
| 83,874 (the same function three times) | 39,405 | CONTEXT_OVERFLOW, refused by the server, nothing cut silently |

num_ctx is 20480, num_predict 3000 for A2/A3 and 500 for N2.

## Backend check (plan section 7)
REA 6.7.0 with Ghidra 12.1.4 was already installed. Pseudocode of the 10 first DEV functions through REA's MCP `analyze_function` against our export: 10/10 identical, after collapsing white space and dropping blank lines (`backend_check/backend_check.json`). Only `open_binary`, `analyze_function` and `close_binary` were used, not the whole 7-tool list. No PE was executed.

## Time estimate for TEST (RTX 3070, one slot, sequential)
| Part | Runs | Estimate |
|---|---|---|
| A2 | 240 | about 7 min (1.8 s each) |
| A3 | 240 | about 12 min (3.0 s each); longer functions take more, allow 25 min |
| N2 | 96 | about 12 min (7.4 s each), allow 20 min |
| A1 | per program | 6-7 s for programs of 60-100 functions; 28 s / 36 s / 76 s for 555 / 717 / 1,708 functions (robocopy, cmd, curl of Windows, read as data, three capa runs in parallel). Timeout stays 1800 s |
| A0, N0, N1 | | A0 below 0.5 s for realistic 16,000-character code; map of 1,248 functions (DEV exports repeated) 1.8 s, N1 4.6 s per question |

With thinking on, A2 and A3 would need roughly 8-9 hours (65 s each, measured on A3 only).

## Tests
143 unit tests passed, 0 failed, 0 skipped (`python -m pytest -q tests`). The model is mocked there (MOCK_LLM), so they are no evidence of model behaviour. Resume was checked on the real server: 2 deleted A2 runs in a copy of the folder were run again, the labels were the same as before (`resume_check/`).

## Robustness fix after the final DEV run (2026-12-04)
Changed: `run.py`, `a1_capa.py`, `a0_rules.py` (one cache, no rule), tests. Not changed: prompts, config, mapping, slm.py, llm.py, nav.py, common.py. `final_dev/` was made with the code in `logs/before_fix/` (its manifests hold those hashes); `final_dev_fix/` is A0, A1, N0, N1 with the new code, and all four results files are byte-identical. A2, A3 and N2 were NOT run again; 2,560 request bodies built by old and new code have the same SHA-256 (`dev_tools/requests_dump.py`).

- Deterministic units and capa runs get 3 starts, then a terminal FAILED record. The scorer knows no FAILED, so the results file says INVALID_OUTPUT (TIMEOUT for a capa timeout) with `reason` and `error` beside it.
- A0 output is identical on all 312 exported functions and on 591 lengthened copies. One slow case went from 76 s to below 0.4 s (many variables and stores in one loop, 16,000 characters). No exponential backtracking was found in 36 synthetic patterns; the worst left is 8 s at 16,000 characters (a name repeated with open parentheses), growing about fourfold when the length doubles.

## Server outage fix (2026-12-04, second)
Only `run.py` and the tests changed. Starts during which the Ollama server was gone no longer count toward the limit of 3; the runner waits up to 10 minutes and the same command continues later. Tested with a fake clock and a mocked server only, NOT with a real Ollama outage. Request bodies unchanged (same SHA-256 as before).

## Fix for functions without pseudocode (2026-12-04, third)
A function with `"pseudocode": null` never gets a C runtime name, and `view()` gives it the code `''` with `decompiled` as exported (`common.py`). Nothing else in `arms/` changed. DEV results of A0, A1, N0, N1 and all 2,560 request bodies are unchanged. The new tests use DEV exports with one function nulled and a mocked model.
