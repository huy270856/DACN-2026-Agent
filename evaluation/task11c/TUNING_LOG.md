# TUNING_LOG - TASK 11C step 2 (DEV, diagnostic)

Date 2026-12-03. Budget per arm: at most 90 minutes and 8 scored rounds. Score = exact label set on the 20 CORE functions, right in both seeds. SPARE (5) was looked at in some rounds and is reported apart; it is not independent.

## A0 (22:15 - 22:28:30)
| Round | Score | Change |
|---|---|---|
| 1 | 18/20 | first full rule set |
| 2 | 20/20 | f007 (return inside a loop), f091 (bit-parallel matching) |
| 3-5 | 20/20 | generalised with 56 textbook pseudocode cases written from LABELS.md, re-scored about three times |

## A1 (22:28 - 22:31)
| Round | Score | Change |
|---|---|---|
| 1 | 11/20 | mapping built from all 1054 rules of capa-rules v10.0.0 before scoring; no change afterwards |

## A2 and A3 (22:31 - 23:21:33, tuned together: one prompt, one schema)
| Round | A3 | A2 | Change |
|---|---|---|---|
| 1 | 11 | 9 | free analysis, then a list of findings |
| 2 | 11 | 8 | detailed "how to work" text |
| 3 | 8 | 8 | fields for imports and for what comes out, then findings; the model left the final list empty |
| 4 | 14 | 10 | the labels are written directly in those fields, no final list |
| 5 | 14 | 10 | answer values describe the kind of work, label in brackets |
| 6 | 14 | 6 | new prompt text, but the matching schema edit had failed (prompt and schema did not fit). Counted as a round |
| 7 | 15 | 7 | same text with the right schema: body and delivers first, import names as a closed set. **Frozen** |
| 8 | 18 in seed 42 only (round 7, seed 42: 17) | NOT_RUN | thinking on, 6144 tokens, repair call without thinking. Seed 7 and A2 NOT_RUN, loop stopped by me |

- Thinking off: in round 8, 17 of 20 thoughts ran into the limit of 6144 tokens, so the answer came from the repair call without thinking. 64.8 s instead of about 3.3 s per function for one more function in one seed.
- Two earlier thinking starts were stopped unscored. One ran while I edited a prompt file (`out_tune/aborted/think_r3_partial`: 3 finished calls, the fourth ran to 8192 tokens). The other used the broken round 6 setup and saved no result.
- Choice of round 7: highest A3 score on the main metric. It is not the best round for A2 (10/20 in rounds 4 and 5), see DEV_RESULTS.md.

## N0 and N2
| Arm | Round | Score of 8 | Change |
|---|---|---|---|
| N0 | 1 | 8 | the concept table was written after I had read the 8 DEV questions |
| N2 | 1 (23:21:43 - 23:23:34) | 5 | menu plus `missing` text |
| N2 | 2 (to 23:25) | 3 | C# handles inside the code, checklist of parts; stops too early |
| N2 | 3 (to 23:27) | 6 | three named candidates instead of the checklist |
| N2 | 4 (to 23:29:30) | 7 | glossary of everyday words (counterpart of N0's concept table). **Frozen** |

The menu, the map and the two mandatory functions did not change between these rounds.
