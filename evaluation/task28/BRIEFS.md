# TASK 28: work orders for steps A, B and C

Approved by the Owner on 2026-12-25. `PLAN.md` sections 2 to 4 are the specification. One developer at a time, in the order A, B, C; the reviewer checks each step before the orchestrator commits it. Reports in Vietnamese, code and comments in simple English.

## Rules for every step
- D1-D9, Controller and default-deny unchanged. Tools run only through Controller, D4 to D9. The SLM never supplies a path or a command; an address only if an earlier result showed it.
- No quarantine, delete, restore, verdict or score access for the SLM. Detector, threshold and official response unchanged.
- File content, file names, DLL names and tool error text are untrusted data. No target file is ever executed. Benign files only.
- Local Ollama on loopback only, `qwen3.5:9b` (56671c2ab938) by default, `qwen3.5:4b` (d8b0f5e9760c) supported. Ollama stays 0.40.16.
- No fine-tuning, no download of a model or dataset, no P2, no push. No rule for a specific file, vendor, product or question.
- `evaluation/task26` and `evaluation/task27` are frozen. Product code does not import from `evaluation/`. Do not touch `response/control/`, `.claude/`, `.codex/`, `AGENTS.md` or other untracked files.
- Find the cause, fix it, test again. A weak research number does not stop the step. After two failed fixes of one issue: stop that approach and report.
- Tests: new tests plus `.venv\Scripts\python.exe -m pytest -q tests`; report passed, failed, skipped. No commit by the developer.

## Step A: Agent core, new package `dacn/file_chat/`
Reuse a cleaned copy of `evaluation/task26/{chat,facts,api_table,policy_text}.py`, `evaluation/task26/tools/` and `evaluation/task27/stage1/{cards,groups,writer,check,render}.py`. Drop the "select 5 lines" step and the templated answers.

1. Versioned step contract: short `missing`, `enough` (YES, PARTLY, NO), `action`, `value`. If `enough` is not YES, a useful unused tool exists and budget remains, code asks for a tool; the SLM chooses which one.
2. The Agent may stop with `no_useful_tool` and a reason code when no tool fits or the last results added nothing. More tool calls are not a goal, and Ghidra is never forced.
3. Budget: 6 tool steps, 5 minutes, at most 2 steps for questions about what already happened. Repeats refused, cancel check between steps. At the end of the budget: say what is known and what is missing.
4. Tool descriptions say what each tool finds out. The slowness of `deep_code` is a fact, not a prohibition (E3).
5. Cards keep documented Windows constants from code through a general table (process access rights, service start type, hook type, registry root), report functions whose name is hidden, add missing APIs such as `PostThreadMessage`, and count lines that were not translated (E6). Certificate-region strings are one card that belongs to the signature (E7). Signer and certificate issuer are separate fields (E8).
6. Context by token budget; only cards that are shown can be cited (E9). No field cut in the middle (E1).
7. Checker: "đã chuẩn bị kết nối" is not a past event (E10); a self-declared name never supports origin (E11); a destination sentence cannot cite certificate text (E7); a repeated answer to a different question is rewritten once or becomes an honest "chưa trả lời được" (E5).
8. Structured log per question: question, tools and values, evidence ids, cards shown, check results, errors, timings, model digest, tool versions, answer. No chain-of-thought: `thinking` is never stored, `missing` only as a short gap statement. No full paths or user names. Feedback carries `verified: false` and is not a training label.
9. The result for the UI is plain data: steps, sentences with evidence, unknowns, detector line, technical evidence.

Done when: one regression test per E1 to E11; tests for orders inside file text, invalid tool or address, repeat, budget end, stop without a useful tool, cancel, and no reasoning in the log; suite green; one real 9B replay on files N and V of the v2.1 questions (DEV only) with the transcript and an honest list of what is still wrong.

## Step B: product backend
0. First fix what review 2 of step A left open; no user interface before this is done. General rules only, each with a test in both directions.
   - N1: on an alerted case the detector line, written by code, always comes first, whatever the question. Next to it a fixed line: what follows is written by AI from the file content, is no scan result and does not change the alert. `DET` can no longer be cited by the SLM. More forbidden words are not the solution: a word list let 13 of 20 new false sentences pass.
   - For a question why the file was alerted, code says plainly that the detector gives a score from many file features and no single reason, unless the product already holds a verified reason. The SLM does not guess one.
   - N2: `strings` with a value such as `DOMAIN:name` searched the prefix too, and code then wrote "không thấy" about a name that is in the file. Separate the group from the word.
   - N3: advice to delete or remove without "hãy" passed 4 of 15 times. A sensitive action on this file whose subject is not the program is dropped.
   - N4: code added "(theo thông tin file tự khai)" to a behaviour that the file does not declare. Such a sentence is dropped, not given a source.
   - N5, N6: limit the length of one statement in `read_function` (a hostile function took 66 s); remember a failed Ghidra run by file hash and tool version so that a new chat does not repeat it.
   - N7: "Có vẻ aI", "theo thẻ và ." after card ids are removed, `pushed` logged for a `by_code` step, version in the docstring.
   - Tests for the four guards without one: size limit when a case is opened, a citation of a card that was not shown, cancel just before a tool, SHA-256 comparison when a D9 result is received.
1. Use the case of an existing scan. Never create a second case for the same scan. Case changed, file changed, quarantined or with a pending block request: answer from stored evidence only.
2. Register the string search and read-by-address tools in `dacn/investigation.py::build_detector_backend`, with their own allowlist entries.
3. Reuse of Ghidra results checks the D9 receipt and the tool version, and uses evidence ids of the right case.
   From the review of step A: every reused evidence is compared with the SHA-256 of the file (a changed hash was accepted as `COMMITTED`); the tool version covers `code_view_adapter.py`, `code_rules.py` and the Ghidra toolchain, not only the thin adapters; a stored chat keeps only tool, value and evidence id, and its cards are rebuilt from the case, because an edited session file could show invented evidence.
4. Each question runs in its own process tree with the job pattern of `dacn/investigation_jobs.py`: one question at a time, timeout, cancel, nothing left behind. It never holds the scan lock and never runs together with the old Agent or "Xem sâu" on the same case.
5. Off by default. Setting `research_chat` with an accepted warning; when off, the API refuses.
6. API like `code_view_start`: session token, size limit, scan id only, never a path. Endpoints: ask, cancel, conversation with progress, feedback, setting.
7. Conversation and log under the home folder, removed together with the scan.

Done when: tests for each rule above; detector score and label identical before and after on the same file; scan works with Ollama off; real run from the API on one benign file.

## Step C: dashboard
0. First close what review 3 of step B left open, each with a test.
   - F1: a question must not make a quarantine or block request invalid. The check and the creation of a request share one lock; the child looks for a pending request right before every tool run and then uses stored evidence only. A user who is refused because a question runs is told how to stop it.
   - F2: a passing failure must not remove a tool for good. A success clears the counter; failures of the machine (busy case, no memory, Ghidra not installed) are not stored with the chat; a remembered Ghidra failure expires or can be tried again by the user.
   - F3: the chat may not fill the official case. A limit on the chat's own tool runs per case, well below the size limit of the case; after it, stored evidence only, with the reason. How Node C compares observations is not changed.
   - F5: when a question ends and its case is gone, its chat folder is removed.
   - F4, missing in the API: whether the model is ready before a question is asked; a separate code for not enough memory; why code cannot be read (Ghidra missing, file over 8 MiB, failed before) and a way to try again; the detector line also when a question ends without an answer.
   - "Phân tích sâu hơn" sends the last question again with the wish to look further. The SLM still chooses the tools and may say that nothing more can be found.
   - Off topic: the card about the chosen file (name, folder, downloaded mark) alone never answers what the program does. One general attempt; report the result.
1. Section "Trợ lý AI (nghiên cứu)" on the file page (`webui/js/pages/detail.js`, new `chat.js`), hidden behind the setting, with a plain warning that the AI can be wrong and is not an official recommendation.
2. Suggested questions, real tool progress in plain words, cancel, "Phân tích sâu hơn", evidence on demand, follow-up questions, feedback "Đúng", "Sai", "Khó hiểu" with a note.
3. All file text through `textContent`. No reasoning shown. AI text looks different from the official result and is marked as AI in every case, alerted or not. A step chosen by code (`by_code`) is shown as such.
4. Clear messages: Ollama off, model missing, not enough memory, timeout, Ghidra missing, file over 8 MiB, file changed or quarantined, pending block request.
5. Existing page style; keyboard use and visible focus; no unrelated UI change. The old Agent stays.

Done when: browser run on 2 benign files with 4 follow-up questions each, cancel in the middle, a scan while the AI answers, Ollama off; no console error; screenshots kept out of Git.

## Review after each step
Independent check of the diff against this file, own tests, permissions, prompt injection, data in logs, result integrity, and for step C the real page. FAIL only for High or Critical. Weak model answers are a research limit, not a reason to remove the module. Verdict PASS, FAIL or BLOCKED with evidence.
