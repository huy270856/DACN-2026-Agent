# TASK 13 — kế hoạch thực hiện được Owner duyệt

2026-12-06. Owner đã cho phép triển khai toàn bộ TASK 13 dưới đây; không cần
xin duyệt lại mỗi giai đoạn cùng phạm vi. Không push, merge, reset hay xóa thay
đổi local. Main điều phối Plan → Dev → Review; chỉ High/Critical chặn review,
các lỗi CORE khác vẫn được dev sửa rồi review lại. Tracker này là trạng thái
triển khai, không phải frozen research artifact hay bằng chứng đã hoàn thành.

| Gói | Phạm vi / acceptance chính | Người phụ trách | Trạng thái |
|---|---|---|---|
| 1 | Sửa 4 CORE: mọi planner entry point chặn redirect/proxy và validate URL tại send boundary; cache có digest model/runtime/config thật, không xác minh được thì miss; đính chính AUC không chứng minh feature equality; nhãn TASK 11 theo confirmatory provenance | Dev; Review độc lập | PASS: targeted 168/0/1, main chuyển review PASS |
| 2 | Vertical slice request → native preflight → approval challenge → durable receipt → D9. Typed IDs, transactional operation store, per-file lock, outbox immutable; Node C dedup receipt ID/digest dưới lock, retry không append hoặc tăng revision; late audit không gia hạn OS approval. Owner điều chỉnh sang same-user benign VM lab helper | Main giao Dev, Review trước VM effects | 2A MOCK + 2B readonly review resolved; service/CaseIO/token PARTIAL PARKED. M2 lab helper/source + UI đã nối, core/kit đang review; VM actual confirmation/effect/restore NOT_RUN |
| 3 | Application commands dùng chung UI/CLI; durable jobs/watch; cross-process serialization; bounded queue; cancel có safe boundary; restart thành INTERRUPTED, không tự replay control | Main giao Dev → Review | M1 review PASS; scan/watch/durable AI dùng chung, 120 targeted regression passed; Win32 event→FakeScanner và MOCK_UI browser evidence riêng bên dưới |
| 4 | Unified UI + launcher + native picker; file/folder/watch/AI/results/approval/block/restore/recovery/preflight dùng trọn từ UI; giữ offline assets, CSRF/Origin/CSP, quyền tối thiểu, phân biệt mode thật/mock và outcome verified | Main giao Dev → Review | M1 UI browser MOCK 18 checks PASS; M2 typed lab controls source nối với native helper, dialog/effect VM NOT_RUN; foreground picker dialog vẫn NOT_RUN |
| 5 | Windows VM: benign trước, managed roots trên host sau; toàn bộ flow và AI thật local Ollama; install/reboot/uninstall/recovery evidence, target không thực thi | Dev chạy trong môi trường/quyền Owner cho phép; Review kiểm chứng | NOT_RUN, phụ thuộc gates dưới |

## Gate và giới hạn bắt buộc

- Giữ Node B/Node C/D1–D9 ownership, default-deny, SHA/revision binding,
  UNTRUSTED_CONTENT, budgets; không external LLM, không sample download.
- Không export HMAC key sang web/coordinator. Approval/restore có D8 riêng,
  single-use, authenticated OS subject; browser token không thay OS identity.
- Durable receipt giữ `approved_at_revision` riêng revision commit. Retry receipt
  cũ dùng audit envelope mới khi cần; không tái cấp quyền Windows đã hết hạn.
- Chưa chạy elevation, ACL changes, service install hay native credential flow.
  Trước live phải có backend/protocol/tests/scripts/rollback cụ thể review được,
  preflight capability, VM phù hợp và quyền thực thi tương ứng của phiên.
- Dynamic/REA giữ trong kiến trúc và handoff, không nhận live dynamic đã triển
  khai trong scope này. Detector/model/threshold và frozen results giữ nguyên.
- Human κ/W2 PENDING; malicious raw PE BLOCKED; Tier 2 INSUFFICIENT_DATA /
  NOT_PURSUED; mọi negative/null result giữ nguyên.

## Bằng chứng và trạng thái hiện tại

- Baseline: branch `feat/task13-finalize`, HEAD `18a5b63`; system Python 3.12.10,
  pytest 9.2.0, jsonschema 4.26.0, LightGBM 4.5.0, LIEF 0.15.1, numpy 2.5.4,
  psutil 7.2.2; checkout hiện không có `.venv`. Không cài package.
- Gói 1 đang sửa: `agent/planner.py`, `dacn/mvp.py`, transport/cache tests,
  `research/independent_static_ml/parity_check.py`, `PARITY_CORRECTION.md`,
  `docs/FINAL_REPORT.md`, `docs/CHANGELOG.md`. Frozen JSON không sửa.
- Targeted regression: **168 passed, 0 failed, 1 skipped**, 60,46 s, exit 0.
  Command: `python -m pytest tests/test_task13_transport.py tests/test_task07a_planner.py tests/task10/test_scan_cache.py tests/test_agent.py tests/test_task13_parity_check.py tests/test_task09d_mvp.py evaluation/task06a/tests/test_controls.py evaluation/task06a/tests/test_reviewer_repair.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-p1-regression-d8b471e2 --tb=short`.
  Skip: live Qwen E2E cần Windows + `DACN_AGENT_LIVE=1` + Ollama; chưa bật.
  Unit/mock/local HTTP fixtures, không live inference, không target execution.
  Hai lần chuẩn bị trước gặp temp errors (WinError 5 temp mặc định, rồi WinError 3
  parent `.tmp` chưa có); đã tạo parent riêng trong workspace và chạy lại đầy đủ.
- Cache v2 yêu cầu trusted operator không retarget model, restart/reconfigure
  Ollama trong lúc lookup/scan. Digest/runtime/config là metadata snapshots,
  không phải atomic pin loaded weights; thay đổi A-B-A giữa hai lần đọc không
  loại trừ được. Snapshot trước/sau scan không chứng minh inference deterministic.
  Evaluation vẫn tắt cache. Không có tag-only fallback khi metadata thiếu.
- Regression toàn bộ: NOT_RUN. Native/live/VM validation: NOT_RUN.
- Gói 2A: `python -m pytest tests/test_task13_control.py tests/test_d9_case_bridge.py tests/test_d8_trust_approval.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-control-reg-bf4bd09c --tb=short`: exit 0, **37 passed**, 0 failed/skipped, 2,26 s. Lỗi test đầu đã bắt được auth method MOCK không hợp schema d0-v1; sửa bằng contract MOCK riêng, không nới schema production. Contract/giới hạn: `CONTROL_CONTRACT.md`.
- Sau review CORE Medium, MOCK service đã bị chặn ký legacy response;
  `validate_mock_binding` chỉ kiểm, không nhận key hoặc trả proof. Regression:
  `python -m pytest tests/test_task13_control.py tests/test_d9_case_bridge.py tests/test_d8_trust_approval.py test_case_manager.py test_node_c_hardening.py -k 'not dpapi_key_provider_roundtrip' -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-control-final-a9d102fb --tb=short`: exit 0,
  **73 passed, 1 deselected**, 0 failed/skipped, 3,51 s. Deselected là test DPAPI.
  Lần suite 37 trước có chạy existing DPAPI roundtrip, gồm ACL restriction trên
  file key tạm rồi cleanup; không đổi ACL target/service hoặc elevate. Không
  diễn giải thành zero Windows ACL changes cho lần test đó.
- Probe chỉ đọc: .NET SDK không có (`--list-sdks` rỗng); runtime Core/Desktop
  8.0.24 và compiler .NET Framework64 v4.0.30319 có sẵn; Windows 10.0.26300,
  C: NTFS, token không elevated, session 1; VBoxManage có ở đường dẫn cài chuẩn
  nhưng không trên PATH. CIM/Get-Volume bị access denied; fallback .NET APIs
  đọc được OS version/filesystem. Chưa bật VM.
- Gói 2B: đã compile `response/control/native/Preflight.cs` bằng installed
  Framework csc và thực thi qua `native_client.py` trên inert text fixtures.
  Command cuối: `python -m pytest tests/test_task13_native_preflight.py tests/test_task13_control.py -q -rs -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-native-reviewed-b6425a31 --tb=short`:
  exit 0, **24 passed**, 0 failed/skipped, 3,28 s. Có single-handle hash/ACL,
  AccessCheck đúng current target token, SID khác NOT_RUN, hardlink/reparse,
  protected/drive roots, size budget, unknown operation DENY. Không sửa ACL.
  Helper/client là development readonly preflight, chưa protected broker;
  auth/IPC/native apply/restore/install/reboot/recovery vẫn NOT_IMPLEMENTED /
  NOT_RUN. Giới hạn hash-before-launch/output capture: `NATIVE_PREFLIGHT.md`.
- Gói 3A regression: `python -m pytest tests/test_task13_launcher.py tests/test_task13_product.py tests/test_task12_web.py tests/test_task12d_web.py tests/test_task12_fast.py tests/test_task09d_mvp.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-product-final-3a91f6d0 --tb=short`: exit 0,
  **104 passed, 0 failed/skipped**, 2 existing SyntaxWarnings, 96,79 s.
  Launcher sau guard JSON object: 5 passed, 2,20 s (`.tmp/task13-launcher-final-013a948c`).
  Các finding queue/selections bound, bounded selection read, FAST/FULL error mode,
  CLI legacy delegation, readiness identity/no redirects đã sửa và main chuyển
  source review RESOLVED. Command/contracts/giới hạn: `PRODUCT_COMMANDS.md`.
  Node syntax checks 3 JS files PASS; không gọi đó là visual/accessibility QA.
- Browser Playwright `browser_navigate` local synthetic fixture treo 468 s rồi
  bị abort, không có snapshot/page result: E2E/visual QA NOT_RUN. Server fixture
  PID 15672/session 22463 đã xác minh đúng script rồi dừng. Không retry browser
  hoặc cài tool để giữ tiến độ các gói độc lập.
- Gói 2C1: actual C# service/IPC, DPAPI custody/private isolated Python worker,
  native CredUI/Windows LogonUser exact SID và typed immutable request source;
  client SCM/PID/SID/image attestation trước credentials. Native production path
  không còn unconditional startup stub, nhưng chưa install/start trên host/VM.
  Effect luôn `NOT_AVAILABLE`, không diễn giải `APPROVED_NATIVE_NO_EFFECT` là block.
  `NATIVE_CONTROL_INSTALL.md` ghi contracts/kit/gates. Command boundary cuối:
  `python -m pytest tests/test_task13_live_control.py tests/test_task13_native_install_guards.py tests/test_task13_native_ipc.py tests/test_task13_native_preflight.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-native-2c1-final-a591d2 --tb=short`:
  exit 0, **51 passed, 0 failed/skipped**, 26,11 s. Có actual native compile,
  DEV readonly pipe, pure ACL/partial-secret fixtures và synthetic private domain;
  không production login/effects. 3 PowerShell kit scripts parse PASS; direct
  Build-Control.ps1 bị host execution policy, chưa bypass/đổi policy.
- Engineering completion toàn TASK 13: IN_PROGRESS. Research completion:
  PARTIAL như trước; sửa code/config không tạo kết quả nghiên cứu mới.

## Quy tắc cập nhật

### Điều chỉnh ưu tiên của Owner — M1 trước, native cũ PARKED

- Owner yêu cầu dừng mở rộng service/CaseIO/token architecture. Giữ toàn bộ
  source đang làm; các lớp native service, callback IO và token handoff là
  **PARKED / PARTIAL / non-release**, không phải đường chạy của UI thông thường.
  Các con số 2C1 phía trên là kiểm tra từng boundary ở snapshot cũ, không chứng
  minh integration hiện tại hoặc service/control đã hoạt động. Không install,
  credential prompt, thực thi target hay target ACL change trong M1.
- M1-WATCH đã nối UI → API v2 → WatchManager → UserJobs dùng chung với scan;
  watch chỉ quan sát, mỗi file được xếp hàng riêng. Tối đa hai watch jobs chờ/chạy;
  tác vụ thủ công được lấy trước watch job kế tiếp. Có stop, counter riêng cho
  observation queue và application queue, lỗi watcher, reload và restart thành
  INTERRUPTED; không tự bật lại. CLI watch không giữ heavy lease suốt phiên.
- Regression hữu hạn: `python -m pytest tests/test_task13_watch_jobs.py tests/test_task13_product.py tests/test_task12_web.py tests/test_task12d_web.py tests/task10/test_cli_contracts.py tests/task10/test_watch_stop.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-m1-watch-handoff-final-bda4e2 --tb=short`:
  exit 0, **98 passed, 0 failed/skipped**, 2 existing SyntaxWarnings, 22,47 s.
  Bảy test watch mới dùng fake observation producer/scanner, không phải chứng
  cứ Win32 watcher live. Trước đó 96/2 rồi 97/1 đã phát hiện guard import layering;
  runner được chuyển vào `dacn/investigation_jobs.py`, web chỉ export tương thích,
  giữ core không import web. Không che hai lần lỗi bằng rerun riêng failures.
- HTTP watch bổ sung: `python -m pytest tests/test_task13_product.py::test_watch_http_routes_keep_security_guards_and_persist_stop -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-watch-http-ace490 --tb=short`:
  exit 0, **1 passed**, 0 failed/skipped, 0,20 s. Real loopback HTTP với fake
  producer; kiểm Host/Origin/token/schema, idempotency và persisted STOPPED.
- M1b durable AI đã có queue/runner dùng chung, domain report verification và
  UI polling; đang bổ sung kiểm tra độc lập trước bàn giao. Live Qwen NOT_RUN.
  Browser/visual/accessibility E2E và actual Win32 watch flow vẫn NOT_RUN.
- M2 hướng lab helper cùng user được Planner chốt sau M1; chưa thực hiện như
  một native control đã hoạt động. Engineering toàn TASK 13: IN_PROGRESS.
  Research completion giữ PARTIAL; không đổi detector, model, threshold hoặc
  kết quả nghiên cứu âm/frozen artifact.

### M1 bàn giao engineering — evidence mới nhất

- Source review watch lifecycle/counters và M1b SHA/report/history findings đã
  được main chuyển Review và báo RESOLVED/PASS. Native service path vẫn PARKED.
- Consolidated command: `python -m pytest tests/test_task13_ai_jobs.py tests/test_task13_watch_jobs.py tests/test_task13_product.py tests/test_task12_web.py tests/test_task12d_web.py tests/task10/test_cli_contracts.py tests/task10/test_watch_stop.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-m1-consolidated-710cef --tb=short`:
  exit 0, **120 passed, 0 failed/skipped**, 2 existing SyntaxWarnings, 25,77 s.
  Bao gồm HTTP routes/security, queued/running cancel, durable reload, stale
  revision, CLI synthetic reports/timeout và missing/UNAVAILABLE/malformed/
  wrong-algorithm/mismatched SHA reject. Bad artifacts giữ nguyên, API unreadable
  và hiển thị valid history; lookup AI theo case không phụ thuộc cửa sổ 100 jobs.
- Watch-specific: 8 passed, 2,77 s, `.tmp/task13-winwatch-inert-752c04`;
  bảy fake producer tests, **một actual ReadDirectoryChangesW** nhận file inert
  do repo tạo → durable queue → fake scanner. Không phải detector/live AI proof.
- Chrome CDP: `node evaluation/task13/browser_m1.cjs C:\src\DACN-2026-Agent\.tmp\task13-browser-m1-64bd3e run3`:
  exit 0, **18 checks PASS**, 0 fail, track **MOCK_UI**. Kết quả/ảnh ở
  `.tmp/task13-browser-m1-64bd3e/run3/{result.json,desktop-watch.png,desktop-result.png,desktop-result-light.png,narrow-reduced-motion.png}`.
  Riêng run2 17 PASS; lượt đầu FAIL sau 3 checks vì harness chưa chờ DOM reload,
  được giữ artifact ở output root. Chạy lại toàn flow bằng profile mới, không
  chỉ rerun lỗi. Kiểm psutil: fixture19656/Chrome18228 của run3 đã thoát.
- Native picker dialog, screen reader audit, live Qwen và real block/restore
  chưa kiểm trong M1. Không suy diễn MOCK_UI thành autonomous/research PASS.
  M1 source được đóng batch để chuyển milestone lab helper theo Planner;
  engineering toàn TASK 13 vẫn IN_PROGRESS, research vẫn PARTIAL.
- Host static readiness: `python -m dacn --home C:\src\DACN-2026-Agent\.tmp\task13-host-fast-027a69 scan --fast --file C:\Windows\System32\notepad.exe`:
  exit 0, actual benign Windows PE read-only smoke, scan `SCAN-7a6b8d6bf85a470e`,
  case `CASE-a75bfe2b744d4c3fac2dc33c63b99d03`, COMPLETED / benign / NO_ALERT /
  MONITOR, agent DEFERRED, t0_missing=[], latency 8,97 s. Model SHA verified
  `5db192ec1bda850d0e1873af705b57d05aad414aa35e8520c8315ece1c509609`, 2381 features.
  Không chạy target. Đây là một smoke, không phải nghiên cứu confirmatory mới.
- Live AI readiness BLOCKED_ENV: local GET `/api/version` tại 127.0.0.1:11434,
  bounded3s/no proxy/no redirect, trả WinError10061 connection refused cả sandbox
  và require_escalated retry (exit1/2,60s). `_ollama_identity` trả null. Không
  inference, pull, đổi model hoặc tự start/kill Ollama. Không chặn công việc M2
  độc lập; live Qwen vẫn NOT_RUN đến khi runtime local có sẵn.

### M2 source / kit handoff và local Qwen readiness mới

- M2 same-user route đã nối native LabMain/NativeNtfs + Python lab store/D8/D9
  + fixed UI/API commands. Source versions/giới hạn/gate và lệnh UI-driven VM
  nằm trong `LAB_NATIVE_RUNBOOK.md`; không đưa service/CaseIO path cũ vào release.
  READY dùng existing START_INVESTIGATION CAS qua D9, sau native lab preflight;
  post-transition revision bind, stable event/retry không append lần hai.
- Final targeted regression hiện tại: `python -m pytest tests/test_task13_lab.py tests/test_task13_lab_native.py tests/test_task13_native_preflight.py tests/test_task13_native_effects.py tests/test_task13_control.py tests/test_d9_case_bridge.py tests/test_d8_trust_approval.py test_case_manager.py test_node_c_hardening.py tests/test_task13_ai_jobs.py tests/test_task13_watch_jobs.py tests/test_task13_product.py tests/test_task12_web.py tests/test_task12d_web.py tests/task10/test_cli_contracts.py tests/task10/test_watch_stop.py -k 'not dpapi_key_provider_roundtrip' -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-m1m2-final-8fc61a --tb=short`:
  exit 0, **249 passed, 0 failed/skipped, 1 deselected**, 2 existing SyntaxWarnings,
  45,13 s. Deselected existing DPAPI temp-key ACL roundtrip. Includes actual
  compiler/framing/readonly identity + descriptor policy; ACL effects use
  HOST_FAKE_OS. Actual FAST benign copy→READY→manual transition→FakeOS→D9 checked.
- Kit `Prepare-LabVm.ps1`/`Verify-LabVm.ps1` parse PASS, execution NOT_RUN;
  register có explicit benign-manifest SHA, fresh root/output, no overwrite,
  no elevation/service/ACL repair. UI drives native confirmation/apply/restore;
  Verify harness chỉ direct-launch đúng pinned benign fixture và control.
- Local source transfer snapshot **211 text source files**, không Git publish:
  `.tmp/task13-lab-source-20261206-7e31a2/source.zip`, SHA
  `8e4162d510dc1df56ff137d979930f6873d686c874bdd50267a5318bf7d2f8e3`;
  manifest SHA `10ef5916d02ba85ddeb425a4b53d4c63104ebefaef5afb70088e4f2ded187399`.
  Excludes model weights, samples/PE, runtime/.tmp, secrets/env/keys, Git and
  coding-agent config/skills. All included paths/bytes listed in manifest.
  Snapshot is uncommitted local source; future code fixes require NEW snapshot.
- Owner/main tiếp tục cho phép start local runtime đã cài: tool approval cụ thể
  đã cấp; own Ollama serve PID22232, bind127.0.0.1:11434, logs/PID
  `.tmp/task13-ollama-runtime-b2104f`. Version0.40.16, local qwen3.5:4b digest
  `d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04`;
  không pull/install/model/budget change, không kill user runtime.
- **DEV / real local Qwen**, một benign notepad case: command
  `python -m dacn --home C:\src\DACN-2026-Agent\.tmp\task13-host-fast-027a69 investigate --case-id CASE-a75bfe2b744d4c3fac2dc33c63b99d03`:
  exit0 pipeline COMPLETED nhưng domain **FINISHED_FLAGGED**, latency66,359s,
  failure=null. Detector benign raw0,002958/threshold0,8322; Agent CONFLICTS /
  STRUCTURE SUSPICIOUS / MANUAL_REVIEW / MEDIUM. Sáu T0 SUCCESS. Giữ negative;
  không gọi đây là semantic/research PASS. Raw report
  `.tmp/task13-host-fast-027a69/reports/CASE-a75bfe2b744d4c3fac2dc33c63b99d03-v5-3ee96cea.json`
  (+markdown) giữ nguyên. M1 durable runner maps FINISHED_FLAGGED to PARTIAL.
- M2 engineering source: awaiting independent final review; actual native
  confirmation/ACL apply/restore/launch trên VM NOT_RUN. Native host disabled
  by VM guard. Research completion vẫn PARTIAL; frozen negative artifacts không sửa.
- Handoff closure cập nhật (thay snapshot211 cũ, vẫn giữ lịch sử):
  `.tmp/task13-lab-source-closure-20261206-c295ae/source.zip`, **195 active source**
  members, ZIP SHA `25d534930ec1fa06ed3782a6a8d5c8b1819180ca028f623d13368ac567b73c0e`,
  manifest SHA `b9e9ba21e59b5344667a4eb3a5ee3a926423881b7eab7c871938837c1a6c6177`.
  Chỉ ba C# LabMain/NativeNtfs/Preflight; có local runtime evaluation import
  closure/ancestor init, không evaluator data hoặc service/CaseIO/token kit.
  Fresh verify/extract 195 members PASS; `python -I -B evaluation/task13/source_handoff.py smoke --root C:\src\DACN-2026-Agent\.tmp\task13-handoff-extracted-c295ae --build-output C:\src\DACN-2026-Agent\.tmp\task13-handoff-compile-c295ae`:
  exit0, IMPORT_RESOURCE_COMPILE_PASS, 11 modules / 32 schemas / 13 assets;
  no network/inference/effects. Verify tests command
  `python -m pytest tests/test_task13_source_handoff.py -q -p no:cacheprovider --basetemp C:\src\DACN-2026-Agent\.tmp\task13-source-handoff-tests-14d1b3 --tb=short`:
  exit0, **14 passed**, 0 failed/skipped, 0,76s. Independent pin and handoff
  steps in `LOCAL_SOURCE_HANDOFF.md` (outside ZIP; source snapshot unchanged).

Dev ghi lệnh/count pass/fail/skip và file thay đổi mỗi gói; main chuyển diff và
evidence cho Review. Chỉ đánh dấu PASS khi có kiểm chứng đúng mục tiêu. Nếu
thiếu quyền hoặc môi trường, ghi blocker cụ thể và tiếp tục phần độc lập được
phép; không thu hẹp toàn TASK 13 thành chỉ bốn sửa CORE.
