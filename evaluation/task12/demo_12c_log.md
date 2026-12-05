# Log demo 12C (chạy thật, 2026-12-05)

Máy DEV Windows 11, Python 3.12, Ollama 0.40.16 trên 127.0.0.1, model qwen3.5:4b. File thử: bản sao `notepad.exe` của Windows, đổi tên `ghi-chu.exe`, đặt trong lab. Tên tài khoản Windows được thay bằng `<user>`. Đường dẫn home/lab ngoài repo được thay bằng `<home>` và `<lab>`. Chặn là mock: SHA-256 của file trước và sau bằng nhau (2d0b3948c1edc5c6…).

## 1. watch --fast (CLI)
```
python -m dacn --home <home> watch --fast --dir <lab> --lab-root <lab> --duration 25
watching <lab> for 25 s (Ctrl+C to stop)
{
  "path": "<lab>\\ghi-chu.exe",
  "case_id": "CASE-5fc55106309848deafc7105592af8000",
  "scan_mode": "FAST_T0",
  "overall_status": "COMPLETED",
  "detector_verdict": "benign",
  "agent_proposed_action": null,
  "effective_action": "MONITOR",
  "prevention_request": null,
  "latency_s": 6.52,
  "watch_latency_ms": 62.0
}
{
  "scanned": 1,
  "metrics": {
    "events_emitted": 2,
    "events_coalesced": 1,
    "events_deduped": 0,
    "filtered_non_pe": 0,
    "filtered_out_of_scope": 0,
    "candidates_enqueued": 1,
    "candidates_delivered": 1,
    "dropped_queue_full": 0,
    "watcher_overflows": 0,
    "retry_attempts": 0,
    "retry_exhausted": 0,
    "errors": 0,
    "queue_peak": 1,
    "pending_at_stop": 0,
    "debounce_flushed_at_stop": 0,
    "sink_errors": 0
  }
}
```

## 2. Dashboard và "Nhờ AI điều tra" (trình duyệt, Qwen thật)
```
python -m dacn --home <home> dashboard --port 8765 --demo-replay
Bấm "Nhờ AI điều tra" lúc 05:54:38Z; trang hiện kết quả sau 70 s (tính cả lúc mở trang).
Báo cáo: reports/CASE-5fc55106309848deafc7105592af8000-v5-f7d28126.json; đề xuất cuối: MONITOR
```

## 03_request (CLI)
```json
{
  "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
  "confirm_code": "123bdab7",
  "expires_at": "2026-12-05T06:06:14.017402+00:00",
  "requester": "USER",
  "lab_relative_path": "ghi-chu.exe"
}
```

## 04_approve_mock (CLI)
```json
{
  "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
  "approver": "<user>",
  "same_subject_approval": true,
  "mode": "mock",
  "results": [
    {
      "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
      "status": "PLANNED",
      "reason_code": "DRY_RUN_NO_WINDOWS_CHANGES",
      "timestamp": "2026-12-05T05:56:20.666539+00:00",
      "operation": "plan_block",
      "evaluation_type": "MOCK",
      "live_execution_verified": false,
      "policy_state": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
      "rollback_reference": null,
      "audit_metadata": {
        "sequence": 1,
        "durability": "SQLITE_TRANSACTION_MOCK_ONLY"
      },
      "plan": {
        "plan_id": "8b31ae93e3d6ca3474527448baed3bb327210c7bf70d39f4c93d8e8e92a976a7",
        "identity": {
          "target_ref": "ghi-chu.exe",
          "sha256": "2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f",
          "size": 360448,
          "pe_check": "HEADER_ONLY_NOT_EXECUTED"
        },
        "backend": "IN_MEMORY_MOCK",
        "base_policy_digest": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        "operation": "ADD_OWNED_RULE_ONLY",
        "scope": "MOCK exact relative path + byte SHA256; no Windows policy generated",
        "windows_rule_hash": "UNKNOWN_AUTHENTICODE_HASH_REQUIRED",
        "windows_policy_baseline": {
          "status": "UNKNOWN_NOT_BOUND",
          "deployable": false
        },
        "policy_delta_proposal": {
          "backend": "AppLocker",
          "collection": "Exe",
          "action": "Deny",
          "subject_sid": null,
          "subject_status": "TEST_USER_NOT_SELECTED",
          "condition": "FileHash_Authenticode",
          "authenticode_hash": null,
          "target_byte_sha256": "2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f",
          "scope_warning": "Same Authenticode hash copies may match outside lab",
          "replace_existing_policy": false,
          "change_collection_mode": false
        },
        "live_gates": [
          "APPROVED_VM",
          "REHEARSED_RECOVERY",
          "TRUSTED_AUTHORIZATION",
          "EFFECTIVE_AND_LOCAL_POLICY_REVIEW",
          "EXACT_SUBJECT_AND_RULE_IDENTITY",
          "VALIDATED_OWNED_RULE_ROLLBACK"
        ],
        "rollback": "MOCK remove only owned rule; live recovery NOT_VALIDATED"
      }
    },
    {
      "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
      "status": "MOCK_APPLIED",
      "reason_code": "SIMULATED_RULE_ADDED",
      "timestamp": "2026-12-05T05:56:20.673254+00:00",
      "operation": "apply_block",
      "evaluation_type": "MOCK",
      "live_execution_verified": false,
      "policy_state": "ad884d4b96b9b2ee13471974c6b5aad1486546bfc4b33f26d3994861d6b4a027",
      "rollback_reference": "8b31ae93e3d6ca3474527448baed3bb327210c7bf70d39f4c93d8e8e92a976a7",
      "audit_metadata": {
        "sequence": 2,
        "durability": "SQLITE_TRANSACTION_MOCK_ONLY"
      },
      "identity_before": {
        "target_ref": "ghi-chu.exe",
        "sha256": "2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f",
        "size": 360448,
        "pe_check": "HEADER_ONLY_NOT_EXECUTED"
      },
      "identity_after": {
        "target_ref": "ghi-chu.exe",
        "sha256": "2d0b3948c1edc5c6a1d1f3e3658613252cfbbfa1b98b46cb7cc8e5bf2efb158f",
        "size": 360448,
        "pe_check": "HEADER_ONLY_NOT_EXECUTED"
      },
      "policy_before": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
    },
    {
      "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
      "status": "MOCK_VERIFIED",
      "reason_code": "SIMULATION_ONLY_NOT_EXECUTION_PROOF",
      "timestamp": "2026-12-05T05:56:20.680364+00:00",
      "operation": "verify_block",
      "evaluation_type": "MOCK",
      "live_execution_verified": false,
      "policy_state": "ad884d4b96b9b2ee13471974c6b5aad1486546bfc4b33f26d3994861d6b4a027",
      "rollback_reference": "8b31ae93e3d6ca3474527448baed3bb327210c7bf70d39f4c93d8e8e92a976a7",
      "audit_metadata": {
        "sequence": 3,
        "durability": "SQLITE_TRANSACTION_MOCK_ONLY"
      }
    }
  ]
}
```

## 05_rollback (CLI)
```json
{
  "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
  "by": "<user>",
  "result": {
    "request_id": "APR-b29795adda3d0da58f9d2f69330302a3",
    "status": "MOCK_ROLLED_BACK",
    "reason_code": "OWNED_SIMULATED_RULE_REMOVED",
    "timestamp": "2026-12-05T05:56:20.947261+00:00",
    "operation": "rollback_block",
    "evaluation_type": "MOCK",
    "live_execution_verified": false,
    "policy_state": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "rollback_reference": "8b31ae93e3d6ca3474527448baed3bb327210c7bf70d39f4c93d8e8e92a976a7",
    "audit_metadata": {
      "sequence": 4,
      "durability": "SQLITE_TRANSACTION_MOCK_ONLY"
    },
    "policy_before": "ad884d4b96b9b2ee13471974c6b5aad1486546bfc4b33f26d3994861d6b4a027"
  }
}
```

## Nhật ký dashboard (/api/v1/activity, giờ UTC)
```
2026-12-05T05:56:20 PREVENTION Đã hoàn tác chặn (mô phỏng)
2026-12-05T05:56:20 PREVENTION Đã duyệt và chặn (mô phỏng)
2026-12-05T05:56:14 PREVENTION Có yêu cầu chặn từ người dùng, chờ duyệt
2026-12-05T05:55:48 INVESTIGATION AI điều tra xong: Chỉ cần theo dõi
2026-12-05T05:54:11 SCAN Quét file: Chưa thấy cảnh báo
```
