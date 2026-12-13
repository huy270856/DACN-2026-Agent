# Phiếu điều tra tĩnh (investigation-v5.2)

Kết luận detector: BENIGN (raw score 0.034377, không phải xác suất, threshold 0.6343)  
Nhận định của Agent: NOT_INFORMATIVE (bằng chứng tĩnh không đủ để nhận định)  
Đề xuất hành động (CHƯA thực thi, cần người quyết định): MONITOR  
Trạng thái điều tra: FINISHED_FLAGGED  
Bộ phát hiện EMBER2024 (ngưỡng threshold-2024-v2, mốc FPR 1% trên tập test chính thức): kỳ vọng báo nhầm khoảng 1% file sạch, riêng file .NET khoảng 2,5%; trên 134 file sạch của TASK 14 (DEV) có 5 file bị báo nhầm. Nhận định của Agent chưa được chứng minh là lọc được báo nhầm.

---

## Phán đoán theo nhóm (model gán nhãn, đồng thuận k lần; không phải dữ kiện)
- Cấu trúc PE: COMMON_IN_BENIGN (thường gặp ở phần mềm lành tính) — đồng thuận 3/3 — refs: F2 = {"rule": "GEN_NO_SIGNATURE", "observed": {"has_signature": false}, "meaning": "no embedded Authenticode signature; system files may be catalog-signed (catalog s; F3 = {"rule": "STR_URLS", "observed": {"count": 1}, "meaning": "printable strings contain URL-like substrings (count)"}; F1 = {"rule": "SEC_NAME_UNUSUAL", "observed": {"section": "fothk"}, "meaning": "section name is empty or not in the v1 list / Microsoft PE Format special sections"}
- Import: COMMON_IN_BENIGN (thường gặp ở phần mềm lành tính) — đồng thuận 3/3 — refs: I25 = {"literal": "USER32.dll!PostQuitMessage"}; I26 = {"literal": "USER32.dll!BeginPaint"}; IMPT1 = {"kind": "imports_summary", "total_entries": 340, "dll_count": 56, "note": "declared imports are static capability, not runtime behavior"}; I27 = {"literal": "USER32.dll!EndPaint"}; I28 = {"literal": "USER32.dll!FillRect"}; I29 = {"literal": "USER32.dll!DrawTextW"}
- Chuỗi (UNTRUSTED_CONTENT): COMMON_IN_BENIGN (thường gặp ở phần mềm lành tính) — đồng thuận 3/3 — refs: S1 = {"category": "REGISTRY", "encoding": "UTF16LE", "run_key": false, "value": "Software\\Microsoft\\Notepad", "truncated": false, "trust_level": "UNTRUSTED_CONTENT; S2 = {"category": "REGISTRY", "encoding": "UTF16LE", "run_key": false, "value": "Software\\Microsoft\\Notepad\\DefaultFonts", "truncated": false, "trust_level": "UNT; S4 = {"category": "URL", "encoding": "UTF16LE", "run_key": false, "value": "https://go.microsoft.com/fwlink/?LinkId=834783", "truncated": false, "trust_level": "UNTR; S5 = {"category": "URL", "encoding": "UTF16LE", "run_key": false, "value": "https://go.microsoft.com/fwlink/p/?linkid=838060", "truncated": false, "trust_level": "UN; S7 = {"category": "IP", "encoding": "ASCII", "run_key": false, "value": "version=\"5.1.0.0\"", "truncated": false, "trust_level": "UNTRUSTED_CONTENT"}; S8 = {"category": "IP", "encoding": "ASCII", "run_key": false, "value": "version=\"6.0.0.0\"", "truncated": false, "trust_level": "UNTRUSTED_CONTENT"}
- Chữ ký / nhà phát hành: BENIGN_EXPLANATION (có giải thích lành tính) — đồng thuận 2/3 (có bất đồng) — refs: SIG1 = {"status": "VALID", "signature_type": "CATALOG", "signer": "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", "issuer": "CN=Microso; VER1 = {"CompanyName": "Microsoft Corporation", "ProductName": "Microsoft® Windows® Operating System", "OriginalFilename": "NOTEPAD.EXE", "FileDescription": "Notepad",
- Vị trí file / MOTW: COMMON_IN_BENIGN (thường gặp ở phần mềm lành tính) — đồng thuận 3/3 — refs: LOC1 = {"location_bucket": "SYSTEM_DIR", "file_name": "notepad.exe"}

## Đề xuất hành động (CHƯA thực thi)
- Agent đề xuất: MONITOR (rủi ro model đánh giá: MEDIUM)
- Sau policy action-policy-v2.1: **MONITOR** — cần người quyết định; không thực hiện cách ly.
  - detector=benign; J={'STRUCTURE': 'COMMON_IN_BENIGN', 'IMPORTS': 'COMMON_IN_BENIGN', 'STRINGS': 'COMMON_IN_BENIGN', 'SIGNATURE_PUBLISHER': 'BENIGN_EXPLANATION', 'LOCATION_CONTEXT': 'COMMON_IN_BENIGN'}; agent_proposed=MONITOR; signature=VALID
  - flags v5-flag-classes-1: blocking=[] advisory=['free_text_absence_rejected']
  - effective=MONITOR

## Cờ của verifier/J (v5-flag-classes-1)
- BLOCKING (buộc MANUAL_REVIEW): (không có)
- ADVISORY (chỉ ghi chú, không hạ đề xuất): free_text_absence_rejected

---

# Báo cáo điều tra tĩnh (investigation-v4.2, do trusted code dựng từ các trường có cấu trúc)

**Câu hỏi:** Does the available static evidence about this file support, conflict with, or say nothing about the static detector's prediction? State what is observed, what is not, and what remains unknown.

**Trạng thái trả lời (model chọn):** Trả lời một phần

**Detector (ngữ cảnh, không phải bằng chứng):** nhãn benign, raw score 0.03437745457067394 (KHÔNG phải xác suất). Model đánh giá bằng chứng tĩnh không cho thêm thông tin về nhãn này.

## Phát hiện (nguyên văn do model viết)
- [OBSERVED] "Static evidence shows an unusual section name (SEC_NAME_UNUSUAL)." — nguồn: F1 = SEC_NAME_UNUSUAL {"section": "fothk"} *(model-authored)*
- [OBSERVED] "Static evidence shows standard GUI and WinRT import symbols." — nguồn: I25 = USER32.dll!PostQuitMessage, I30 = USER32.dll!DrawFocusRect, I47 = USER32.dll!GetForegroundWindow *(model-authored)*
- [OBSERVED] "Static evidence shows Microsoft registry keys and URLs in strings." — nguồn: S1 = REGISTRY:Software\Microsoft\Notepad, S4 = URL:https://go.microsoft.com/fwlink/?LinkId=834783 *(model-authored)*

## Khẳng định vắng mặt (đã kiểm theo ledger)
- (không có khẳng định vắng mặt nào được chấp nhận)

## Nội dung bị loại (không phải dữ kiện; PLAN §2 mục 4)
- "Static evidence shows no embedded Authenticode signature." — lý do: statement dạng phủ định/vắng mặt không được phép trong investigation-v4.2; absence chỉ hợp lệ qua absence_claims đã kiểm theo ledger
- "The lack of signature and unusual section name may conflict with a benign prediction, though the detector's specific rule mapping is not visible." — lý do: statement dạng phủ định/vắng mặt không được phép trong investigation-v4.2; absence chỉ hợp lệ qua absence_claims đã kiểm theo ledger

## Câu hỏi còn mở (model viết; lý do theo enum)
- "Whether the lack of signature and unusual section name conflicts with the benign prediction" — không xác định được bằng phân tích tĩnh (NOT_STATIC_DETERMINABLE)
- "Verification of all string contents for malicious intent" — chưa đủ bằng chứng (INSUFFICIENT_EVIDENCE)

## Phạm vi đã xem / chưa xem (trusted ledger)
- Q1: chỉ mục DLL của bảng import — đã đọc hết
- Q2: toàn bộ entry của USER32.dll (32/87) — CHƯA đọc hết
- Mọi phần khác của bảng import: CHƯA xem.

## Bằng chứng còn thiếu (model viết)
- "Detector rule mapping for SEC_NAME_UNUSUAL and GEN_NO_SIGNATURE"
- "Full string analysis to verify all URLs are benign Microsoft links"

## Bước kiểm chứng tiếp theo (model viết)
- "Query strings for any suspicious domains or IPs not listed in summary"
- "Check if there are other structural anomalies beyond F1 and F2"

_Khai báo import là capability tĩnh, không phải hành vi runtime. Báo cáo này không thực thi hay cách ly (containment) gì._

---

Đề xuất (trusted action-policy-v2.1, không containment):

```json
{
  "policy": "action-policy-v2.1",
  "agent_proposed_action": "MONITOR",
  "action": "MONITOR",
  "suspicious_groups": [],
  "grounded_suspicious_groups": [],
  "derivation": [
    "detector=benign; J={'STRUCTURE': 'COMMON_IN_BENIGN', 'IMPORTS': 'COMMON_IN_BENIGN', 'STRINGS': 'COMMON_IN_BENIGN', 'SIGNATURE_PUBLISHER': 'BENIGN_EXPLANATION', 'LOCATION_CONTEXT': 'COMMON_IN_BENIGN'}; agent_proposed=MONITOR; signature=VALID",
    "flags v5-flag-classes-1: blocking=[] advisory=['free_text_absence_rejected']",
    "effective=MONITOR"
  ],
  "requires_human_decision": true,
  "execution_status": "NOT_EXECUTED",
  "flag_classes": {
    "version": "v5-flag-classes-1",
    "advisory": [
      "free_text_absence_rejected"
    ],
    "blocking": [],
    "unknown_as_blocking": []
  }
}
```
