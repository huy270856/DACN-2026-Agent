# TASK 09C rev 2 — validation `--agent-mode v5` (investigation-v5.1), real Qwen

## Đăng ký trước (commit trước khi chạy)
- **Code:** commit trước file này. J config `investigation-v5.1-config-3` (k=3, temperature J 0.7, seed 42/1051/2060). F1/F2 temperature 0.1. Policy `action-policy-v2`, flag classes `v5-flag-classes-1`.
- **Quy trình:** mỗi file chạy 1 lần qua `python -m dacn --home evaluation/task09c/runtime/home_rev2 investigate --file <PE> --agent-mode v5`. Sau khi thấy kết quả thì không chỉnh gì thêm, không chạy lại riêng các file lỗi.
- **Kind:** DEV, Real Qwen inference (`qwen3.5:4b`). Track RAW_PE_E2E. Tất cả là file lành tính, chưa có grading.
- **10 PE lành tính mới,** không trùng với bất kỳ file nào đã dùng ở 09A, 09B hoặc 09C rev 1:

| # | Path | Size | SHA-256 |
|---|---|---|---|
| 1 | C:\Program Files\7-Zip\7z.exe | 574464 | dc0493429fe28136fcb177a0e77c9875cbb3b0bff5f2f8eeba4df302e98cef76 |
| 2 | C:\Program Files\CPUID\CPU-Z MSI\cpuz.exe | 6472424 | 7d50c0f2a08ca595b98395a05f10547e47720bde66c023302a0dfa85baeca5e5 |
| 3 | C:\Program Files\Git\cmd\git.exe | 43352 | 78211c7ed73988da93a6d8a33d47ec6187f464d7ea2a9a00c182bbd7a1ecf30f |
| 4 | C:\Program Files\LocalSend\localsend_app.exe | 220896 | cac245d2f7c291195b4e9281f8828a3b32e50898ec1e1ce41f0817ea54e5afac |
| 5 | C:\Program Files\Oracle\VirtualBox\VBoxManage.exe | 2601824 | 178e016ed38cb6e369a5c17c6c960c176674b9c864030d8ce0ad2867613becff |
| 6 | C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe | 1691248 | 0f0a5352c50d4701d629e7c88a7a45632e76217bdc8e21569af5d2ab3c345817 |
| 7 | C:\Program Files\dotnet\dotnet.exe | 157960 | 70bea8fcb3f76bc21637e4b0e889865852c4a51476822017d1c537785795817f |
| 8 | C:\Windows\System32\tar.exe | 92264 | a3ac62fd4cdf619a7c53f71ca3fe5fb42f72020975670ff29afe3603f6416a8e |
| 9 | C:\Windows\System32\fc.exe | 49152 | f4d29fd93794e50a6740b9692da5dcad119d0f5a68a812357497c69ed6496ce3 |
| 10 | C:\Windows\SysWOW64\find.exe (PE32) | 15360 | 74d5471785856875183c8c8a2aa4c9220731e8e15462f610287910b34f4a889c |
| 11 | svchost.exe giả (09B: copy notepad, MOTW ZoneId=3, runtime gitignored) | — | SHA của notepad hiện tại |

## Kết quả
**Trạng thái: PAUSED / NOT_RUN.** Validation đã bắt đầu theo đúng danh sách trên. Sau đó Owner đổi ưu tiên sang TASK 07D, nên tôi dừng giữa chừng (TaskStop và kill tiến trình đang chạy file #6). Lúc dừng đã có 5/11 run xong. Các run này **không được đọc, không được phân tích và không được dùng**; chúng nằm trong `runtime/home_rev2` (gitignored).

Khi làm tiếp: chạy lại **toàn bộ 11 file** vào một thư mục home mới, không dùng lại 5 run dở. Danh sách file và config đăng ký ở trên giữ nguyên.
