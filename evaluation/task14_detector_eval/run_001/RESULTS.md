# TASK 14 — Kết quả EMBER2018 vs EMBER2024 (detector tĩnh)

**Lần chạy hoàn chỉnh đầu tiên là kết quả chính; nếu có chạy lại phải báo cả hai.**

**Loại bằng chứng:** RAW_PE_E2E, chỉ phân tích tĩnh (không chạy mẫu). Nhãn malware lấy từ MalwareBazaar (signature/first_seen), **chưa xác minh độc lập**. Nhãn benign = Owner tải từ trang chính thức của hãng. **DEV/diagnostic, không phải confirmatory.**

Protocol: `task14-v1.1` · script `task14-analyze-v1.1`

Tham số khớp mặc định của protocol (không có LỆCH PROTOCOL).

## Tham số và nguồn dữ liệu thực tế

| Mục | Giá trị |
|---|---|
| build_corpus parameters | `{"min_first_seen": "2025-01-01", "cap": 20, "max_bytes": 67108864, "dual_use_families": ["ConnectWise", "ScreenConnect", "AnyDesk", "TeamViewer", "NetSupport", "Atera", "AteraAgent", "SimpleHelp", "RemoteUtilities", "CoinMiner", "XMRig", "NiceHash"]}` |
| select_samples parameters | `{"min_first_seen": "2025-01-01", "per_family": 10, "max_total": 600, "dual_use_families": ["ConnectWise", "ScreenConnect", "AnyDesk", "TeamViewer", "NetSupport", "Atera", "AteraAgent", "SimpleHelp", "RemoteUtilities", "CoinMiner", "XMRig", "NiceHash"], "allowed_file_types": ["dll", "exe"]}` |
| corpus.json sha256 | `4caab26848b8cbbad16ce80c991e42a5871b273fd3b7e09860578e491fa79385` |
| CSV MalwareBazaar (build_corpus) sha256 | `04e4217e9413a8d1aca5d8f9f44e5e5b488c05696aa5f781c8fa4540a2493237` |
| CSV MalwareBazaar (select_samples) sha256 | `04e4217e9413a8d1aca5d8f9f44e5e5b488c05696aa5f781c8fa4540a2493237` |
| export zip sha256 | `3c15a675223a84a19ca6157f2b8835ee78d69ebfb467185360ee91394914c3e0` |
| kit_manifest_sha256 | `d37bbabe04cd1242597be3aa11292a2b3cfad7403b4bd22ec86ce28372574915` |
| labels_export.csv sha256 | `c25008fc1e2e670c714bbd164d91d476ff3c7e28ffcc2be5e6720e6bfa84bb32` |
| selection_plan.csv sha256 | `c4e00e756728c5b22d3dd371ef208803504bc80f898f02e3e3ac908c3fa26d93` |
| selection_report.json sha256 | `9b8173d92872189eb510d53ff0f2be3013cb26c864bb6d288737fa7cfe2484a9` |
| plan_report.json sha256 | `00912514e6bfb7b4a923ec935366ec0f7c8d708221fe08f13d325e5550ba87d3` |

## Mẫu số (đếm status theo nhãn)

| Nhóm | n | Status |
|---|---|---|
| Malware nhóm chính (không dual-use) | 478 | BUDGET_EXCEEDED=7, OK=467, TIMEOUT=4 |
| Malware dual-use | 0 | - |
| Benign | 135 | BUDGET_EXCEEDED=1, OK=134 |
| Malware ngoài danh sách chọn | 0 | - |

Danh sách chọn trước: 492 SHA256; có trong corpus 478; UNAVAILABLE 14 (không thay mẫu). TPR EMBER2018 tính trên toàn danh sách (UNAVAILABLE = bỏ sót): 111/492 = 22.6% (Wilson 95%: 19.1–26.5%).

## M1 — EMBER2018 ở ngưỡng khóa 0.8321860386013389 (score ≥ ngưỡng = báo malware)

| Chỉ số | ITT (chính) | Chỉ mẫu OK |
|---|---|---|
| TPR (bắt được malware) | 111/478 = 23.2% (Wilson 95%: 19.7–27.2%) | 111/467 = 23.8% (Wilson 95%: 20.1–27.8%) |
| FPR (báo nhầm benign) | 0/135 = 0.0% (Wilson 95%: 0.0–2.8%) | 0/134 = 0.0% (Wilson 95%: 0.0–2.8%) |

ITT: malware không chấm được (status khác OK) tính là bỏ sót; benign không chấm được không tính là báo nhầm.

## M2 — ROC-AUC (mẫu OK ở cả hai model)

| Model | AUC |
|---|---|
| EMBER2018 | 0.9663 |
| EMBER2024 | 0.9871 |

Hiệu AUC (2024 − 2018) = +0.0208, CI 95% paired bootstrap (2000 lần, seed 20261211): [+0.0101, +0.0341]. n malware = 467, n benign = 134.

## M3 — TPR ở FPR cố định (ngưỡng hậu nghiệm)

**Ngưỡng hậu nghiệm, chỉ để so sánh hai model; không phải ngưỡng sản phẩm.**

| Mục tiêu FPR | Ngưỡng 2018 | TPR 2018 | Ngưỡng 2024 | TPR 2024 | Hiệu TPR (2024−2018), CI 95% |
|---|---|---|---|---|---|
| ≤ 1% (cho phép 1 báo nhầm) | 0.445665 | 194/467 = 41.5% (Wilson 95%: 37.2–46.1%) | 0.844503 | 391/467 = 83.7% (Wilson 95%: 80.1–86.8%) | +0.4218 [+0.0214, +0.4582] |
| ≤ 5% (cho phép 6 báo nhầm) | 0.055257 | 390/467 = 83.5% (Wilson 95%: 79.9–86.6%) | 0.575144 | 425/467 = 91.0% (Wilson 95%: 88.1–93.3%) | +0.0749 [+0.0150, +0.1863] |

## Nhóm con (mô tả, không kiểm định)

| Nhóm | n | n OK | 2018 ngưỡng khóa (ITT) | 2018 @FPR≤1% (OK) | 2024 @FPR≤1% (OK) | median 2018 | median 2024 |
|---|---|---|---|---|---|---|---|
| Malware: is_dotnet=true | 128 | 127 | 28/128 = 21.9% (Wilson 95%: 15.6–29.8%) | 43/127 = 33.9% (Wilson 95%: 26.2–42.5%) | 117/127 = 92.1% (Wilson 95%: 86.1–95.7%) | 0.267 | 0.995 |
| Malware: is_dotnet=false | 350 | 340 | 83/350 = 23.7% (Wilson 95%: 19.6–28.4%) | 151/340 = 44.4% (Wilson 95%: 39.2–49.7%) | 274/340 = 80.6% (Wilson 95%: 76.1–84.4%) | 0.366 | 0.989 |
| Malware: machine=0x14c | 291 | 288 | 87/291 = 29.9% (Wilson 95%: 24.9–35.4%) | 129/288 = 44.8% (Wilson 95%: 39.2–50.6%) | 236/288 = 81.9% (Wilson 95%: 77.1–86.0%) | 0.337 | 0.994 |
| Malware: machine=0x8664 | 187 | 179 | 24/187 = 12.8% (Wilson 95%: 8.8–18.4%) | 65/179 = 36.3% (Wilson 95%: 29.6–43.6%) | 155/179 = 86.6% (Wilson 95%: 80.8–90.8%) | 0.304 | 0.992 |
| Malware: size>8MiB | 59 | 48 | 3/59 = 5.1% (Wilson 95%: 1.7–13.9%) | 6/48 = 12.5% (Wilson 95%: 5.9–24.7%) | 36/48 = 75.0% (Wilson 95%: 61.2–85.1%) | 0.131 | 0.980 |
| Malware: UNATTRIBUTED | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| Benign: is_dotnet=true | 34 | 34 | 0/34 = 0.0% (Wilson 95%: 0.0–10.2%) | 0/34 = 0.0% (Wilson 95%: 0.0–10.2%) | 0/34 = 0.0% (Wilson 95%: 0.0–10.2%) | 0.001 | 0.001 |
| Benign: is_dotnet=false | 101 | 100 | 0/101 = 0.0% (Wilson 95%: 0.0–3.7%) | 1/100 = 1.0% (Wilson 95%: 0.2–5.4%) | 1/100 = 1.0% (Wilson 95%: 0.2–5.4%) | 0.002 | 0.009 |
| Benign: machine=0x14c | 43 | 43 | 0/43 = 0.0% (Wilson 95%: 0.0–8.2%) | 1/43 = 2.3% (Wilson 95%: 0.4–12.1%) | 1/43 = 2.3% (Wilson 95%: 0.4–12.1%) | 0.001 | 0.001 |
| Benign: machine=0x8664 | 92 | 91 | 0/92 = 0.0% (Wilson 95%: 0.0–4.0%) | 0/91 = 0.0% (Wilson 95%: 0.0–4.1%) | 0/91 = 0.0% (Wilson 95%: 0.0–4.1%) | 0.001 | 0.006 |
| Benign: size>8MiB | 5 | 4 | 0/5 = 0.0% (Wilson 95%: 0.0–43.4%) | 0/4 = 0.0% (Wilson 95%: 0.0–49.0%) | 0/4 = 0.0% (Wilson 95%: 0.0–49.0%) | 0.001 | 0.000 |
| Họ AdaptixC2 | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.315 | 0.996 |
| Họ Adware.OfferCore | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0.029 | 0.275 |
| Họ AgentTesla | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.264 | 0.995 |
| Họ AsyncRAT | 10 | 10 | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.624 | 0.997 |
| Họ Blackmoon | 10 | 10 | 8/10 = 80.0% (Wilson 95%: 49.0–94.3%) | 8/10 = 80.0% (Wilson 95%: 49.0–94.3%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.902 | 1.000 |
| Họ ChromElevator | 10 | 8 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/8 = 50.0% (Wilson 95%: 21.5–78.5%) | 8/8 = 100.0% (Wilson 95%: 67.6–100.0%) | 0.401 | 0.995 |
| Họ CobaltStrike | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.262 | 0.992 |
| Họ DarkCloud | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.221 | 0.997 |
| Họ DonutLoader | 10 | 9 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 5/9 = 55.6% (Wilson 95%: 26.7–81.1%) | 8/9 = 88.9% (Wilson 95%: 56.5–98.0%) | 0.491 | 0.994 |
| Họ FleetDeck | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 0.053 | 0.681 |
| Họ Formbook | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 3/10 = 30.0% (Wilson 95%: 10.8–60.3%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.282 | 0.996 |
| Họ FunStealer | 10 | 10 | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.828 | 0.987 |
| Họ GuLoader | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 7/10 = 70.0% (Wilson 95%: 39.7–89.2%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.703 | 0.926 |
| Họ Jalapeno | 10 | 10 | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 7/10 = 70.0% (Wilson 95%: 39.7–89.2%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.682 | 0.993 |
| Họ LummaStealer | 10 | 9 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 2/9 = 22.2% (Wilson 95%: 6.3–54.7%) | 8/9 = 88.9% (Wilson 95%: 56.5–98.0%) | 0.304 | 0.983 |
| Họ MassLogger | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.407 | 0.998 |
| Họ MopsStealer | 10 | 8 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 5/8 = 62.5% (Wilson 95%: 30.6–86.3%) | 8/8 = 100.0% (Wilson 95%: 67.6–100.0%) | 0.498 | 0.998 |
| Họ PhantomStealer | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 6/10 = 60.0% (Wilson 95%: 31.3–83.2%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.630 | 0.995 |
| Họ Prometei | 10 | 10 | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.973 | 1.000 |
| Họ PureLogsStealer | 10 | 10 | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 7/10 = 70.0% (Wilson 95%: 39.7–89.2%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.518 | 0.999 |
| Họ QuasarRAT | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.141 | 0.994 |
| Họ RemcosRAT | 10 | 10 | 3/10 = 30.0% (Wilson 95%: 10.8–60.3%) | 3/10 = 30.0% (Wilson 95%: 10.8–60.3%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.392 | 0.997 |
| Họ RemoteManipulator | 10 | 9 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 2/9 = 22.2% (Wilson 95%: 6.3–54.7%) | 5/9 = 55.6% (Wilson 95%: 26.7–81.1%) | 0.135 | 0.891 |
| Họ RemusStealer | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.065 | 0.956 |
| Họ RustyStealer | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 3/10 = 30.0% (Wilson 95%: 10.8–60.3%) | 8/10 = 80.0% (Wilson 95%: 49.0–94.3%) | 0.132 | 0.975 |
| Họ SNOWLIGHT | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 0.090 | 0.873 |
| Họ SalatStealer | 10 | 10 | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.490 | 0.998 |
| Họ SilentNet | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.790 | 0.998 |
| Họ Sliver | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.146 | 0.997 |
| Họ SnakeKeylogger | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.269 | 0.996 |
| Họ SnappyClient | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 5/10 = 50.0% (Wilson 95%: 23.7–76.3%) | 0.066 | 0.637 |
| Họ VIPKeylogger | 10 | 10 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.290 | 0.979 |
| Họ VShell | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.210 | 0.995 |
| Họ ValleyRAT | 10 | 8 | 2/10 = 20.0% (Wilson 95%: 5.7–51.0%) | 4/8 = 50.0% (Wilson 95%: 21.5–78.5%) | 6/8 = 75.0% (Wilson 95%: 40.9–92.9%) | 0.535 | 0.969 |
| Họ WARDENStealer | 10 | 10 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 3/10 = 30.0% (Wilson 95%: 10.8–60.3%) | 9/10 = 90.0% (Wilson 95%: 59.6–98.2%) | 0.344 | 0.982 |
| Họ WannaCry | 10 | 10 | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 1.000 | 0.988 |
| Họ XRed | 10 | 10 | 0/10 = 0.0% (Wilson 95%: 0.0–27.8%) | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.429 | 0.995 |
| Họ XWorm | 10 | 9 | 1/10 = 10.0% (Wilson 95%: 1.8–40.4%) | 2/9 = 22.2% (Wilson 95%: 6.3–54.7%) | 9/9 = 100.0% (Wilson 95%: 70.1–100.0%) | 0.272 | 0.991 |
| Họ njrat | 10 | 10 | 4/10 = 40.0% (Wilson 95%: 16.8–68.7%) | 7/10 = 70.0% (Wilson 95%: 39.7–89.2%) | 10/10 = 100.0% (Wilson 95%: 72.2–100.0%) | 0.769 | 0.998 |
| Malware dual-use | 0 | 0 | n/a | n/a | n/a | n/a | n/a |

Với benign, cột "ngưỡng khóa"/"@FPR" là tỉ lệ báo nhầm; với malware là tỉ lệ bắt được. Score là raw score của LightGBM, không phải xác suất đã hiệu chỉnh.
