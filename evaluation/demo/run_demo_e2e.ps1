# TASK 09D (B4) - end-to-end MVP demo (DEV). Real local Qwen; prevention MOCK (simulated rule, no Windows change).
# Lab/runtime under evaluation\demo\runtime\e2e (gitignored). Benign files only; nothing is executed.
# Usage: powershell -ExecutionPolicy Bypass -File evaluation\demo\run_demo_e2e.ps1
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$env:PYTHONIOENCODING = "utf-8"
$rt = "evaluation\demo\runtime\e2e"
if (Test-Path $rt) { throw "$rt exists; move it away first (runs are write-once)" }
$homeDir = "$rt\home"; $lab = "$rt\lab"; $triage = "$rt\triage"
New-Item -ItemType Directory -Force $homeDir, $lab, $triage | Out-Null
$lab = (Resolve-Path $lab).Path
function Stamp($msg) { "[{0}] {1}" -f (Get-Date -Format "HH:mm:ss.fff"), $msg }
$version = (Invoke-RestMethod http://127.0.0.1:11434/api/version).version
$model = (Invoke-RestMethod http://127.0.0.1:11434/api/tags).models | Where-Object { $_.name -eq "qwen3.5:4b" }
if (-not $model) { throw "qwen3.5:4b not on local Ollama" }
Stamp "Ollama $version qwen3.5:4b $($model.digest)"

# 1. watch the lab folder (bounded duration), then drop a fake svchost.exe (copy of notepad) with Mark-of-the-Web
Stamp "STEP 1 start watch on $lab"
$w = Start-Process python -ArgumentList "-m dacn --home $homeDir watch --dir `"$lab`" --lab-root `"$lab`" --duration 180" `
     -RedirectStandardOutput "$rt\watch_stdout.txt" -RedirectStandardError "$rt\watch_stderr.txt" -PassThru -NoNewWindow
Start-Sleep -Seconds 3
$t0 = Get-Date
Copy-Item C:\Windows\System32\notepad.exe "$lab\svchost.exe"
Set-Content -Path "$lab\svchost.exe" -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
Stamp "STEP 2 dropped $lab\svchost.exe (MOTW ZoneId=3)"
$scan = $null
while (-not $scan -and ((Get-Date) - $t0).TotalSeconds -lt 170) {
    Start-Sleep -Seconds 2
    $f = Get-ChildItem "$homeDir\mvp\scans\*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f) { $scan = Get-Content $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json }
}
if (-not $scan) { throw "watch produced no scan within 170 s" }
Stamp ("STEP 3 detected + investigated in {0:N1} s after drop: detector={1} agent_proposed={2} effective={3} groups={4}" -f `
       ((Get-Date) - $t0).TotalSeconds, $scan.detector_verdict, $scan.agent_proposed_action, $scan.effective_action, ($scan.group_labels | ConvertTo-Json -Compress))
Wait-Process -Id $w.Id
Get-Content "$rt\watch_stdout.txt"

# 4. USER-initiated block request (Agent proposal recorded above, not altered), D8 approval as the local OS account
Stamp "STEP 4 USER request for case $($scan.case_id)"
$req = python -m dacn --home $homeDir prevention request --case $scan.case_id --lab-root "$lab" --reason "demo: user requests block" | Out-String
$req
$r = $req | ConvertFrom-Json
Stamp "STEP 5 approve (D8, authenticated OS account) with --confirm $($r.confirm_code), mode mock"
python -m dacn --home $homeDir prevention approve --request $r.request_id --confirm $r.confirm_code --mode mock
Stamp "STEP 5b live mode must be refused"
python -m dacn --home $homeDir prevention approve --request $r.request_id --confirm $r.confirm_code --mode live
python -m dacn --home $homeDir prevention list
Stamp "STEP 6 rollback"
python -m dacn --home $homeDir prevention rollback --request $r.request_id --confirm $r.confirm_code
Stamp "journal:"
Get-Content "$homeDir\mvp\journal.jsonl" -Encoding UTF8

# 7. triage: scan --dir on benign copies
foreach ($p in @("C:\Program Files\7-Zip\7z.exe", "C:\Program Files\Git\cmd\git.exe", "C:\Windows\System32\tar.exe",
                 "C:\Windows\System32\fc.exe", "C:\Windows\System32\whoami.exe", "C:\Windows\System32\ping.exe")) {
    if (Test-Path $p) { Copy-Item $p $triage }
}
Stamp "STEP 7 scan --dir $triage"
$t7 = Get-Date
python -m dacn --home $homeDir scan --dir $triage --lab-root "$lab"
Stamp ("STEP 7 done in {0:N1} s" -f ((Get-Date) - $t7).TotalSeconds)
Stamp "DONE"
