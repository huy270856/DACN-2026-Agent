# TASK 07D (c) - end-to-end static investigation demo (DEV). Read-only: the target PE is never executed.
# Usage: powershell -ExecutionPolicy Bypass -File evaluation\demo\run_demo.ps1 [-Target C:\Windows\System32\whoami.exe]
param([string]$Target = "C:\Windows\System32\whoami.exe")
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$version = (Invoke-RestMethod http://127.0.0.1:11434/api/version).version
$model = (Invoke-RestMethod http://127.0.0.1:11434/api/tags).models | Where-Object { $_.name -eq "qwen3.5:4b" }
if (-not $model) { throw "qwen3.5:4b not available on local Ollama (127.0.0.1:11434)" }
"Ollama $version, qwen3.5:4b digest $($model.digest)"
$homeDir = "evaluation\demo\runtime\home"
"=== python -m dacn --home $homeDir investigate --file $Target --agent-mode v4.3"
$json = python -m dacn --home $homeDir investigate --file $Target --agent-mode v4.3
if ($LASTEXITCODE -ne 0) { throw "investigate failed (exit $LASTEXITCODE)" }
$json
$res = ($json | Out-String) | ConvertFrom-Json
"=== Trace (from the real report JSON)"
python -m evaluation.demo.show_trace $res.report_paths.json
"=== Rendered report: $($res.report_paths.markdown)"
Get-Content -Encoding UTF8 $res.report_paths.markdown
