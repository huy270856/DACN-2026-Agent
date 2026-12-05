<#
TASK 13B: install test of DACN-2026-Agent on a clean Windows VM (VirtualBox). No admin rights needed.

Run from the shared folder "in" (read-only for the VM); logs go to the sibling folder "out":
    powershell -ExecutionPolicy Bypass -File <share>\in\vm_test.ps1 -Phase precheck   # BEFORE installing Python, Git, Ollama
    powershell -ExecutionPolicy Bypass -File <share>\in\vm_test.ps1 -Phase full       # AFTER installing Python 3.12.10, Git, Ollama

The script only writes to its work folder (%LOCALAPPDATA%\dacn_vm_test) and to the "out" folder. It never runs a PE file
under test: System32 files are copied and only read by the analyzers. Budgets and timeouts are NOT changed: in a VM
Ollama runs on CPU only and may hit the timeout; that is a result to record, not something to tune.
All numbers from this script are labelled "VM, CPU only, not comparable with the host".
Names of the user and of the machine are removed from every log at the end of each phase.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('precheck', 'full')][string]$Phase,
    [string]$Out = ''
)
if (-not $Out) { $Out = Join-Path (Split-Path -Parent $PSScriptRoot) 'out' }   # PS 5.1: $PSScriptRoot is empty in param defaults
$ErrorActionPreference = 'Continue'
$In = $PSScriptRoot
$Work = Join-Path $env:LOCALAPPDATA 'dacn_vm_test'
$Label = 'VM, CPU only, not comparable with the host'
# Share ONE folder (e.g. D:\dacn_task13m_share, writable) so the VM sees <drive>:\in and <drive>:\out.
$probe = $null
try {
    New-Item -ItemType Directory -Force -Path $Out -ErrorAction Stop | Out-Null
    $probe = Join-Path $Out ('.write_probe_' + [guid]::NewGuid().ToString('N'))
    Set-Content -Path $probe -Value 'x' -ErrorAction Stop
    Remove-Item -Path $probe -ErrorAction Stop
} catch {
    Write-Host "STOP: cannot write logs to '$Out'. Share the parent folder of 'in' as writable, or pass -Out <a writable folder>."
    exit 2
}
New-Item -ItemType Directory -Force -Path $Work | Out-Null
$Tmp = Join-Path $Work 'tmp'
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
$env:TEMP = $Tmp   # child processes keep their temp files inside the work folder
$env:TMP = $Tmp
$Summary = [ordered]@{ phase = $Phase; label = $Label; started_utc = (Get-Date).ToUniversalTime().ToString('o'); steps = [ordered]@{} }

function Save-Step($name, $value) { $Summary.steps[$name] = $value; Write-Host ("[{0}] {1}" -f $name, ($value | ConvertTo-Json -Compress -Depth 6)) }

function Invoke-Logged([string]$name, [string]$cmdline, [string]$cwd = $Work) {
    # cmd /c with file redirection: no PowerShell 5.1 stderr wrapping, exit code kept
    $log = Join-Path $Out ("{0}_{1}.log" -f $Phase, $name)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Push-Location $cwd
    cmd /c "$cmdline > `"$log`" 2>&1"
    $code = $LASTEXITCODE
    Pop-Location
    $sw.Stop()
    return [ordered]@{ exit = $code; seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2); log = (Split-Path -Leaf $log) }
}

function Test-Sums {
    $bad = @()
    foreach ($line in Get-Content (Join-Path $In 'SHA256SUMS.txt')) {
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { continue }
        $f = Join-Path $In $Matches[2]
        if (-not (Test-Path $f) -or (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower() -ne $Matches[1]) { $bad += $Matches[2] }
    }
    return $bad
}

function Hide-Names([string]$t) {
    # Only path forms of the user name (\Users\<name>\, also JSON-escaped) and the machine name on word
    # boundaries: a short name such as "test" must not turn "unittest" into "unit<user>".
    if (-not $t) { return $t }
    if ($env:USERPROFILE) {   # the profile folder first (may differ from USERNAME), plain and JSON-escaped
        $prof = $env:USERPROFILE.TrimEnd('\')
        foreach ($form in @($prof, $prof.Replace('\', '\\'), $prof.Replace('\', '/'))) {
            $t = [regex]::Replace($t, '(?i)' + [regex]::Escape($form) + '(?![\w.-])', '<home>')
        }
    }
    $u = [regex]::Escape($env:USERNAME)
    $t = [regex]::Replace($t, '(?i)([\\/]+Users[\\/]+)' + $u + '(?![\w.-])', '$1<user>')
    if ($env:COMPUTERNAME) { $t = [regex]::Replace($t, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b', '<host>') }
    return $t
}

function Remove-PersonalNames {
    foreach ($f in Get-ChildItem -Path $Out -File) {
        try {
            $t = Hide-Names ([IO.File]::ReadAllText($f.FullName))
            [IO.File]::WriteAllText($f.FullName, $t, (New-Object Text.UTF8Encoding $false))
        } catch { Write-Host "WARNING: could not clean $($f.Name): $($_.Exception.Message). Check it by hand before sending." }
    }
}

# ---------------------------------------------------------------- common: environment (no user or machine name)
$os = Get-CimInstance Win32_OperatingSystem
Save-Step 'environment' ([ordered]@{
        windows = $os.Caption; version = $os.Version; build = $os.BuildNumber
        logical_cpus = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
        ram_gib = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
        gpu = @(Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name })
    })
$mismatch = @(Test-Sums)
Save-Step 'sha256sums_mismatch' $mismatch
if ($mismatch.Count -gt 0 -or -not (Test-Path (Join-Path $In 'SHA256SUMS.txt'))) {
    Write-Host "STOP: files in '$In' do not match SHA256SUMS.txt: $($mismatch -join ', '). Copy the package again."
    $Summary | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $Out ("summary_{0}.json" -f $Phase))
    exit 3
}

if ($Phase -eq 'precheck') {
    # setup.cmd must fail clearly when Python 3.12 is missing, also when "python" is the Microsoft Store alias
    $py = Get-Command python -ErrorAction SilentlyContinue
    $pyl = Get-Command py -ErrorAction SilentlyContinue
    Save-Step 'python_on_path' ([ordered]@{
            python = if ($py) { Hide-Names $py.Source } else { $null }
            python_is_store_alias = [bool]($py -and $py.Source -like '*\WindowsApps\*')
            py_launcher = [bool]$pyl
        })
    $pre = Join-Path $Work 'precheck'
    Remove-Item -Recurse -Force $pre -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $pre | Out-Null
    Copy-Item (Join-Path $In 'setup.cmd') $pre
    $r = Invoke-Logged 'setup_without_python' 'call .\setup.cmd' $pre
    $text = Get-Content (Join-Path $Out $r.log) -Raw
    $r.clear_message = [bool]($text -match 'khong tim thay Python 3\.12')
    $r.expected = 'exit 1 and the message "khong tim thay Python 3.12"'
    Save-Step 'setup_without_python' $r
}
else {
    $repo = Join-Path $Work 'repo'
    $home_ = Join-Path $Work 'home'
    Remove-Item -Recurse -Force $repo, $home_ -ErrorAction SilentlyContinue

    # 0. tools present
    Save-Step 'tools' ([ordered]@{
            python = (Invoke-Logged 'python_version' 'py -3.12 --version').exit
            git = (Invoke-Logged 'git_version' 'git --version').exit
            ollama = (Invoke-Logged 'ollama_version' 'ollama --version').exit
            git_autocrlf = (& git config --get core.autocrlf)
        })

    # 1. clone from the bundle; HEAD must be the expected commit
    $expected = (Get-Content (Join-Path $In 'HEAD.txt') -Raw).Trim()
    $r = Invoke-Logged 'git_clone' ("git clone -b feat/task13-finalize `"{0}`" `"{1}`"" -f (Join-Path $In 'dacn.bundle'), $repo)
    $r.head = (& git -C $repo rev-parse HEAD)
    $r.head_matches = ($r.head -eq $expected)
    Save-Step 'clone' $r

    # 2. setup with the shared model, then with a model changed by one byte (must be refused, installed model kept)
    $model = Join-Path $In 'model\model_lightgbm.txt'
    $r = Invoke-Logged 'setup_with_model' ("call .\setup.cmd `"{0}`"" -f $model) $repo
    $installed = Join-Path $repo 'research\independent_static_ml\artifacts\model_lightgbm.txt'
    $r.installed_sha256 = if (Test-Path $installed) { (Get-FileHash -Algorithm SHA256 $installed).Hash.ToLower() } else { $null }
    Save-Step 'setup_with_model' $r
    $bad = Join-Path $Work 'model_one_byte_changed.txt'
    $bytes = [IO.File]::ReadAllBytes($model)
    $bytes[100] = $bytes[100] -bxor 1
    [IO.File]::WriteAllBytes($bad, $bytes)
    $r = Invoke-Logged 'setup_with_changed_model' ("call .\setup.cmd `"{0}`"" -f $bad) $repo
    $r.expected = 'exit 1, model refused'
    $r.installed_sha256_after = if (Test-Path $installed) { (Get-FileHash -Algorithm SHA256 $installed).Hash.ToLower() } else { $null }
    $r.installed_model_unchanged = ($r.installed_sha256_after -eq $Summary.steps['setup_with_model'].installed_sha256)
    Save-Step 'setup_with_changed_model' $r
    $venvpy = Join-Path $repo '.venv\Scripts\python.exe'

    # replay pin check (autocrlf): the TASK 08 replay files must keep their pinned SHA-256
    $r = Invoke-Logged 'replay_pin' ("`"{0}`" -c `"from dacn.web import replay; import sys; sys.exit(0 if replay.load() is not None else 1)`"" -f $venvpy) $repo
    Save-Step 'replay_pin' $r

    # 3. unittest
    Save-Step 'unittest' (Invoke-Logged 'unittest' ("`"{0}`" -m unittest" -f $venvpy) $repo)

    # 4. scan --fast on 20 System32 files (copies; only read)
    $scanIn = Join-Path $Work 'scan_in'
    Remove-Item -Recurse -Force $scanIn -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $scanIn | Out-Null
    $pes = Get-ChildItem "$env:SystemRoot\System32" -File | Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Length -gt 4096 -and $_.Length -le 8MB } | Sort-Object Length, Name
    $picks = 0..19 | ForEach-Object { $pes[[int]($_ * ($pes.Count - 1) / 19)] } | Sort-Object FullName -Unique
    $picks | ForEach-Object { Copy-Item $_.FullName $scanIn }
    $r = Invoke-Logged 'scan_fast' ("`"{0}`" -m dacn --home `"{1}`" scan --dir `"{2}`" --fast" -f $venvpy, $home_, $scanIn) $repo
    $r.files = @($picks).Count
    # --dir prints a ranked text table: "#  effective  risk  detector  agent proposed  file"
    $rows = @(Get-Content (Join-Path $Out $r.log) | Where-Object { $_ -match '^\s*\d+\s+\S+' } | ForEach-Object { ,(-split $_) })
    $r.rows = $rows.Count
    $r.by_effective = @($rows | Group-Object { $_[1] } | ForEach-Object { "$($_.Name)=$($_.Count)" })
    $r.by_detector = @($rows | Group-Object { $_[3] } | ForEach-Object { "$($_.Name)=$($_.Count)" })
    $r.seconds_per_file = if ($rows.Count) { [math]::Round($r.seconds / $rows.Count, 2) } else { $null }
    Save-Step 'scan_fast' $r

    # 5. dashboard and --demo-replay on loopback: HTTP 200
    foreach ($mode in @(@{ n = 'dashboard'; a = @() }, @{ n = 'dashboard_demo_replay'; a = @('--demo-replay') })) {
        $args_ = @('-m', 'dacn', '--home', $home_, 'dashboard', '--port', '8799') + $mode.a
        $p = Start-Process -FilePath $venvpy -ArgumentList $args_ -WorkingDirectory $repo -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $Out "full_$($mode.n).out.log") -RedirectStandardError (Join-Path $Out "full_$($mode.n).err.log")
        $res = [ordered]@{}
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt 60) {   # a slow VM may need longer to start; ask once per second
            try { Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:8799/' -TimeoutSec 5 | Out-Null; break } catch { Start-Sleep -Seconds 1 }
        }
        $res.ready_after_s = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        $addr = @(Get-NetTCPConnection -LocalPort 8799 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress } | Sort-Object -Unique)
        $res.listen_addresses = $addr
        $res.loopback_only = ($addr.Count -gt 0 -and -not ($addr | Where-Object { $_ -notin '127.0.0.1', '::1' }))
        foreach ($u in @('/', '/api/v1/files')) {
            try { $res[$u] = (Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:8799$u" -TimeoutSec 10).StatusCode } catch { $res[$u] = $_.Exception.Message }
        }
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        Save-Step $mode.n $res
    }

    # 6. RAM per tool (execution-control-v1.1), worst-case set included; files only read
    $r = Invoke-Logged 'ram_measure' ("`"{0}`" -m evaluation.task13.ram_measure `"{1}`" --worst" -f $venvpy, (Join-Path $Out 'ram_measure_vm.json')) $repo
    Save-Step 'ram_measure' $r

    # 7. Ollama: loopback only; model id and digest. If the Ollama app is not running, start "ollama serve" detached
    #    (no output redirection: a server that inherits a log handle would keep it open), and record that we did.
    $started = $false
    if (-not (Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath 'ollama' -ArgumentList 'serve' -WindowStyle Hidden | Out-Null
        $started = $true
        foreach ($i in 1..30) { if (Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue) { break }; Start-Sleep -Seconds 1 }
    }
    $listen = @(Get-NetTCPConnection -LocalPort 11434 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $_.LocalAddress } | Sort-Object -Unique)
    $tags = $null
    try { $tags = (Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:11434/api/tags' -TimeoutSec 10).Content | ConvertFrom-Json } catch { }
    $m = if ($tags) { $tags.models | Where-Object { $_.name -eq 'qwen3.5:4b' } } else { $null }
    Save-Step 'ollama' ([ordered]@{
            listen_addresses = $listen
            loopback_only = ($listen.Count -gt 0 -and -not ($listen | Where-Object { $_ -notin '127.0.0.1', '::1' }))
            model_present = [bool]$m
            model_id = if ($m) { $m.digest.Substring(0, 12) } else { $null }
            model_digest = if ($m) { $m.digest } else { $null }
            started_by_script = $started
        })

    # 8. ONE investigation with the Agent on a copy of notepad.exe (no budget or timeout changed)
    $target = Join-Path $Work 'agent_target\notepad.exe'
    New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
    Copy-Item "$env:SystemRoot\System32\notepad.exe" $target -Force
    $r = Invoke-Logged 'investigate_agent' ("`"{0}`" -m dacn --home `"{1}`" investigate --file `"{2}`"" -f $venvpy, $home_, $target) $repo
    try {
        $o = Get-Content (Join-Path $Out $r.log) -Raw | ConvertFrom-Json
        $r.overall_status = $o.overall_status; $r.error = $o.error
    } catch {
        $r.note = 'output is not one JSON object; see the log'
        $t = Get-Content (Join-Path $Out $r.log) -Raw
        if ($t) {
            $t = Hide-Names $t
            $r.log_tail = $t.Substring([math]::Max(0, $t.Length - 200))
        }
    }
    Save-Step 'investigate_agent' $r
}

$Summary.finished_utc = (Get-Date).ToUniversalTime().ToString('o')
$Summary | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $Out ("summary_{0}.json" -f $Phase))
Remove-PersonalNames
Write-Host "Done. Logs in $Out"
