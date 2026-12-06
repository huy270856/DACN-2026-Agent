[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$OutputDirectory,
      [Parameter(Mandatory=$true)][string]$PythonRuntimeSource)
$ErrorActionPreference = 'Stop'
$nativeRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\native'))
$buildRoot = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $buildRoot) { throw 'NEW_EMPTY_BUNDLE_DIRECTORY_REQUIRED' }
$runtimeSource=(Get-Item -LiteralPath $PythonRuntimeSource).FullName
if (-not (Test-Path -LiteralPath (Join-Path $runtimeSource 'python312.dll'))) { throw 'OWNER_PROVIDED_PYTHON312_REQUIRED' }
$payload=Join-Path $buildRoot 'payload'
New-Item -ItemType Directory -Path $payload | Out-Null
$compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'FRAMEWORK_COMPILER_UNAVAILABLE' }
$sources = @('Preflight.cs','ServiceHost.cs','NativeRuntime.cs','NativeCredentials.cs','NativeEffects.cs','NativeNtfs.cs','CaseRootAccess.cs','AttestationAccess.cs','NativeTokenHandoff.cs','NativeCaseIO.cs') | ForEach-Object { Join-Path $nativeRoot $_ }
$hostExe = Join-Path $payload 'dacn-control-host.exe'
& $compiler /nologo /optimize+ /target:exe /main:Dacn.Control.ServiceHost /r:System.Web.Extensions.dll /r:System.ServiceProcess.dll /r:System.Security.dll "/out:$hostExe" @sources
if ($LASTEXITCODE -ne 0) { throw 'NATIVE_BUILD_FAILED' }
$runtime=New-Item -ItemType Directory -Path (Join-Path $payload 'runtime')
foreach ($file in Get-ChildItem -LiteralPath $runtimeSource -File) {
    if ($file.Name -match '^(python(?:3|312)?\.dll|python\.exe|vcruntime.*\.dll|LICENSE\.txt)$') { Copy-Item -LiteralPath $file.FullName -Destination $runtime.FullName }
}
Copy-Item -LiteralPath (Join-Path $runtimeSource 'DLLs') -Destination $runtime.FullName -Recurse
$lib=New-Item -ItemType Directory -Path (Join-Path $runtime.FullName 'Lib')
foreach ($entry in Get-ChildItem -LiteralPath (Join-Path $runtimeSource 'Lib')) {
    if ($entry.Name -notin @('site-packages','__pycache__','test','idlelib','tkinter','ensurepip','venv')) { Copy-Item -LiteralPath $entry.FullName -Destination $lib.FullName -Recurse }
}
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$app=New-Item -ItemType Directory -Path (Join-Path $payload 'app')
foreach ($name in @('case_manager.py','case_state.py','bc_contracts.py')) { Copy-Item -LiteralPath (Join-Path $repoRoot $name) -Destination $app.FullName }
$responsePackage=New-Item -ItemType Directory -Path (Join-Path $app.FullName 'response')
Copy-Item -LiteralPath (Join-Path $repoRoot 'response\__init__.py') -Destination $responsePackage.FullName
$controlPackage=New-Item -ItemType Directory -Path (Join-Path $responsePackage.FullName 'control')
foreach ($name in @('__init__.py','contract.py','native_contract.py','store.py','live_broker.py','live_effects.py','control_worker.py')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot ('..\'+$name)) -Destination $controlPackage.FullName }
$orchestratorPackage=New-Item -ItemType Directory -Path (Join-Path $app.FullName 'orchestrator')
foreach ($name in @('__init__.py','trust.py','case_bridge.py')) { Copy-Item -LiteralPath (Join-Path $repoRoot ('orchestrator\'+$name)) -Destination $orchestratorPackage.FullName }
$d0Package=New-Item -ItemType Directory -Path (Join-Path $app.FullName 'd0')
foreach ($name in @('__init__.py','validate.py','schemas')) { Copy-Item -LiteralPath (Join-Path $repoRoot ('d0\'+$name)) -Destination $d0Package.FullName -Recurse }
$vendor=New-Item -ItemType Directory -Path (Join-Path $payload 'vendor')
$sitePackages=Join-Path $runtimeSource 'Lib\site-packages'
foreach ($name in @('jsonschema','jsonschema_specifications','referencing','rpds','attr','attrs')) {
    $package=Join-Path $sitePackages $name
    if (-not (Test-Path -LiteralPath $package -PathType Container)) { throw "REQUIRED_LOCAL_VALIDATOR_PACKAGE_MISSING: $name" }
    Copy-Item -LiteralPath $package -Destination $vendor.FullName -Recurse
}
if (Test-Path -LiteralPath (Join-Path $sitePackages 'typing_extensions.py')) { Copy-Item -LiteralPath (Join-Path $sitePackages 'typing_extensions.py') -Destination $vendor.FullName }
foreach ($metadata in Get-ChildItem -LiteralPath $sitePackages -Directory -Filter '*.dist-info') {
    if ($metadata.Name -match '^(jsonschema|jsonschema_specifications|referencing|rpds_py|attrs|typing_extensions)-[0-9]') {
        $destination=New-Item -ItemType Directory -Path (Join-Path $vendor.FullName $metadata.Name)
        foreach ($name in @('METADATA','WHEEL','LICENSE','LICENSE.txt','licenses')) {
            $source=Join-Path $metadata.FullName $name
            if (Test-Path -LiteralPath $source) { Copy-Item -LiteralPath $source -Destination $destination.FullName -Recurse }
        }
    }
}
$files=[ordered]@{}
foreach ($entry in Get-ChildItem -LiteralPath $payload -Recurse -Force | Sort-Object FullName) {
    if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.Name.EndsWith('.pth',[StringComparison]::OrdinalIgnoreCase)) { throw 'REPARSE_OR_PTH_BUNDLE_DENIED' }
    if (-not $entry.PSIsContainer) {
        $relative=$entry.FullName.Substring($payload.Length+1)
        $files[$relative]=[ordered]@{size=$entry.Length;sha256=(Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    }
}
$manifestPath=Join-Path $buildRoot 'bundle-manifest.json'
[IO.File]::WriteAllText($manifestPath,([ordered]@{schema_version='control-bundle-v1';files=$files} | ConvertTo-Json -Depth 8),(New-Object Text.UTF8Encoding($false)))
$manifestSha=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
. (Join-Path $PSScriptRoot 'Bundle-Validation.ps1')
Read-ControlBundle $buildRoot $manifestSha | Out-Null
Write-Output "BUNDLE_READY_NOT_INSTALLED manifest=$manifestPath sha256=$manifestSha"
Write-Output 'Review this complete staged artifact and pass this independent SHA explicitly at VM elevation; installer never trusts a fresh source-tree hash.'
