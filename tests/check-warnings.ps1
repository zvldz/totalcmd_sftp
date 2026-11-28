#requires -Version 5.1
<#
.SYNOPSIS
Builds the plugin with every warning an error.

.DESCRIPTION
The project builds at /W4, and a warning there only shows in the output.
This check, run by hand (not in CI), builds classic and extra, x64 and
x86, with the MSBuild property SftpStrict=1 (build\SFTPplug.vcxproj:
TreatWarningAsError), so any warning fails it. The
objects and plugin files go to build\bin\check-warnings, removed afterwards,
so the build of build.ps1 next to it is left as it is. The libraries in
src\lib must be there (build-deps.ps1).
Exits with 1 and lists the warnings if there are any.
#>
$ErrorActionPreference = 'Stop'
$Root = Split-Path $PSScriptRoot -Parent

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found. Install Visual Studio 2022 or later.' }
$vsPath = & $vswhere -latest -prerelease -requires Microsoft.Component.MSBuild -property installationPath
if (-not $vsPath) { throw 'Visual Studio Build Tools not found.' }
$msbuild = Join-Path $vsPath 'MSBuild\Current\Bin\MSBuild.exe'

# The same tools build.ps1 picks: the newest installed.
$vcToolsVersion = $null
$vcToolsRoot = Join-Path $vsPath 'VC\Tools\MSVC'
if (Test-Path $vcToolsRoot) {
    $vcToolsVersion = Get-ChildItem $vcToolsRoot -Directory |
        Sort-Object Name -Descending |
        Select-Object -First 1 -ExpandProperty Name
}

# Not under %TEMP%: MSBuild warns about build folders there (MSB8029).
$work = Join-Path $Root 'build\bin\check-warnings'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
$failed = @()
try {
    foreach ($extra in 0, 1) {
        foreach ($platform in 'x64', 'Win32') {
            $label = "$(if ($extra) { 'extra' } else { 'classic' }) $(if ($platform -eq 'Win32') { 'x86' } else { 'x64' })"
            $dir = Join-Path $work "$platform-$extra"
            $log = Join-Path $work "$platform-$extra.log"
            $msbArgs = @(
                (Join-Path $Root 'build\SFTPplug.vcxproj'),
                '/t:Build',
                '/p:Configuration=Release',
                "/p:Platform=$platform",
                "/p:SftpExtra=$extra",
                '/p:SftpStrict=1',
                '/p:PlatformToolset=v145',
                '/p:WindowsTargetPlatformVersion=10.0',
                "/p:IntDir=$dir\obj\",
                "/p:OutDir=$dir\out\",
                '/m', '/nologo', '/v:q',
                "/flp:LogFile=$log;Verbosity=minimal"
            )
            if ($vcToolsVersion) { $msbArgs += "/p:VCToolsVersion=$vcToolsVersion" }
            & $msbuild $msbArgs | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "  $label clean"
                continue
            }
            $failed += $label
            Write-Host "  $label failed:" -ForegroundColor Red
            # Each message is logged once per project; the build summary
            # repeats it.
            Get-Content $log |
                Where-Object { $_ -match ': (warning|error) ' } |
                ForEach-Object { ($_ -replace '\s*\[[^\]]*\]$', '') -replace [regex]::Escape("$Root\"), '' } |
                Sort-Object -Unique |
                ForEach-Object { Write-Host "    $_" -ForegroundColor Red }
        }
    }
} finally {
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
}

if ($failed.Count) {
    Write-Host "Warnings at /W4: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host 'Warnings: classic and extra, x64 and x86 clean at /W4 /WX'
exit 0
