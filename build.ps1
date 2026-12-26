# Compiles TenkisUnblock.cs with the C# compiler that comes with Windows. Output: build\
# Does nothing if the source has not changed.
#   -Setup : also make the setup program, release\TenkisUnblock-Setup-<version>.exe
param([switch]$Setup)

$ErrorActionPreference = 'Stop'
$compiler = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
$out = Join-Path $PSScriptRoot 'build'
$exe = Join-Path $out 'TenkisUnblock.exe'
$divert = Join-Path $PSScriptRoot 'WinDivert'
$options = '/nologo', '/optimize', '/platform:x64', '/codepage:65001', '/r:System.ServiceProcess.dll', "/win32icon:$PSScriptRoot\TenkisUnblock.ico"
$admin = "/win32manifest:$PSScriptRoot\TenkisUnblock.manifest"
$source = 'TenkisUnblock.cs', 'TenkisUnblock.manifest', 'TenkisUnblock.ico' | ForEach-Object { Get-Item -LiteralPath (Join-Path $PSScriptRoot $_) }

if (-not (Test-Path -LiteralPath $exe) -or ($source | Where-Object LastWriteTime -gt (Get-Item -LiteralPath $exe).LastWriteTime)) {
    New-Item -ItemType Directory -Force $out | Out-Null
    foreach ($f in 'WinDivert.dll', 'WinDivert64.sys') {
        $from = Join-Path $divert $f; $to = Join-Path $out $f
        # Windows locks the driver file while it is loaded; skip it if it is already the same.
        if ((Test-Path -LiteralPath $to) -and (Get-FileHash -LiteralPath $to).Hash -eq (Get-FileHash -LiteralPath $from).Hash) { continue }
        Copy-Item -LiteralPath $from $to -Force
    }
    & $compiler $options $admin "/out:$exe" "$PSScriptRoot\TenkisUnblock.cs"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Setup) {
    $release = Join-Path $PSScriptRoot 'release'
    New-Item -ItemType Directory -Force $release | Out-Null
    $version = [regex]::Match((Get-Content -Raw -LiteralPath "$PSScriptRoot\Setup.cs"), 'Version = "([^"]+)"').Groups[1].Value
    & $compiler $options /target:winexe "/res:$PSScriptRoot\TenkisUnblock.ico,TenkisUnblock.ico" "/out:$out\TenkisUnblockTray.exe" "$PSScriptRoot\Tray.cs"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $compiler $options $admin "/res:$exe,TenkisUnblock.exe" "/res:$out\TenkisUnblockTray.exe,TenkisUnblockTray.exe" "/res:$divert\WinDivert.dll,WinDivert.dll" "/res:$divert\WinDivert64.sys,WinDivert64.sys" `
        "/res:$divert\LICENSE,WinDivert-LICENSE.txt" "/out:$release\TenkisUnblock-Setup-$version.exe" "$PSScriptRoot\Setup.cs"
    exit $LASTEXITCODE
}
