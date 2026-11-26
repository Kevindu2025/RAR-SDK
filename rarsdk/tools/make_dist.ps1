# Build the publishable Windows x64 release zip.
#
# Run on the `main` branch after the two release builds:
#   rarsdk\build_rarsdk_release.bat
#   learnarc\build_learnarc.bat
#   powershell -File rarsdk\tools\make_dist.ps1 -Version 1.0.0
#
# The package contains only publishable material: our binaries, headers,
# docs and the UnRAR license.  It never includes _rev/, the WinRAR binaries
# or anything built from the research-only RAR5 encoder.
param(
    [string]$Version = "1.0.0",
    [string]$OutDir = (Join-Path $PSScriptRoot '..\..\dist')
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dll  = Join-Path $root 'rarsdk\bin\rarsdk.dll'
$lib  = Join-Path $root 'rarsdk\bin\rarsdk.lib'
$lea  = Join-Path $root 'learnarc\learnarc.exe'

foreach ($p in @($dll, $lib, $lea)) {
    if (!(Test-Path $p)) { throw "missing build output: $p (run the release builds first)" }
}
if (Test-Path (Join-Path $root '_rev\pack5\rar5pack.cpp')) {
    throw 'refusing to package a DLL built with the research-only RAR5 encoder'
}

$stage = Join-Path $env:TEMP ('rarsdk-dist-' + [guid]::NewGuid().ToString('N'))
$pkg   = Join-Path $stage "rarsdk-$Version-win64"
try {
    $null = New-Item -ItemType Directory -Force -Path `
        (Join-Path $pkg 'bin'), (Join-Path $pkg 'lib'), `
        (Join-Path $pkg 'include\learnarc')

    Copy-Item $dll (Join-Path $pkg 'bin\rarsdk.dll')
    Copy-Item $lea (Join-Path $pkg 'bin\learnarc.exe')
    Copy-Item $lib (Join-Path $pkg 'lib\rarsdk.lib')
    Copy-Item (Join-Path $root 'rarsdk\rarsdk.h') (Join-Path $pkg 'include\rarsdk.h')
    Copy-Item (Join-Path $root 'rarsdk\include\learnarc\*.hpp') (Join-Path $pkg 'include\learnarc')
    Copy-Item (Join-Path $root 'rarsdk\README.md') (Join-Path $pkg 'README.md')
    Copy-Item (Join-Path $root 'rarsdk\unrar\license.txt') (Join-Path $pkg 'LICENSE-UnRAR.txt')
    Copy-Item (Join-Path $root 'PUBLISHING.md') (Join-Path $pkg 'PUBLISHING.md')

    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $zip = Join-Path $OutDir "rarsdk-$Version-win64.zip"
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    Compress-Archive -Path $pkg -DestinationPath $zip -CompressionLevel Optimal
    Get-Item $zip | Select-Object FullName, Length
} finally {
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
}
