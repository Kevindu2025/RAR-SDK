# Build the publishable Windows x64 release zip.
#
# Prerequisites (all on the publishable source set):
#   rarsdk\build_rarsdk_release.bat      (store-only rarsdk.dll)
#   learnarc\build_learnarc.bat
#   dotnet build rarsdk\csharp\RarSdk.csproj -c Release
#   powershell -File rarsdk\tools\make_dist.ps1 -Version 1.1.0
#
# The package contains only publishable material: our binaries, headers,
# managed bindings, docs and the UnRAR license. It never includes the WinRAR
# binaries or anything built from the research-only RAR5 encoder.
param(
    [string]$Version = "1.1.0",
    [string]$OutDir = (Join-Path $PSScriptRoot '..\..\dist')
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dll  = Join-Path $root 'rarsdk\bin\rarsdk.dll'
$lib  = Join-Path $root 'rarsdk\bin\rarsdk.lib'
$pdb  = Join-Path $root 'rarsdk\bin\rarsdk.pdb'
$lea  = Join-Path $root 'learnarc\learnarc.exe'
$cs   = Join-Path $root 'rarsdk\csharp'

foreach ($p in @($dll, $lib, $lea)) {
    if (!(Test-Path $p)) { throw "missing build output: $p (run the release builds first)" }
}
# Nothing but the store-method writer may be linked into a shipped DLL.
if (Test-Path (Join-Path $root 'rarsdk\obj_release\rar5pack.obj')) {
    throw 'refusing to package a DLL built with a research RAR5 encoder'
}

$csTfm = @('netstandard2.0', 'net8.0')
foreach ($tfm in $csTfm) {
    $p = Join-Path $cs "bin\Release\$tfm\RarSdk.dll"
    if (!(Test-Path $p)) { throw "missing managed assembly: $p (run dotnet build -c Release)" }
}

$stage = Join-Path $env:TEMP ('rarsdk-dist-' + [guid]::NewGuid().ToString('N'))
$pkg   = Join-Path $stage "rarsdk-$Version-win64"
try {
    foreach ($d in @('bin', 'lib', 'include\learnarc', 'docs',
                     'csharp\lib\netstandard2.0', 'csharp\lib\net8.0',
                     'csharp\samples\Smoke')) {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $pkg $d)
    }

    Copy-Item $dll (Join-Path $pkg 'bin\rarsdk.dll')
    Copy-Item $lea (Join-Path $pkg 'bin\learnarc.exe')
    Copy-Item $lib (Join-Path $pkg 'lib\rarsdk.lib')
    if (Test-Path $pdb) { Copy-Item $pdb (Join-Path $pkg 'lib\rarsdk.pdb') }

    Copy-Item (Join-Path $root 'rarsdk\rarsdk.h')            (Join-Path $pkg 'include\rarsdk.h')
    Copy-Item (Join-Path $root 'rarsdk\unrar_dll_iface.h')   (Join-Path $pkg 'include\unrar_dll_iface.h')
    Copy-Item (Join-Path $root 'rarsdk\include\learnarc\*.hpp') (Join-Path $pkg 'include\learnarc')

    foreach ($tfm in $csTfm) {
        Copy-Item (Join-Path $cs "bin\Release\$tfm\RarSdk.dll") (Join-Path $pkg "csharp\lib\$tfm\RarSdk.dll")
        $xml = Join-Path $cs "bin\Release\$tfm\RarSdk.xml"
        if (Test-Path $xml) { Copy-Item $xml (Join-Path $pkg "csharp\lib\$tfm\RarSdk.xml") }
    }
    Copy-Item (Join-Path $cs 'RarSdk.cs')        (Join-Path $pkg 'csharp\RarSdk.cs')
    Copy-Item (Join-Path $cs 'RarSdkNative.cs')  (Join-Path $pkg 'csharp\RarSdkNative.cs')
    Copy-Item (Join-Path $cs 'RarSdk.csproj')    (Join-Path $pkg 'csharp\RarSdk.csproj')
    Copy-Item (Join-Path $cs 'README.md')        (Join-Path $pkg 'csharp\README.md')
    Copy-Item (Join-Path $cs 'samples\Smoke\Program.cs')   (Join-Path $pkg 'csharp\samples\Smoke\Program.cs')
    Copy-Item (Join-Path $cs 'samples\Smoke\Smoke.csproj') (Join-Path $pkg 'csharp\samples\Smoke\Smoke.csproj')

    Copy-Item (Join-Path $root 'rarsdk\docs\API.md')     (Join-Path $pkg 'docs\API.md')
    Copy-Item (Join-Path $root 'rarsdk\README.md')       (Join-Path $pkg 'README.md')
    Copy-Item (Join-Path $root 'rarsdk\unrar\license.txt') (Join-Path $pkg 'LICENSE-UnRAR.txt')
    Copy-Item (Join-Path $root 'PUBLISHING.md')          (Join-Path $pkg 'PUBLISHING.md')

    $sha = (Get-FileHash $dll -Algorithm SHA256).Hash.ToLower()
    $built = Get-Date -Format 'yyyy-MM-dd'
    $size = (Get-Item $dll).Length
    $versionTxt = @(
        "rarsdk $Version (win-x64)",
        ("built:      " + $built),
        "dll sha256: $sha",
        ("dll size:   " + $size + " bytes"),
        "",
        "Contents: bin\rarsdk.dll  lib\rarsdk.lib  lib\rarsdk.pdb",
        "          include\rarsdk.h  include\unrar_dll_iface.h  include\learnarc\*.hpp",
        "          bin\learnarc.exe",
        "          csharp\  managed bindings (netstandard2.0 + net8.0)",
        "          docs\API.md  full C API reference",
        "",
        "Not included: RAR LZ/Huffman/PPMd compression (proprietary).",
        "The writer emits store-method RAR5 archives; extraction handles every",
        "method WinRAR 7.23 can produce.",
        "",
        "License: our code - see README.md; UnRAR engine - LICENSE-UnRAR.txt."
    ) -join [Environment]::NewLine
    Set-Content -Path (Join-Path $pkg 'VERSION.txt') -Value $versionTxt -Encoding UTF8

    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $zip = Join-Path $OutDir "rarsdk-$Version-win64.zip"
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    Compress-Archive -Path $pkg -DestinationPath $zip -CompressionLevel Optimal
    Get-Item $zip | Select-Object FullName, Length
} finally {
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
}
