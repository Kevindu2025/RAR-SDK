# Publishing model

This repository carries **two branches with different distribution rules**.

| Branch | Name | Publishable | Contains |
|---|---|---|---|
| `main` | publishable | **Yes** | `rarsdk/` source, `learnarc/` source, build scripts, tests, docs, licenses |
| `research` | research | **No** | everything in `main`, **plus** `_rev/` reverse-engineering artifacts, the WinRAR 7.23 binary distribution, and the IDA database `Rar.exe.i64` |

`research` exists for study and interoperability verification only. **Never publish it, never ship artifacts built from it to third parties.**

## Why the split

Three categories of material live in this working tree, with three different legal statuses:

1. **Our own code** — `rarsdk/rs_*.cpp`, `rarsdk/la_*.cpp`, `learnarc/`.
   Written from public format documentation. Freely publishable.

2. **Vendored UnRAR 7.23** — `rarsdk/unrar/`.
   Redistribution *is* allowed, but only under the UnRAR freeware license, whose
   clause 2 reads:

   > UnRAR source code may be used in any software to handle RAR archives
   > without limitations free of charge, but cannot be used to develop RAR
   > (WinRAR) compatible archiver and to re-create RAR compression algorithm,
   > which is proprietary.

   `rarsdk/unrar/license.txt` must therefore be shipped verbatim with any
   distribution that contains these sources. `rarsdk.h` restates this.

3. **WinRAR binaries and reverse-engineering output** — `Rar.exe`,
   `WinRAR.exe`, `RarExt*.dll`, `*.SFX`, `RarArc.UWP.tar`, `_rev/`, `Rar.exe.i64`.
   The WinRAR binaries are a proprietary, EULA-restricted commercial
   distribution and are **not redistributable**. `_rev/` contains decompiled
   proprietary code and analysis of the RAR compression algorithms.

## What the publishable branch actually does

The `main` branch contains a RAR5 **writer that only produces "store" method
archives** — no RAR LZ/Huffman/PPMd compression is implemented, because that
algorithm is proprietary and re-implementing it is exactly what the UnRAR
license forbids. `rarsdk_LaLzh*` and `rarsdk_LaPpm*` are independent teaching
implementations that are **not** RAR-compatible.

Reading and extracting RAR archives is fully supported, and the SDK's output
is verified byte-level against official WinRAR 7.23 (`rar t`, `rar r`).

## Rules for `main`

- Do **not** commit the WinRAR binary distribution or `_rev/`.
  `.gitignore` enforces this; `research` force-adds them.
- Keep `rarsdk/unrar/license.txt` intact and ship it with any release.
- Keep the license note at the top of `rarsdk/rarsdk.h` intact.
- Do not add code that re-implements the proprietary RAR compression
  algorithms. Doing so would violate the UnRAR license terms and remove the
  basis for publishing this branch at all.
- `rarsdk/README.md` and `rarsdk.h` must describe the same capabilities.

## Verifying a release

```powershell
git checkout main
cd rarsdk
build_rarsdk.bat
# then run the test suite; archives it produces must pass official
# WinRAR 7.23 `Rar.exe t` (see rarsdk/README.md "Interop test matrix")
```

If `Rar.exe` is not available, the SDK's own round-trip tests still run —
but they do not prove interoperability, so a release should not be tagged
until the official checks pass.

## Building the release package

On `main`, after the release builds:

```powershell
rarsdk\build_rarsdk_release.bat
learnarc\build_learnarc.bat
powershell -File rarsdk\tools\make_dist.ps1 -Version 1.0.0
```

This writes `dist\rarsdk-1.0.0-win64.zip` containing `bin\rarsdk.dll`,
`bin\learnarc.exe`, `lib\rarsdk.lib`, the headers, `rarsdk/README.md` and the
UnRAR license. The script refuses to run when `_rev\pack5\rar5pack.cpp`
exists, so a DLL built with the research-only RAR5 encoder can never be
shipped by accident.

