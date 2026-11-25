# AGENTS.md — RAR research repo (`D:\tmp\RAR`)

Windows x64 only. Everything here is MSVC `cl.exe` + IDA. No CI, no package manager.

## Branches: two, with different distribution rules

| Branch | Publishable | Contents |
|---|---|---|
| `main` | **Yes** | `rarsdk/`, `learnarc/`, `tools/`, build scripts, tests, docs, licenses |
| `research` | **No** | everything in `main`, **plus** `_rev/`, the WinRAR 7.23 binaries, `Rar.exe.i64` |

`git checkout` between them **deletes/adds files in the working tree** — the
WinRAR binaries and `_rev/` exist only on `research`. `fetch_winrar.bat`
explains how to obtain them if you only have `main`. Read `PUBLISHING.md`
before changing anything about licensing or branch membership.

Never commit the WinRAR binaries to `main`, and never add code that
re-implements the proprietary RAR compression algorithms — that would violate
the UnRAR license and destroy the basis for publishing `main`.

## Layout (4 independent projects, not one build)

| Path | What it is |
|---|---|
| `rarsdk/` | The real deliverable: `rarsdk.dll` (C ABI, `rarsdk.h`). RAR5 extract (bundled UnRAR 7.23), RAR5 **store-only** writer, crypto/RS primitives, LArc container. `rarsdk/README.md` is authoritative. |
| `learnarc/` | Standalone teaching compressor `learnarc.exe`. Header-only C++ (`src/*.hpp`, namespace `learnarc`). CLI: `a/x/l/t` with `-m0` store `-m1` lzh `-m2` ppm, `-p<pw>`, `-o<order>`. |
| `rarsdk/tools/` | Analysis helpers: `parse_rar5.py` (RAR5 structure dumper), `rar5_kdf.py` (reference KDF), `kdf_verify.c`, `kdf_diff.py`. |
| `_rev/` | **[research branch only]** Reverse-engineering artifacts of WinRAR `Rar.exe` 7.23. IDA database `Rar.exe.i64` (root), decompiled pseudo-C in `_rev/*.c`, IDAPython scanners `scan*.py` → `scan*.txt`. **`_rev/REPORT.md` is the consolidated writeup — read it before re-deriving anything.** |
| root | **[research branch only]** WinRAR 7.23 binary distribution (`Rar.exe`, `UnRAR.exe`, `WinRAR.exe`, `*.SFX`, `*.lng`) + scratch `.obj` files. Binaries are the *oracle* for interop testing. |

`dist/` is empty. `rarsdk/include/learnarc/` is a copy of `learnarc/src/` headers so C++ users can `#include` them directly.

## The RAR5 KDF is a serial chain — never parallelize it

`rarsdk/rs_writer.cpp` `pbkdf2_rar5()` implements UnRAR 7.23's `crypt5.cpp`
PBKDF2, which produces **three** checkpoints (Key / HashKey / PswCheck) from
**one shared `U1`/`Fn` accumulator**:

```c
uint CurCount[] = { Count-1, 16, 16 };   // UnRAR 7.23 crypt5.cpp
```

A previous revision ran those three segments under
`#pragma omp parallel for` over `i`, with shared state. That silently
produced **wrong keys for lg2 >= 12** (WinRAR's default is lg2=15), which
made the SDK unable to decrypt its own encrypted archives and made official
`Rar.exe t -p<password>` report "wrong password". Only
`build_rarsdk_release.bat` enables `/openmp`, so only release builds were
affected.

**Keep this loop strictly serial.** If you touch it, re-verify against
`tools/rar5_kdf.py` and the fixed vectors in `rarsdk/test_all.c`.

## Build

```
rarsdk\build_rarsdk.bat          # debug-ish build -> rarsdk\bin\rarsdk.dll (+ .lib .exp .pdb)
rarsdk\build_rarsdk_release.bat  # release: /GL /LTCG /arch:AVX2 /O2, wipes obj_release first
learnarc\build_learnarc.bat      # -> learnarc\learnarc.exe
```

Gotchas:
- Both scripts hardcode `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat`. If VS is elsewhere, edit the `VC=` line. VS **18** BuildTools specifically.
- `build_rarsdk.bat` **caches objects**: it skips `cl` when `obj\X.obj` already exists. Delete `rarsdk\obj\` to force a full rebuild. The release script always recompiles everything.
- Both scripts `exit /b 0` even on link failure — **check that `bin\rarsdk.dll` exists / the "OK"/"=== RELEASE OK ===" line printed**, don't trust the exit code.
- Required defines: `/DRARSDK_BUILD /DRARDLL /DUNRAR /DSILENT /D_FILE_OFFSET_BITS=64 /DNOMINMAX`. `RARSDK_BUILD` flips `__declspec(dllexport)` ↔ `dllimport` in `rarsdk.h` — consumers must NOT define it.
- `rarsdk.def` is the export list. **Adding a public API function requires adding it to `rarsdk.def`** or it won't be exported.
- Build order in the script is UnRAR objects → `rs_*` writer objects → `la_*` wrappers → link. `la_*` need `/I rarsdk\include`.

## Tests

```
rarsdk\test_all.c         # 55 public API functions, per-assertion PASS/FAIL
rarsdk\test_sdk.c         # RAR5 end-to-end (older, path-hardcoded)
rarsdk\test_larc.c        # LArc / primitives end-to-end
rarsdk\bench.c            # throughput of CRC32 / Blake2sp / AES / SHA-256
learnarc\test\test_learnarc.ps1   # full learnarc matrix
```

- There is **no test runner script**. None of these are compiled by the build
  scripts — compile them by hand against `bin\rarsdk.lib`:
  ```powershell
  cl /nologo /O2 /W3 /utf-8 /I. test_all.c /Febin\test_all.exe bin\rarsdk.lib advapi32.lib user32.lib shell32.lib ole32.lib
  ```
- `test_all.c` is the **most complete** suite (88 assertions). It has one
  known-wrong assertion: `rarsdk_Blake2spFile(L"rarsdk.h")` uses a relative
  path, so it fails unless the exe runs from `rarsdk\`. Fix it to use an
  absolute path derived from the exe location.
- `test_sdk.c` **hardcodes** output paths under
  `C:\Users\Kevin\AppData\Local\Temp\opencode\rar_rev\rrtest\` and invokes
  `D:\tmp\RAR\Rar.exe` by absolute path. It expects the test dir to exist and
  expects `Rar.exe` present at that path.
- `test_sdk.c` also asserts on files in the **repo root**:
  `D:\tmp\RAR\fixed.sdkrrc.rar`. The `rar r` repair step writes there.
- `test_learnarc.ps1` hardcodes `D:\tmp\RAR\learnarc\...` paths and expects
  `learnarc.exe` to already be built.
- **Interop rule**: anything the SDK writes must be verified with the official
  `Rar.exe t` / `Rar.exe r`. That binary lives only on the `research` branch —
  check it out, or fetch it via `fetch_winrar.bat`. Wrong password ⇒ rc `-5`
  (`RARSDK_E_PASSWORD`). Tampered archive ⇒ rc `-2` (`RARSDK_E_IO`) / CRC
  mismatch.
- Return codes are negative on failure — see the `RARSDK_E_*` block in
  `rarsdk.h` (`-1` param, `-2` IO, `-4` format, `-5` password, `-10`
  unsupported).
- **Adding a KDF regression vector**: use `rarsdk/tools/rar5_kdf.py` as the
  reference implementation (it reproduces UnRAR 7.23 exactly) and
  `rarsdk/tools/kdf_verify.c` to compare the SDK against a known
  salt/pswcheck pair taken from an archive produced by official `Rar.exe`.

## Non-obvious constraints

- **RAR compression is proprietary and NOT implemented.** The SDK writer supports *store only*; `RARSDK_MFAST..MBEST` are read-only. `rarsdk_LaLzh*` / `rarsdk_LaPpm*` are independent teaching implementations and are **not** RAR-compatible.
- **RAR5 does not use PPMd** (that's RAR3/RAR4 only). See `_rev/REPORT.md` §4.2 — an earlier draft of this file got this wrong.
- Legal: UnRAR source carries a freeware license (`rarsdk/unrar/license.txt`) that forbids using it to re-create the proprietary RAR compression algorithm. `rarsdk.h` header and `rarsdk/README.md` both restate this — keep them intact.
- `rarsdk/unrar/` is **vendored, unmodified upstream UnRAR 7.23**. Don't refactor it; only `rs_*.cpp` / `la_*.cpp` are ours.
- `rarsdk/README.md` marks `rrparse*.c`, `rrmk*.c`, `rrcrc*.c`, `rrclone.c`, `myblake2.c`, `blake_ref.c`, `test_*.cpp` as **scratch — not part of the build**. Same for the `*.obj` files littering the repo root.
- `la_aes.cpp` is an **intentionally empty** forwarding stub; the real
  implementation lives in `la_aes_opt.cpp` (AES-NI). Do not add bodies to
  `la_aes.cpp` — you would get duplicate symbols.
- **Known gap**: `la_aes_opt.cpp` defines a public `rarsdk_HasAesNi()` that is
  listed in **neither** `rarsdk.def` nor `rarsdk.h`, so it is invisible to
  callers. Export it or drop it.
- **Known gap**: nothing verifies that `rarsdk.def` and the declarations in
  `rarsdk.h` agree. A function can be declared and simply not exported.

## Reverse engineering (`_rev/`) — research branch only

- `Rar.exe.i64` (root, 16 MB) is the named IDA database — 35+ semantic names already applied (`SHA1_Transform`, `RAR3_SetCryptKeys`, `RS16_GaussInverseMatrix`, `Blake2sp_Transform`, `x86_E8E9_Filter`, …). Open it; don't re-analyze `Rar.exe`.
- Headless IDA pattern: `& "C:\Program Files\IDA Professional 9.3\idat.exe" -A -S"<_rev\scanN.py>" "D:\tmp\RAR\Rar.exe"`. `idat` reuses the existing `.i64`.
- `scan*.py` write to `C:\Users\Kevin\AppData\Local\Temp\opencode\rar_rev\scanN.txt` — **absolute paths, not repo-relative**. Edit the `OUT` constant if you add a scanner.
- `_rev/*.c` are IDA's decompiled output with `_<addr>` suffixes in filenames (e.g. `SHA1_core_140069e3c.c`). They are analysis scratch, not compilable sources.
- Known gotchas already recorded in `REPORT.md`: RAR5 RS uses GF(2^16) poly `0x1100B`; RAR3 header encryption uses a *modified* SHA-1 (`SHA1_hashMod`); RAR5 KDF IV is PBKDF2 output folded 32→8 bytes by XOR; RAR3 file CRC32 stores low-31-bits inverted.
- `_rev/scan*.txt` are the raw scan logs — grep these before writing a new scanner.

## Conventions

- C++17, MSVC, `/utf-8`, `/W3`, `/EHsc`. Names: `snake_case` functions/vars, `PascalCase` structs.
- The SDK's public surface is a **C ABI with `__stdcall`** (`RARCALL`) — keep new exports `__stdcall`.
- Chinese is used throughout the source comments and `_rev/REPORT.md`; English in `rarsdk/README.md` and `rarsdk.h`.
- The repo has no git. Don't assume a clean tree or any VCS workflow.
