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
| `_rev/pack5/` | **[research branch only]** RAR5 LZ77+Huffman encoder behind the `RARSDK_RAR5_PACK` hook. `rar5pack.cpp`, Python reference, interop tests. |
| `_rev/pack4/` | **[research branch only]** RAR4 writer with store + PPMd (`rar4pack.exe`, `ppmd4.cpp`, `rar4write.cpp`). Standalone; **not linked into `rarsdk.dll`**. `README.md` explains scope and limits. |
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
rarsdk\build_tests.bat           # build + run the test suite (test_all, test_larc)
rarsdk\build_tests.bat /buildonly
learnarc\build_learnarc.bat      # -> learnarc\learnarc.exe
_rev\pack4\build_pack4.bat       # -> _rev\pack4\rar4pack.exe (research only)
```

Gotchas:
- Both rarsdk scripts hardcode `C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvarsall.bat`. If VS is elsewhere, edit the `VC=` line. VS **18** BuildTools specifically.
- `build_rarsdk.bat` **caches objects**: it skips `cl` when `obj\X.obj` already exists. Delete `rarsdk\obj\` to force a full rebuild. The release script always recompiles everything.
- Both rarsdk scripts `exit /b 0` even on link failure — **check that `bin\rarsdk.dll` exists / the "OK"/"=== RELEASE OK ===" line printed**, don't trust the exit code.
- Required defines: `/DRARSDK_BUILD /DRARDLL /DUNRAR /DSILENT /D_FILE_OFFSET_BITS=64 /DNOMINMAX`. `RARSDK_BUILD` flips `__declspec(dllexport)` ↔ `dllimport` in `rarsdk.h` — consumers must NOT define it.
- `rarsdk.def` is the export list. **Adding a public API function requires adding it to `rarsdk.def`** or it won't be exported.
- Build order in the script is UnRAR objects → `rs_*` writer objects → `la_*` wrappers → link. `la_*` need `/I rarsdk\include`.
- `/openmp` is intentionally **not** enabled anywhere. See the KDF section above before adding it.

## Tests

```
rarsdk\build_tests.bat   # builds and runs test_all.exe + test_larc.exe
```

Individual programs in `rarsdk\bin\`:

| Program | Covers |
|---|---|
| `test_all.exe` | every public API function, per-assertion PASS/FAIL (111 assertions) |
| `test_larc.exe` | LArc container + crypto/compression primitives |
| `test_sdk.exe` | RAR5 end-to-end (legacy; hardcodes paths under `%LOCALAPPDATA%\Temp\opencode\rar_rev\rrtest\`) |
| `test_hp.exe` | interop checks that need `Rar.exe`: header encryption (`-hp`), non-ASCII passwords, encrypted empty files, and a real `rar r` recovery-record repair. **Only built when `Rar.exe` exists** (`..\Rar.exe` or `%RAREXE%`), otherwise reported as skipped |
| `hashfile.exe` | BLAKE2sp + CRC32 of a file |
| `bench.exe` | throughput of CRC32 / Blake2sp / AES / SHA-256 |

- The suite resolves *inputs* (`rarsdk.h`, `Rar.exe`) relative to the **exe's
  own location**, and each program `chdir`s into `%TEMP%\rarsdk_test_<name>`
  before writing its scratch archives. Never reintroduce CWD-relative inputs,
  and never write test artifacts to the caller's CWD — running from `C:\` (not
  writable) used to crash the suite.
- `build_tests.bat` deletes each target exe **before** compiling, so a failed
  compile can never leave a stale binary behind to be run and reported as a
  pass. Keep that ordering.
- **Interop rule**: anything the SDK writes must be verified with the official
  `Rar.exe t` / `Rar.exe r`. That binary lives only on the `research` branch —
  check it out, or fetch it via `fetch_winrar.bat`. Wrong password ⇒ rc `-5`
  (`RARSDK_E_PASSWORD`). Tampered archive ⇒ rc `-2` (`RARSDK_E_IO`) / CRC
  mismatch.
- Return codes are negative on failure — see the `RARSDK_E_*` block in
  `rarsdk.h` (`-1` param, `-2` IO, `-4` format, `-5` password, `-10`
  unsupported).
- **KDF regression vectors**: `rarsdk/tools/rar5_kdf.py` is the reference
  implementation (reproduces UnRAR 7.23 exactly); `tools/gen_kdf_vectors.py`
  emits C initializers from it; `tools/check_vectors.py` validates that a
  `test_all.c` initializer has the right byte count and values.
  `tools/parse_rar5.py` dumps a RAR5 archive's structure.

## Non-obvious constraints

- **RAR compression is proprietary and NOT implemented.** The SDK writer supports *store only*; `RARSDK_MFAST..MBEST` are read-only. `rarsdk_LaLzh*` / `rarsdk_LaPpm*` are independent teaching implementations and are **not** RAR-compatible.
- **RAR5 does not use PPMd** (that's RAR3/RAR4 only). See `_rev/REPORT.md` §4.2 — an earlier draft of this file got this wrong.
- Legal: UnRAR source carries a freeware license (`rarsdk/unrar/license.txt`) that forbids using it to re-create the proprietary RAR compression algorithm. `rarsdk.h` header and `rarsdk/README.md` both restate this — keep them intact.
- `rarsdk/unrar/` is **vendored, unmodified upstream UnRAR 7.23**. Don't refactor it; only `rs_*.cpp` / `la_*.cpp` are ours.
- `rarsdk/README.md` marks `rrparse*.c`, `rrmk*.c`, `rrcrc*.c`, `rrclone.c`, `myblake2.c`, `blake_ref.c`, `test_*.cpp` as **scratch — not part of the build**. Same for the `*.obj` files littering the repo root.
- `la_aes.cpp` is an **intentionally empty** forwarding stub; the real
  implementation lives in `la_aes_opt.cpp` (AES-NI). Do not add bodies to
  `la_aes.cpp` — you would get duplicate symbols.
- `rarsdk_HasAesNi()` reports whether the AES-NI path is active (1) or the
  software fallback is in use (0). Output is identical either way; only
  throughput differs. Measured on this machine: ~5.2 GB/s with AES-NI vs
  ~375 MB/s for SHA-256, so AES is not the bottleneck.
- **Export surface is checked, not assumed**: `tools/check_exports.py`
  (`--dll` mode) compares `rarsdk.h` declarations, `rarsdk.def` and the DLL's
  real export table, and `build_tests.bat` runs it. This was added after
  `rarsdk_LArcWriterFree` turned out to be listed in the `.def` but exported as
  an alias of `rarsdk_LArcReaderClose`: the definitions in `la_*.cpp` sat inside
  `extern "C"` but lacked `RARAPI` (`__declspec(dllexport)`), so the linker
  resolved the name to a neighbouring symbol. Both bodies were `delete ptr` at
  the time, so every test still passed. **Every `rarsdk_*` definition in
  `la_*.cpp` needs the `RARAPI` prefix**; `tools/fix_export_attrs.py` can add
  any that are missing.
- **UnRAR's dll password is ANSI, the RAR5 KDF is UTF-8.** `CryptData::SetKey50`
  hashes `WideToUtf(password)`, but `RARSetPassword(char*)` decodes its argument
  with `CharToWide()` → `MultiByteToWideChar(CP_ACP, ...)` (`unrar/dll.cpp:463`,
  `unrar/unicode.cpp:85`). Passing UTF-8 bytes therefore mangles every
  non-ASCII password — the writer and the reader disagree and a *correct*
  password is reported as wrong (it even round-trips as `-5` in
  `rarsdk_TestArchive`). `rs_bridge.cpp:narrow_password()` converts UTF-16 →
  the ANSI code page before calling `RARSetPassword` and returns
  `RARSDK_E_UNSUPPORTED` if a character is not representable there. Never
  "simplify" that back to `CP_UTF8`; `test_all.c` and `test_hp.c` cover it with
  `P@ssw0rd-中文`.
- **A missing password is a password error, not a format error.** UnRAR answers
  `ERAR_MISSING_PASSWORD` (22) and `ERAR_BAD_PASSWORD` (24); both must map to
  `RARSDK_E_PASSWORD`.
- **Empty files are encrypted too.** WinRAR writes the CRYPT extra (salt, IV,
  PswCheck) even when the payload is 0 bytes and pads the data area to one AES
  block. Skipping empty entries made an "encrypted" archive fully readable —
  and testable — without the password.
- **A recovery record's parity block must be exactly as long as its data
  block.** The writer emits an N=1/M=1 clone record (parity == data), so
  rounding the covered length up to an even size broke `rar r` whenever that
  length was odd — which is the normal case with file encryption, because the
  packed size is AES-padded to 16 bytes. `rar r` then said "cannot recover
  data" and fell back to rebuilding. Keep `Xpad == X`.
- **The RR clone is limited to 1 MiB of covered data.** WinRAR reads the RR
  subdata through a 1 MiB buffer: a record of exactly `0x100000` bytes is
  accepted, `0x100001` makes `rar t` report "recovery record is damaged" for
  the whole archive. Since subdata = 80 + X, `rarsdk_CreateClose` refuses
  (`RARSDK_E_UNSUPPORTED`) when `X + 80 > 0x100000` and **clears
  `MHFL_PROTECT` in the already-written MAIN header** — without that the
  archive stays valid but still fails `rar t`. `main_clear_arcflags()` rewrites
  the plaintext or AES-CBC header in place and recomputes its CRC. Full
  WinRAR-compatible ND/NR sharding (WinRAR uses ND=200/NR=10 with GF(2^16)
  parity shards) is still TODO.
- **RAR5 compression is behind a build-time hook, research only.**
  `rs_create.cpp` compresses only under `#ifdef RARSDK_RAR5_PACK`; the
  implementation lives in `_rev/pack5/rar5pack.cpp`, which exists only on
  `research`. Both build scripts define the macro and link the file **only if
  it exists**, so `main` stays store-only and compiles unchanged. Keep the
  hook in `main`? No: `main` must contain no proprietary compressor. In the
  hook, `compInfo = (method & 7) << 7`, `storedDataSize` is the packed length
  AES-aligned to 16, FILE CRC32 stays the *original* data, and any
  `method > RARSDK_MBEST` (including PPMd 5) returns
  `RARSDK_E_UNSUPPORTED`. Verified end-to-end against `Rar.exe t/x` and
  `rar r` by `_rev/pack5/test_sdk_pack.py`.
- **The RAR5 encoder mirrors WinRAR's dictionary buckets, not a fixed window.**
  (Not on `main`: no hook is compiled there, every entry is stored and the
  dictionary code stays 0 = 128 KB.)
  `p50_dict_for_size()` picks the smallest 128 KB bucket strictly larger than
  the file (cap 32 MB) and advertises it in `compInfo` bits 10..13, so matches
  can use the same range WinRAR would. One dict-sized chunk is tokenized in one
  pass (chunk boundaries no longer reset the matcher) and the output is split
  into 128 KB Huffman blocks at token boundaries. The matcher is a **binary
  search tree in LZMA's BT4 shape** (`p50_bt_walk`, 1M hash buckets, 8-byte
  prefix compares, identical prefixes collapse by adopting the node's
  subtrees), so `tries` bounds tree nodes visited, not a hash chain; 512 is
  already past the point where deeper search changes the output. Matches are
  chosen by estimated gain (`len * litbits - cost`) rather than longest-match,
  and the four cached distances plus `LastLength` are used as rep tokens
  (258+k / 257). m1–m3 are greedy + lazy; **m4 is a price-driven bounded DP**
  (`p50_dp_parse`) over 64 KB windows: each position carries cumulative bits
  and the decoder state (four cached distances + last length) of its best
  path, and relaxes literals, the four rep distances and matches at the
  best-gain and longest lengths (3..16, the last 8 and powers of two). A token
  may cross the window end, so the boundary is always a token boundary and the
  state is carried into the next window. m2/m3/m4 try both the E8/E9 filter
  and the stride delta filter as complete alternative parses and keep the
  smallest, so filters can never make output bigger. Debug knobs (must be set
  in the environment **before** the process starts; `getenv` cannot see
  runtime changes made by the test driver): `P50_NOFILTER`, `P50_NODELTA`,
  `P50_NOLAZY`, `P50_NOREP`, `P50_LAZY_MARGIN`, `P50_LAZY_MAXLEN`,
  `P50_TRIES`, `P50_BLOCK`, `P50_OPT`, `P50_NOOPT`.
  Measured against `Rar.exe` (`bench_ratio.py` / `bench_one.py`, release
  build): m1 −9.9%, m2 −4.7%, m3 +2.6%, m4 +0.3% on the small-file corpus;
  20 MB text −10.4% / −1.4% / +0.7% / **−1.3%**, 20 MB PE −11.9% / −3.2% /
  +0.2% / **−2.8%**. The DP closed the parser gap: m4 used to be 2–4% behind
  `Rar.exe` and is now ahead on both large corpora (m4 is 3.9% smaller than
  m3 on text, 3.3% on PE), while m3 (greedy) is still slightly behind. Speed
  is now the problem — 20 MB text m4 ≈50 s vs 0.3 s, because every position
  walks the tree, does ~50 relaxations and the plain/E8E9/delta candidates
  each parse the whole chunk. A two-pass price model (real Huffman lengths
  from a first parse) is implemented behind
  `P50_REFINE`/`P50_LITENT`/`P50_NOSLOT` but **off**:
  slot-only prices gained 0.19% on text and lost 0.10% on PE, and pricing
  literals at their measured code length was much worse (+0.7% / +0.4%).
  Next steps: parallelize the three candidate parses, widen the DP candidate
  set (more distances/lengths or a larger window), then adaptive per-block
  prices.
- **RAR4 PPMd is a separate research-only writer, never in the DLL.** RAR5 has
  no PPMd (that is RAR3/RAR4, method `0x35`, unpack version 29), so
  `_rev/pack4/` implements its own RAR4 container + PPMd encoder. It is
  deliberately not linked into `rarsdk.dll`: doing so would diverge
  `rarsdk.h`/`rarsdk.def` between `main` and `research`. `rar4pack.exe` is
  verified with official `Rar.exe t/x`, `UnRAR.exe t` and
  `rarsdk_ExtractArchive` (`test_pack4.py`). Non-ASCII names get a
  `LHD_UNICODE` tail (raw UTF-16 groups, see `unrar/encname.cpp`), so emoji and
  Cyrillic names survive `Rar.exe`/UnRAR. Limits: store + PPMd only, no RAR4
  LZ/solid/encryption/RR, no PPM-internal LZ matches (larger output than
  WinRAR's `-m5`). Keep it on `research`.

- `rarsdk_CreateAddData(w, name, NULL, 0)` stores an **empty file**; it must not
  fall through to the "read from disk" branch, which used to call
  `_wfopen(NULL)` and fail-fast the host process. Any non-zero size with a
  `NULL` buffer is `RARSDK_E_PARAM`.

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
- The repo is a git repository with the `main` / `research` split described at
  the top. Don't assume a clean tree: `git status` first, and remember that
  switching branches adds/removes the WinRAR binaries and `_rev/`.
