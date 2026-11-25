# rarsdk — RAR / LArc Archive Development Kit

Windows x64 SDK for archive work, plus the reverse-engineering workspace it
grew out of.

> **Two branches, two distribution rules.** See [PUBLISHING.md](PUBLISHING.md).
>
> | Branch | Publishable | Use it for |
> |---|---|---|
> | `main` | **Yes** | Building and shipping `rarsdk.dll` / `learnarc.exe` |
> | `research` | **No** | Study, interoperability verification, proprietary-format analysis |
>
> `research` additionally contains `_rev/` (IDA decompilation of WinRAR 7.23),
> the WinRAR binary distribution, and the `Rar.exe.i64` IDA database. Those are
> proprietary and must not be redistributed.

## What is here

```
rarsdk/      the deliverable: rarsdk.dll (C ABI, rarsdk.h)
learnarc/    standalone teaching compressor (learnarc.exe)
_rev/        reverse-engineering artifacts            [research branch only]
tools/       analysis helpers: RAR5 structure parser, reference RAR5 KDF
```

### `rarsdk` — five parts behind one C ABI

| Part | Capability | Notes |
|---|---|---|
| 1 | **RAR5 extraction** | official UnRAR 7.23 engine, wrapped in a clean C API |
| 2 | **RAR5 creation** | clean-room writer, **store method only**, byte-level interop with WinRAR 7.23 |
| 3 | **RAR5 primitives** | vint, CRC32, BLAKE2sp, `Rar5KDF`, `Rar3KDF`, AES-256-CBC, RS16 GF(2^16) |
| 4 | **Crypto / compression primitives** | SHA-256, HMAC, PBKDF2, AES (AES-NI accelerated), LZ77+Huffman, PPM |
| 5 | **LArc container** | self-contained teaching format; *not* RAR-compatible |

`rarsdk/README.md` is the authoritative API and format documentation.

### What is deliberately **not** implemented

The proprietary RAR compression algorithms (LZ / Huffman / PPMd). Part 2
writes **store** archives only; `rarsdk_LaLzh*` and `rarsdk_LaPpm*` are
independent teaching implementations that are **not** RAR-compatible.

This is not an oversight — the UnRAR license (clause 2) forbids using UnRAR
source to re-create the RAR compression algorithm, and that restriction is
precisely what makes the publishable branch publishable.

## Build

Requires Visual Studio Build Tools with the C++ toolset, x64.

```powershell
cd rarsdk
build_rarsdk.bat            # -> rarsdk\bin\rarsdk.dll + .lib
build_rarsdk_release.bat    # optimized: /GL /LTCG /arch:AVX2
cd ..\learnarc
build_learnarc.bat          # -> learnarc\learnarc.exe
```

See [AGENTS.md](AGENTS.md) for build and test gotchas that are easy to trip
over (object caching, exit codes, hardcoded toolchain paths).

## Verify

Interoperability is proven against the official WinRAR 7.23 `Rar.exe`:

```powershell
cd rarsdk\bin
& D:\tmp\RAR\Rar.exe t -y -p<password> sdkenc.rar   # -> all OK
& D:\tmp\RAR\Rar.exe t -y sdkrr.rar                 # -> file + recovery record OK
```

The SDK's own suite covers all 55 public API functions
(`rarsdk/test_all.c`, `rarsdk/test_larc.c`).

## License

Our own code is free to use and publish. The bundled UnRAR 7.23 sources under
`rarsdk/unrar/` remain under Alexander Roshal's UnRAR freeware license and
**must be redistributed with their license text intact** — see
`rarsdk/unrar/license.txt` and the note at the top of `rarsdk/rarsdk.h`.
