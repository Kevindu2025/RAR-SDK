# rarsdk API reference — 1.1.0

Windows x64 C ABI for RAR archive **reading / extraction / testing / recovery**
and for RAR5 archive **writing** (store method, AES-256 encryption, Reed–Solomon
recovery records). One DLL, one header, one import library.

* Header: `include\rarsdk.h` (plus `unrar_dll_iface.h`, which it includes)
* Binary: `bin\rarsdk.dll`, import library `lib\rarsdk.lib`
* Managed bindings: `csharp\` (`RarSdk.dll`, see `csharp\README.md`)

Contents

1. [Linking and calling convention](#1-linking-and-calling-convention)
2. [Version and error codes](#2-version-and-error-codes)
3. [Part 1 — extraction engine](#3-part-1--extraction-engine)
4. [Part 2 — archive creation](#4-part-2--archive-creation)
5. [Part 3 — RAR5 primitives](#5-part-3--rar5-primitives)
6. [Part 4 — generic crypto/compression primitives](#6-part-4--generic-cryptocompression-primitives)
7. [Part 5 — LArc container](#7-part-5--larc-container)
8. [Threading, memory and ownership](#8-threading-memory-and-ownership)
9. [Behaviour notes](#9-behaviour-notes)
10. [Examples](#10-examples)

---

## 1. Linking and calling convention

Every export is `__stdcall` and decorated with `RARAPI`
(`__declspec(dllimport)` for consumers, `dllexport` when `RARSDK_BUILD` is
defined). Strings are **UTF-16 (`wchar_t`)** in the public surface; the
extraction passthrough additionally keeps the ANSI variants that `unrar.dll`
has.

```c
#include "rarsdk.h"
#pragma comment(lib, "rarsdk.lib")
```

Link `rarsdk.lib`, copy `rarsdk.dll` next to your executable. The ABI is
**x64 only** (structs and `size_t` are pointer-sized). The DLL has no CRT
dependency beyond the system runtime and needs no registration.

Callers own every buffer, string and handle they pass in. Strings and input
data are only read for the duration of the call — except where the header
explicitly says the pointer outlives it (`rarsdk_create_params::arcName` /
`password`, which the writer keeps until `rarsdk_CreateClose`).

---

## 2. Version and error codes

```c
#define RARSDK_VERSION_MAJOR 1
#define RARSDK_VERSION_MINOR 1
#define RARSDK_VERSION       0x00010001   /* major<<16 | minor */
```

| Code | Value | Meaning |
|---|---|---|
| `RARSDK_OK` | 0 | success |
| `RARSDK_E_PARAM` | -1 | invalid argument, NULL handle, bad range |
| `RARSDK_E_IO` | -2 | file could not be opened/read/written |
| `RARSDK_E_NOMEM` | -3 | allocation failure |
| `RARSDK_E_FORMAT` | -4 | malformed archive or data |
| `RARSDK_E_PASSWORD` | -5 | password missing or wrong |
| `RARSDK_E_EXISTS` | -6 | output exists and overwriting is disabled |
| `RARSDK_E_WRITE` | -7 | output file could not be created |
| `RARSDK_E_RANGE` | -8 | value outside the allowed range |
| `RARSDK_E_INTERNAL` | -9 | internal inconsistency |
| `RARSDK_E_UNSUPPORTED` | -10 | valid request this build cannot honour |

Negative means failure; zero means success. Functions documented as returning
a *count* (`rarsdk_RecoverArchive`, the LZ/PPM codecs) also use a negative
return for failure and a positive value for "how much".

```c
RARAPI const char* RARCALL rarsdk_ErrorString(int code);
```

Static, never-NULL English text for a code (`"ok"`, `"password missing or
wrong"`, …). Safe to call from any thread, no allocation.

```c
RARAPI int RARCALL rarsdk_GetDllVersion(void);
```

Returns `RAR_DLL_VERSION` (currently 9) of the embedded UnRAR engine — the
value `unrar.dll` would report.

---

## 3. Part 1 — extraction engine

A thin, renamed passthrough to the bundled UnRAR 7.23 engine. The structs in
`unrar_dll_iface.h` are byte-compatible with `unrar.dll`'s `dll.hpp`, so
existing `unrar` code ports by renaming the calls.

### 3.1 Handle lifecycle

```c
RARAPI void* RARCALL rarsdk_OpenArchiveEx(struct RAROpenArchiveDataEx *data);
RARAPI int   RARCALL rarsdk_CloseArchive(void *hArc);
```

`rarsdk_OpenArchiveEx` returns a handle, or `NULL` — in that case read
`data->OpenResult` (`ERAR_*`). `OpenMode` is `RAR_OM_LIST` (headers only) or
`RAR_OM_EXTRACT`. Set `ArcNameW` for UTF-16 paths. Every successful open must
be paired with exactly one `rarsdk_CloseArchive`.

```c
RARAPI int RARCALL rarsdk_ReadHeaderEx(void *hArc, struct RARHeaderDataEx *hd);
```

Returns `0` for a header, `ERAR_END_ARCHIVE` (10) at the end, anything else is
an error. Fill the struct with zeroes first. Sizes above 4 GiB arrive in the
`*SizeHigh` halves; `FileNameW` is UTF-16.

### 3.2 Per-entry processing

```c
RARAPI int RARCALL rarsdk_ProcessFileW(void *hArc, int operation,
                                       const wchar_t *destPath,
                                       const wchar_t *destName);
RARAPI int RARCALL rarsdk_ProcessFile(void *hArc, int operation,
                                      const char *destPath,
                                      const char *destName);
```

`operation`: `RAR_SKIP` (0), `RAR_TEST` (1), `RAR_EXTRACT` (2). Must be called
once for every header returned by `rarsdk_ReadHeaderEx` before reading the
next one — this is what advances the underlying stream past the payload.

### 3.3 Settings

```c
RARAPI void RARCALL rarsdk_SetCallback(void *hArc, UNRARCALLBACK callback,
                                       unsigned long userData);
RARAPI void RARCALL rarsdk_SetPassword(void *hArc, const char *password);
RARAPI void RARCALL rarsdk_SetPasswordW(void *hArc, const wchar_t *password);
```

The callback receives `UCM_*` progress and `UCM_NEEDPASSWORD*` prompts; return
a non-zero value to continue, `-1` from `UCM_NEEDPASSWORD` to abort.

**Password encoding:** the engine decodes the password through the ANSI code
page, not UTF-8. `rarsdk_SetPasswordW` and every UTF-16 convenience function
below convert with the current ACP, so `L"P@ssw0rd-中文"` works. A password
that cannot be represented in the current code page is rejected rather than
silently mangled.

### 3.4 One-shot helpers

```c
RARAPI int RARCALL rarsdk_TestArchive(const wchar_t *arcName,
                                      const wchar_t *password);
RARAPI int RARCALL rarsdk_ExtractArchive(const wchar_t *arcName,
                                         const wchar_t *destDir,
                                         const wchar_t *password);
RARAPI int RARCALL rarsdk_IsArchive(const wchar_t *arcName,
                                    unsigned int *flags);
```

* `rarsdk_TestArchive` — full decompression with CRC/BLAKE2sp verification.
  `RARSDK_E_PASSWORD` when the password is missing or wrong.
* `rarsdk_ExtractArchive` — extracts everything below `destDir`, creating
  directories as needed.
* `rarsdk_IsArchive` — signature sniff. **Returns `RARSDK_OK` (0) when the file
  is a readable RAR archive** and `1` when it is not; negative is a real error
  (`RARSDK_E_IO` for an unopenable path). `*flags` receives `ROADF_*`
  (`ROADF_VOLUME`, `ROADF_SOLID`, `ROADF_RECOVERY`, `ROADF_ENCHEADERS`, …).

`password` may be `NULL` for unencrypted archives.

### 3.5 Listing without extracting

```c
typedef int (RARCALL *rarsdk_entry_callback)(void *user,
                                             const wchar_t *name,
                                             unsigned long long unpackedSize,
                                             unsigned long long packedSize,
                                             unsigned int flags,
                                             unsigned int crc32,
                                             unsigned int method);
RARAPI int RARCALL rarsdk_ListArchive(const wchar_t *arcName,
                                      const wchar_t *password,
                                      rarsdk_entry_callback cb, void *user);
```

Walks the header chain with `RAR_SKIP`, so nothing is written to disk. `flags`:

| Bit | Meaning |
|---|---|
| 1 | directory |
| 2 | encrypted |
| 4 | split before |
| 8 | split after |
| 16 | solid |

`crc32`/`method` are the values from the file header (method 0 = store,
1..5 = LZ/PPMd written by other tools). Returning non-zero from the callback
stops the walk early and is **not** an error.

### 3.6 Recovery record test / repair

```c
RARAPI int RARCALL rarsdk_RecoverArchive(const wchar_t *arcName);
```

Validates the archive's `RR` service block and, when shards are damaged,
attempts repair through the UnRAR RS16 decoder.

| Return | Meaning |
|---|---|
| `> 0` | recovery record present and consistent (number of recovered blocks, 0 if nothing needed repair) |
| `0` | no recovery record in the archive |
| `< 0` | error (`RARSDK_E_FORMAT` for a damaged/unreadable record, `RARSDK_E_UNSUPPORTED` for header-encrypted archives) |

Header-encrypted (`-hp`) archives cannot be walked by this function and report
`RARSDK_E_UNSUPPORTED` — decrypt them with a password first.

---

## 4. Part 2 — archive creation

Clean-room RAR5 writer. Produces archives that WinRAR 7.x tests and extracts
without warnings.

### 4.1 Supported feature set

| Feature | Status |
|---|---|
| Store method (`RARSDK_MSTORE`) | yes |
| LZ methods 1–4 | rejected with `RARSDK_E_UNSUPPORTED` (the RAR algorithm is proprietary) |
| PPMd (method 5) | never accepted by this writer (read-only) |
| AES-256 file encryption, `-p` | yes (PBKDF2-HMAC-SHA256) |
| Header encryption, `-hp` | yes |
| Reed–Solomon recovery record, `-rr` | yes, ND/NR sharded |
| Solid, multi-volume | no (read/extract only) |

The writer emits store-method entries only. `rarsdk_LaLzh*` / `rarsdk_LaPpm*`
(Part 4) are independent teaching implementations that are **not** RAR
compatible; they are not an archive compressor.

`method > RARSDK_MBEST` is rejected up front, so a caller that passes 5 by
mistake gets an error instead of a corrupt entry.

### 4.2 Parameters

```c
struct rarsdk_create_params {
    const wchar_t *arcName;   /* archive path; overwritten if it exists */
    unsigned int   flags;     /* RARSDK_WF_* */
    const wchar_t *password;  /* required when any WF_ENCRYPT bit is set */
    unsigned int   kdfLg2;    /* 0 => 15; clamp to 0..24 */
    size_t         rrPercent; /* 0 = no RR; 1..100 */
    unsigned int   rrND;      /* 0 = auto; >0 = minimum data shards */
    unsigned int   rrNR;      /* 0 => rrND/4 */
};
```

* `RARSDK_WF_ENCRYPT_FILES` (0x01) — encrypt entry data.
* `RARSDK_WF_ENCRYPT_HEAD` (0x02) — encrypt all headers; implies readable
  only with the password.
* `kdfLg2` — log2 PBKDF2 iteration count. 15 is WinRAR's default; 24 is the
  maximum the KDF accepts.
* Recovery record: `rrPercent` is the parity share of the archive. `rrND` is a
  **minimum** data-shard count — the writer raises it when a record's subdata
  would exceed the 1 MiB the WinRAR tester reads. `rrNR` defaults to `rrND/4`
  (at least 1).

`arcName` and `password` are **borrowed for the lifetime of the writer** — keep
the buffers alive until `rarsdk_CreateClose`. (`wcscpy` into a stable array,
or a `Marshal.StringToHGlobalUni` block in .NET.)

### 4.3 Writer calls

```c
RARAPI RARSDK_WRITER* RARCALL rarsdk_CreateOpen(const struct rarsdk_create_params *p);
RARAPI int RARCALL rarsdk_CreateAddFile(RARSDK_WRITER *w, const struct rarsdk_add_params *ap);
RARAPI int RARCALL rarsdk_CreateAddData(RARSDK_WRITER *w, const wchar_t *arcName,
                                        const void *data, size_t dataSize);
RARAPI int RARCALL rarsdk_CreateAddDir(RARSDK_WRITER *w, const wchar_t *dirName);
RARAPI int RARCALL rarsdk_CreateClose(RARSDK_WRITER *w);
```

`rarsdk_CreateOpen` returns `NULL` on failure (no error channel; a bad path,
bad parameter or unrepresentable password all surface as `NULL`).

`rarsdk_CreateAddFile` takes the full struct:

```c
struct rarsdk_add_params {
    const wchar_t *srcName;          /* source path, or NULL for memory */
    const wchar_t *arcName;          /* name inside the archive; NULL => basename of srcName */
    const void    *data;             /* used when srcName == NULL */
    size_t         dataSize;
    unsigned int   method;           /* RARSDK_MSTORE */
    unsigned int   kdfLg2;           /* per-entry override; 0 => archive/default */
    int            addCrc32;         /* also store CRC32 alongside BLAKE2sp */
    int            isDir;            /* write a directory entry */
    unsigned long long mtime;        /* Windows FILETIME; 0 = not set */
    unsigned long long ctime;
    unsigned long long atime;
};
```

Notes:

* `rarsdk_CreateAddFile` reads the whole source file; use
  `rarsdk_CreateAddData` for large payloads already in memory.
* Empty entries are valid and, when encryption is on, are encrypted too
  (matching WinRAR).
* `rarsdk_CreateClose` writes the end block and, when `rrPercent > 0`, the
  recovery records, then closes and frees the writer. It must be called exactly
  once; the handle is invalid afterwards, even on failure.

Recovery-record cost is quadratic in archive size (see
[§9](#9-behaviour-notes)); above 4 GiB the writer returns
`RARSDK_E_UNSUPPORTED` and the archive is left without a recovery record.

### 4.4 One-shot helpers

```c
RARAPI int RARCALL rarsdk_PackFileToArchive(const wchar_t *arcName,
                                            const wchar_t *srcName,
                                            const wchar_t *storedName);
RARAPI int RARCALL rarsdk_PackDataToArchive(const wchar_t *arcName,
                                            const wchar_t *storedName,
                                            const void *data, size_t size);
```

Single-entry store archives with no encryption and no recovery record.

---

## 5. Part 3 — RAR5 primitives

For callers implementing the format themselves or validating SDK output.

### 5.1 vint

```c
RARAPI size_t RARCALL rarsdk_PutVint(unsigned long long v, unsigned char *out, size_t outSize);
RARAPI size_t RARCALL rarsdk_GetVint(const unsigned char *in, size_t inSize,
                                     unsigned long long *value);
```

`PutVint` returns bytes written (≤ 10) or 0 when `outSize` is too small.
`GetVint` returns bytes consumed (0 = malformed) and writes the value.

### 5.2 Checksums

```c
RARAPI unsigned int RARCALL rarsdk_CRC32(unsigned int startCRC, const void *data, size_t size);
RARAPI void RARCALL rarsdk_Blake2sp(const void *data, size_t size, unsigned char digest[32]);
RARAPI int  RARCALL rarsdk_Blake2spFile(const wchar_t *fileName,
                                        unsigned char digest[32], unsigned int *crc32);
```

`CRC32` is the reflected `0xEDB88320` variant (same as RAR/ZIP); pass `0` to
start. `BLAKE2sp` is RAR5's tree hash in its 8-lane parallel form.

### 5.3 Key derivation

```c
RARAPI int RARCALL rarsdk_Rar5KDF(const char *utf8Password,
                                  const unsigned char salt[16], unsigned int lg2Count,
                                  unsigned char key[32], unsigned char hashKey[32],
                                  unsigned char pswCheck[8]);
RARAPI int RARCALL rarsdk_Rar3KDF(const char *password, const unsigned char *salt,
                                  unsigned char key[16], unsigned char initV[16]);
```

`Rar5KDF` produces the three checkpoints from one serial PBKDF2 chain — this
must not be parallelised. `Rar3KDF` is the legacy SHA-1 0x40000-round variant;
`salt` may be `NULL`.

### 5.4 AES-256/128 CBC (RAR5 flavour)

```c
typedef struct RARSDK_AES RARSDK_AES;
RARAPI RARSDK_AES* RARCALL rarsdk_AESInit(int encrypt, const void *key,
                                          unsigned keyBits, const void *iv16);
RARAPI void RARCALL rarsdk_AESProcess(RARSDK_AES *ctx, void *data, size_t size);
RARAPI void RARCALL rarsdk_AESFree(RARSDK_AES *ctx);
```

In-place CBC over a whole buffer (`size` must be a multiple of 16). No padding
is added — RAR5 pads the last block before calling this.

### 5.5 Reed–Solomon GF(2^16)

```c
typedef struct RARSDK_RS16 RARSDK_RS16;
RARAPI RARSDK_RS16* RARCALL rarsdk_RS16Init(unsigned dataCount, unsigned recCount,
                                            const unsigned char *validityFlags);
RARAPI void RARCALL rarsdk_RS16UpdateECC(RARSDK_RS16 *rs,
                                         unsigned dataNum, unsigned eccNum,
                                         const unsigned char *data,
                                         unsigned char *ecc, size_t blockSize);
RARAPI void RARCALL rarsdk_RS16Free(RARSDK_RS16 *rs);
```

`dataCount + recCount <= 65535`; `validityFlags == NULL` selects encoder mode
(all shards assumed present). `blockSize` is a byte count of 16-bit symbols and
should be kept even. Feed every data shard into every ECC shard:

```
for d in 0..dataCount-1
  for r in 0..recCount-1
    UpdateECC(rs, d, r, shard[d], ecc[r], blockSize)
```

The matrix uses `inv((idx + dataCount)^j)`, matching WinRAR's recovery
records byte-for-byte.

---

## 6. Part 4 — generic crypto/compression primitives

Independent teaching-grade implementations (public-domain algorithms), not
RAR-compatible when used with the LZ/PPM entry points. C++ users can include
`include/learnarc/*.hpp` and use the `learnarc::` namespace directly.

### 6.1 SHA-256 / HMAC / PBKDF2

```c
typedef struct rarsdk_la_sha256_ctx { unsigned char _opaque[112]; } rarsdk_la_sha256_ctx;

RARAPI void RARCALL rarsdk_LaSha256Init(rarsdk_la_sha256_ctx *ctx);
RARAPI void RARCALL rarsdk_LaSha256Update(rarsdk_la_sha256_ctx *ctx, const void *data, size_t n);
RARAPI void RARCALL rarsdk_LaSha256Final(rarsdk_la_sha256_ctx *ctx, unsigned char out[32]);
RARAPI void RARCALL rarsdk_LaSha256(const void *data, size_t n, unsigned char out[32]);

RARAPI void RARCALL rarsdk_LaHmacSha256(const void *key, size_t keyLen,
                                        const void *data, size_t dataLen,
                                        unsigned char out[32]);

RARAPI int RARCALL rarsdk_LaPbkdf2HmacSha256(const char *password,
                                             const unsigned char *salt, size_t saltLen,
                                             unsigned int iterations,
                                             unsigned char *out, size_t outLen);
```

The context is opaque; allocate on the stack. `iterations >= 1`.

### 6.2 AES block/CBC (teaching implementation)

```c
typedef void* rarsdk_la_aes;
RARAPI int  RARCALL rarsdk_HasAesNi(void);
RARAPI rarsdk_la_aes RARCALL rarsdk_LaAesInit(const void *key, unsigned int keyBits);
RARAPI void RARCALL rarsdk_LaAesEncryptBlock(rarsdk_la_aes ctx, const void *in16, void *out16);
RARAPI void RARCALL rarsdk_LaAesDecryptBlock(rarsdk_la_aes ctx, const void *in16, void *out16);
RARAPI void RARCALL rarsdk_LaAesCbcEncrypt(rarsdk_la_aes ctx, const void *iv16,
                                           const void *in, void *out, size_t bytes);
RARAPI void RARCALL rarsdk_LaAesCbcDecrypt(rarsdk_la_aes ctx, const void *iv16,
                                           const void *in, void *out, size_t bytes);
RARAPI void RARCALL rarsdk_LaAesFree(rarsdk_la_aes ctx);
```

Key sizes 128/192/256. `bytes` must be a multiple of 16; no padding is applied.
`rarsdk_HasAesNi()` reports whether the AES-NI path is active (results are
identical either way).

### 6.3 LZ77 + canonical Huffman

```c
RARAPI int RARCALL rarsdk_LaLzhEncode(const void *data, size_t n,
                                      unsigned int windowSize, unsigned int maxChain,
                                      void *out, size_t outCap);
RARAPI int RARCALL rarsdk_LaLzhDecode(const void *in, size_t inSize,
                                      size_t originalLen,
                                      void *out, size_t outCap);
```

Encode returns the compressed size, or `RARSDK_E_UNSUPPORTED` when it cannot
beat the input (fall back to store). Typical `windowSize` 64 KiB–4 MiB,
`maxChain` 4–256.

### 6.4 PPM + range coder

```c
RARAPI int RARCALL rarsdk_LaPpmCompress(const void *data, size_t n, unsigned int order,
                                        void *out, size_t outCap);
RARAPI int RARCALL rarsdk_LaPpmDecompress(const void *in, size_t inSize,
                                          size_t originalLen, unsigned int order,
                                          void *out, size_t outCap);
```

`order` 1–16 typical. Decode needs the original length.

---

## 7. Part 5 — LArc container

`LA v1`: a small self-describing archive (`LA\x01` magic, CRC32 per header,
methods 0 store / 1 lzh / 2 ppm, optional RAR5-style AES-256). Not compatible
with RAR.

```c
typedef struct rarsdk_larc_writer rarsdk_larc_writer;
typedef struct rarsdk_larc_reader rarsdk_larc_reader;

RARAPI rarsdk_larc_writer* RARCALL rarsdk_LArcWriterCreate(void);
RARAPI int  RARCALL rarsdk_LArcWriterAddFile(rarsdk_larc_writer *w,
                                             const wchar_t *srcPath, const char *arcName,
                                             unsigned int method, unsigned int kdfLg2,
                                             const char *password, int encrypt);
RARAPI int  RARCALL rarsdk_LArcWriterAddData(rarsdk_larc_writer *w,
                                             const char *arcName, const void *data, size_t size,
                                             unsigned int method, unsigned int kdfLg2,
                                             const char *password, int encrypt);
RARAPI int  RARCALL rarsdk_LArcWriterAddDir(rarsdk_larc_writer *w, const char *dirName);
RARAPI int  RARCALL rarsdk_LArcWriterSave(rarsdk_larc_writer *w, const wchar_t *path);
RARAPI void RARCALL rarsdk_LArcWriterFree(rarsdk_larc_writer *w);

RARAPI rarsdk_larc_reader* RARCALL rarsdk_LArcReaderOpen(const wchar_t *path);
RARAPI void RARCALL rarsdk_LArcReaderClose(rarsdk_larc_reader *r);
typedef int (RARCALL *rarsdk_LArcEntryCallback)(void *user, const char *name,
                                                unsigned int method, int encrypted,
                                                unsigned long long origLen,
                                                unsigned long long compLen);
RARAPI int  RARCALL rarsdk_LArcReaderList(rarsdk_larc_reader *r,
                                          rarsdk_LArcEntryCallback cb, void *user);
RARAPI int  RARCALL rarsdk_LArcReaderExtractAll(rarsdk_larc_reader *r,
                                                const wchar_t *outDir,
                                                const char *password);
```

`rarsdk_LArcWriterSave` writes the file and frees nothing; call
`rarsdk_LArcWriterFree` afterwards. Method 0 never fails for lack of gain.

---

## 8. Threading, memory and ownership

* **Extraction:** one handle per thread. `rarsdk_TestArchive`,
  `rarsdk_ExtractArchive`, `rarsdk_ListArchive`, `rarsdk_IsArchive` and
  `rarsdk_RecoverArchive` are self-contained and safe to call concurrently on
  different paths.
* **Creation:** one `RARSDK_WRITER` per archive, not thread-safe. Feed entries
  from one thread.
* **Primitives:** all stateless or context-local; contexts are not shared.
* **Buffers:** the library never retains caller memory except the two
  `rarsdk_create_params` strings described in §4.2.
* **Handles:** `rarsdk_CloseArchive`, `rarsdk_CreateClose`,
  `rarsdk_AESFree`, `rarsdk_RS16Free`, `rarsdk_LaAesFree` and
  `rarsdk_LArc*Free/Close` release memory; nothing is reference counted.
* **RLIMITs:** the RR writer allocates about 64 MiB + one record regardless of
  archive size. Extraction memory grows with the dictionary of the archive
  being read (up to 4 GiB for `-md4g` archives).

---

## 9. Behaviour notes

**Compression.** The writer stores entries uncompressed;
`RARSDK_MFAST`…`RARSDK_MBEST` return `RARSDK_E_UNSUPPORTED`. Method 5 (PPMd)
is likewise rejected. Reading LZ/PPMd/solid archives is fully supported.

**ASCII-only archive names?** No — `arcName` (writer) is converted to UTF-8
internally, so non-ASCII entry names round-trip.

**Passwords.** UTF-16 in, ANSI code page inside the engine. A password with
characters outside the current ACP is rejected (`RARSDK_E_UNSUPPORTED`) instead
of being silently altered. Wrong password → `RARSDK_E_PASSWORD`, never
`RARSDK_E_FORMAT`.

**Recovery records.** Layout is WinRAR's: `hlen = 8*ND + 72`,
`S = even_ceil(X/ND)`, one record per index, shard-CRC table over exact shard
lengths, one shared random tail qword, CRC64 chain over `[12..hlen) + ECC`.
`rar t` reports 100 % per record and `rar r` restores damaged shards. The
writer streams: the covered prefix is re-read in 1 MiB chunks and parity is
built in 64 MiB batches, so memory does not scale with the archive.
Coverage is capped at **4 GiB**, because ND grows with the archive and the
GF(2^16) work is `(X/2)*NR` — quadratic in X.

**Header encryption.** `-hp` archives hide the entry list; only a password
makes them listable. `rarsdk_RecoverArchive` refuses them.

**Empty files.** Zero-byte entries are written, and encrypted like any other
entry.

**Compatibility.** Verified against WinRAR 7.23 (`rar t`, `rar rv`, `rar r`,
`rar x`) for store, encryption, header encryption, non-ASCII passwords,
encrypted empty files and recovery records. RAR5 archives produced here carry
`UnpVer` 50 and `HostOS` 2 (Windows).

---

## 10. Examples

### 10.1 Create an archive with a recovery record (C)

```c
#include "rarsdk.h"
#include <stdio.h>

int main(void)
{
    struct rarsdk_create_params cp = {0};
    cp.arcName   = L"C:\\out\\backup.rar";
    cp.rrPercent = 5;          /* -rr5 */
    cp.rrND      = 0;          /* automatic layout */

    RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
    if (!w) { puts("cannot create archive"); return 1; }

    struct rarsdk_add_params ap = {0};
    ap.srcName  = L"C:\\data\\report.pdf";
    ap.addCrc32 = 1;
    int rc = rarsdk_CreateAddFile(w, &ap);   /* method 0 = store */
    if (rc != RARSDK_OK) { printf("add: %s\n", rarsdk_ErrorString(rc)); }

    rc = rarsdk_CreateAddDir(w, L"docs");
    rc = rarsdk_CreateClose(w);              /* writes RR */
    return rc == RARSDK_OK ? 0 : 1;
}
```

### 10.2 Encrypted archive with header encryption

```c
struct rarsdk_create_params cp = {0};
cp.arcName  = L"C:\\out\\secret.rar";
cp.flags    = RARSDK_WF_ENCRYPT_FILES | RARSDK_WF_ENCRYPT_HEAD;
cp.password = L"P@ssw0rd-中文";   /* borrowed until CreateClose */
cp.kdfLg2   = 0;                  /* default 15 */

RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
struct rarsdk_add_params ap = {0};
ap.srcName  = L"C:\\data\\payload.bin";
ap.arcName  = L"payload.bin";
ap.addCrc32 = 1;
rarsdk_CreateAddFile(w, &ap);
rarsdk_CreateClose(w);
```

### 10.3 Read, test, extract (C)

```c
int rc = rarsdk_TestArchive(L"C:\\out\\backup.rar", NULL);
if (rc == RARSDK_E_PASSWORD) puts("needs a password");
else if (rc != RARSDK_OK)   printf("test failed: %s\n", rarsdk_ErrorString(rc));

rarsdk_ExtractArchive(L"C:\\out\\backup.rar", L"C:\\restore", NULL);
```

### 10.4 Walk the entries (C)

```c
static int on_entry(void *user, const wchar_t *name,
                    unsigned long long unp, unsigned long long pack,
                    unsigned int flags, unsigned int crc, unsigned int method)
{
    wprintf(L"%-40s %10llu %s\n", name, unp,
            (flags & 1) ? L"<dir>" : L"");
    return 0;
}

rarsdk_ListArchive(L"C:\\out\\backup.rar", NULL, on_entry, NULL);
```

### 10.5 Managed (C#)

```csharp
using RarSdk;

using (var w = RarWriter.Create(@"C:\out\backup.rar", new RarCreateOptions
       {
           RecoveryPercent = 5,
           Password = "P@ssw0rd-中文",
           Flags = RarCreateFlags.EncryptFiles
       }))
{
    w.AddFile(@"C:\data\report.pdf");
    w.AddData("notes.txt", utf8Bytes);
    w.AddDirectory("docs");
}

RarArchive.Test(@"C:\out\backup.rar", "P@ssw0rd-中文");
foreach (var e in RarArchive.List(@"C:\out\backup.rar", "P@ssw0rd-中文"))
    Console.WriteLine($"{e.Name} {e.UnpackedSize}");

RarArchive.Extract(@"C:\out\backup.rar", @"C:\restore", "P@ssw0rd-中文");
```

Full managed surface: `csharp\README.md`.

---

*Decompression uses the official UnRAR sources under the UnRAR freeware
license (`LICENSE-UnRAR.txt`). This SDK does not implement the proprietary RAR
compression algorithm and must not be used to build a RAR-compatible
compressor.*
