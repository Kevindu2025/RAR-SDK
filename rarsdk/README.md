rarsdk - RAR / LArc Archive Development Kit
============================================

What it is
----------
A self-contained Windows x64 SDK for archive work, exposing both a
production-grade RAR5 path and a teaching-grade LArc / primitives path
through a single C ABI (rarsdk.dll):

Part 1. RAR5 extraction (official UnRAR 7.23 source under
        unrar/license.txt), wrapped in a clean C API:
        * OpenArchiveEx / ReadHeaderEx / ProcessFile[W]
        * TestArchive / ExtractArchive / IsArchive
        * SetCallback / SetPassword[W]
        * RecoverArchive (Reed-Solomon repair using UnRAR RS16 decoder)

Part 2. RAR5 creation (clean-room writer, store method) with full
        WinRAR 7.23 byte-level interop:
        * RAR5 signature / MAIN / FILE / SERVICE / ENDARC headers
        * vint encoding, CRC32 header checksums
        * BLAKE2sp file hashes (mirror of UnRAR blake2s/blake2sp)
        * AES-256 file encryption (PSWCHECK|HASHMAC, HMAC-SHA256
          transformed CRC32, 16-byte block padding), including empty files,
          which WinRAR encrypts too - verified by 'rar t -p<password>'
          from WinRAR 7.23
        * passwords are Unicode: the writer hashes UTF-8, and the extraction
          bridge converts to the ANSI code page that UnRAR's dll interface
          expects, so 'P@ssw0rd-中文' works in both directions
        * header encryption (-hp style): HEAD_CRYPT (flags=0, InitV stored
          as raw bytes after the header, no data area), then every following
          header is  IV[16] + AES-256-CBC(ALIGN(header,16))  with its own
          IV - verified by 'rar t -p<password>' and by a real 'rar r'
          repair of a damaged header-encrypted archive
        * Reed-Solomon recovery records (GF(2^16)) with full ND/NR sharding
          and MAIN locator patching - verified by 'rar t', 'rar rv' and
          successful 'rar r' repair of deliberately damaged archives.
          Layout: hlen = 8*ND+72, S = even_ceil(X/ND), subLen = hlen+S,
          one record per index (NR of them), shard-CRC table [64+8j]
          (exact shard length, short last shard not zero-padded), ECC over
          the ND shards with inv((idx+ND)^j) weights, CRC64 chain over
          [12..hlen)+ECC. The one qword after the CRC table is random but
          identical in every record - WinRAR's tester rejects records whose
          copies differ, which is why NR>=2 used to fail at the first
          boundary. Shards are never sub-chunked: a 150 MiB -rr1 archive
          from WinRAR is ND=200, S=786434, subLen=808170, so S far above
          64 KiB is normal.
          The writer is streaming: the covered prefix is re-read from disk
          in 1 MiB chunks (RR_IO_CHUNK) and parity is built one batch of
          records at a time (RR_ECC_BUDGET, 64 MiB), so peak memory is
          ~64 MiB + one record regardless of archive size (measured: a
          1.2 GB archive closes with a 19 MB working-set delta). Coverage is
          therefore CPU-bound, not memory-bound, and capped at 4 GiB
          (RARSDK_E_UNSUPPORTED above it): ND grows with the archive, and
          the GF(2^16) work scales as (X/2)*NR, i.e. quadratically in X.

Part 3. Low-level primitives exposed for advanced users:
        * RAR5 vint encoding/decoding
        * CRC32, BLAKE2sp, BLAKE2spFile
        * Rar5KDF (PBKDF2-HMAC-SHA256 RAR5 triple checkpoint) and
          Rar3KDF (RAR3 SHA-1 x0x40000)
        * RAR5 AES context (RARSDK_AES - encrypt/decrypt CBC state)
        * RS16 GF(2^16) encoder/decoder

Part 4. Reusable compression / crypto primitives (merged from learnarc,
        public-domain teaching implementations):
        * rarsdk_LaSha256[Init/Update/Final] + one-shot
        * rarsdk_LaHmacSha256 (RFC 2104)
        * rarsdk_LaPbkdf2HmacSha256 (RFC 2898, multi-block)
        * rarsdk_LaAesInit + EncryptBlock / DecryptBlock /
          CbcEncrypt / CbcDecrypt (FIPS-197 AES-128/192/256)
        * rarsdk_LaLzhEncode / Decode (LZ77 + canonical Huffman;
          'rar -m1..-m4' family, winSize 64KB..4MB, maxChain 4..256)
        * rarsdk_LaPpmCompress / Decompress (simplified PPM + range
          coder; 'rar -m5' idea; order 1..16)

Part 5. LArc container format (LA v1, merged from learnarc) -
        a self-contained teaching-grade archive format with per-entry
        CRC32 header, store/lzh/ppm methods, and optional RAR5-style
        AES-256 encryption (PSWCHECK + HASHMAC). NOT compatible with
        WinRAR / RAR. Suitable as a reference format or for use cases
        where a simple embeddable archive is sufficient:
        * rarsdk_LArcWriterCreate / AddFile / AddData / AddDir /
          Save / Free
        * rarsdk_LArcReaderOpen / Close / List(cb) / ExtractAll

C++ users can also `#include` the headers under `include/learnarc/`
directly to use the original `learnarc::` C++ namespace API.

Not yet achieved, but definitely going to achieve it next
----------------------------------
  * RAR LZ/Huffman/PPMd compression (proprietary). Part 2 on the
    publishable `main` branch supports only the "store" method; Part 4's
    rarsdk_LaLzh* / LaPpm* are independent teaching implementations NOT
    compatible with RAR.
    The `research` branch adds a RAR5 LZ77+Huffman packer behind the
    `RARSDK_RAR5_PACK` compile-time hook (implementation in `_rev/pack5/`,
    never committed to `main`). Without that define the writer is
    store-only and archives are byte-identical to previous releases.

Layout
------
  rarsdk.h                public C API (Parts 1-5)
  unrar_dll_iface.h       UnRAR dll.hpp mirror structs
  rs_internal.h           internal shared header for RAR5 writer
  rs_writer.cpp           RAR5 vint/CRC32/SHA256/PBKDF2/BLAKE2sp primitives
  rs_blake.cpp            BLAKE2sp (mirror of UnRAR blake2s.cpp/blake2sp.cpp)
  rs_aes.cpp              RAR5 AES-256 CBC
  rs_rs16.cpp             RAR5 Reed-Solomon GF(2^16) encoder/decoder
  rs_create.cpp           RAR5 writer (headers, encryption, RR, locator)
  rs_extra.cpp            file helpers (hash a file, etc.)
  rs_bridge.cpp           bridges extraction API to internal UnRAR

  la_sha256.cpp           C wrappers: SHA-256 / HMAC / PBKDF2
  la_aes.cpp              C wrappers: AES block + CBC
  la_lzh.cpp              C wrappers: LZ77 + canonical Huffman
  la_ppm.cpp              C wrappers: PPM + range coder
  la_larc.cpp             C wrappers: LArc container reader/writer

  include/learnarc/       original C++ headers (namespace learnarc)
                          header-only: sha256.hpp / aes.hpp / bitio.hpp /
                          huffman.hpp / lzss.hpp / lzh.hpp / ppm.hpp /
                          arcrypto.hpp / container.hpp

  rarsdk.def              DLL exports (Parts 1-5)
  build_rarsdk.bat        MSVC build script (VS BuildTools, x64)
  build_tests.bat         build + run the test suite
  test_all.c              every public API function, per-assertion PASS/FAIL
  test_sdk.c              end-to-end test for RAR5 paths
  test_larc.c             end-to-end test for LArc / primitives paths
  test_hp.c               interop checks needing Rar.exe: -hp, non-ASCII
                          passwords, encrypted empty files, RR repair
  hashfile.c              small CLI: BLAKE2sp+CRC32 of a file
  bench.c                 throughput of CRC32 / Blake2sp / AES / SHA-256
  unrar/                  official UnRAR 7.23 sources (extraction engine)

  csharp/                 managed bindings (netstandard2.0 + net8.0)
    RarSdkNative.cs       P/Invoke surface, blittable structs = rarsdk.h
    RarSdk.cs             RarWriter / RarArchive / RarException
    RarSdk.csproj         library project
    samples/Smoke/        end-to-end smoke app (dotnet run)
    README.md             binding usage, DLL resolution, semantics

  rr_stream_test.c        RR streaming memory harness (adds via
                          CreateAddData, samples peak working set at close)
  rrshard_test2.c         RR sharding harness (RR_ND/RR_NR/RR_PCT env vars)

  docs/API.md             complete C API reference (release 1.1.0)
  tools/make_dist.ps1     build the publishable release zip
  tools/check_exports.py  verify rarsdk.h <-> rarsdk.def <-> the DLL export table
  tools/interop_matrix.py drive the writer through ctypes and check every
                          archive with the official Rar.exe (needs Rar.exe)
  tools/inspect_hp.py     decrypt and dump a RAR5 header chain (-hp archives)
  tools/rar5_kdf.py       reference RAR5 KDF (mirrors UnRAR crypt5.cpp)
  tools/gen_kdf_vectors.py  emit C initialisers from the reference KDF
  tools/check_vectors.py  validate the vectors embedded in test_all.c
  tools/parse_rar5.py     dump the block structure of a RAR5 archive

Build
-----
  Requirements: VS BuildTools 2017+ (cl/link), x64.
  Run: build_rarsdk.bat
  Output: bin\rarsdk.dll + bin\rarsdk.lib

  The script caches objects in obj\; delete obj\ to force full rebuild.

  build_rarsdk_release.bat additionally enables /GL, /LTCG and /arch:AVX2,
  and always recompiles from scratch into obj_release\. It deliberately does
  NOT enable /openmp - see the note on the RAR5 KDF below.

Tests
-----
  build_tests.bat          build and run the suite
  build_tests.bat /buildonly    build without running

  The script deletes each target exe before compiling, so a failed compile can
  never leave a stale binary behind to run and be reported as a pass.

  Individual programs, built into bin\:
    test_all.exe    every public API function, per-assertion PASS/FAIL
    test_larc.exe   LArc container + primitives end-to-end
    test_sdk.exe    RAR5 end-to-end (legacy; hardcodes paths under
                    %LOCALAPPDATA%\Temp\opencode\rar_rev\rrtest\)
    test_hp.exe     interop checks that need the official binary: header
                    encryption, non-ASCII passwords, encrypted empty files,
                    and a real 'rar r' recovery-record repair
    hashfile.exe    BLAKE2sp + CRC32 of a file
    bench.exe       throughput of CRC32 / Blake2sp / AES / SHA-256

  test_hp.exe needs the proprietary Rar.exe and is therefore only built when it
  is present (..\Rar.exe or %RAREXE%); otherwise the script reports it as
  skipped. The rest of the suite runs on any checkout. On the research branch
  build_tests.bat also runs tools/interop_matrix.py, a 37-case matrix that
  creates archives for every flag combination (store/encrypt/encrypt-head/RR,
  several KDF costs, empty and 70 KB payloads, Unicode names, damage+repair) and
  holds each one against 'rar t', 'rar x' and 'rar r'.

  Inputs the suite must locate (rarsdk.h, Rar.exe) are resolved from the exe's
  own path, and every program chdirs into %TEMP%\rarsdk_test_<name> before
  creating its scratch archives. Both matter: the suite must run from any
  working directory, including a read-only one such as C:\.

  build_tests.bat also runs tools/check_exports.py, which cross-checks the
  public declarations in rarsdk.h against rarsdk.def and the DLL's real export
  table. This exists because rarsdk_LArcWriterFree was once listed in the .def
  but not actually exported: its definition in la_larc.cpp was missing the
  RARAPI (__declspec(dllexport)) attribute, so the linker bound the name to
  rarsdk_LArcReaderClose. Both functions were just 'delete ptr' at the time,
  which is why every test still passed. Any function added to the header must
  also be exported - the check now fails the build when the three lists differ.

Note on the RAR5 KDF
--------------------
  rarsdk_Rar5KDF() implements UnRAR 7.23's PBKDF2 (unrar/crypt5.cpp), which
  derives three checkpoints - Key, HashKey and PswCheck - from a SINGLE
  serial chain over a shared accumulator:

      uint CurCount[] = { Count-1, 16, 16 };

  These three segments must never run concurrently. An earlier revision of
  rs_writer.cpp parallelised them with OpenMP over shared state, which
  silently produced wrong keys for lg2 >= 12 (WinRAR's default is lg2=15) and
  made the SDK unable to decrypt its own archives. The loop is now strictly
  serial and the build no longer enables /openmp.

  rarsdk/tools/rar5_kdf.py is an independent reference implementation of the
  same algorithm; rarsdk/tools/gen_kdf_vectors.py turns it into C test
  vectors, and test_all.c carries fixed vectors taken from archives produced
  by the official WinRAR 7.23. That regression test is what catches this
  class of bug.

Interop test matrix (WinRAR 7.23 x64; verified 2026-09-08, extended 2026-11-25)
-------------------------------------------------------------------------------
  RAR5 plain store archive       rar t          all files OK
  RAR5 encrypted files archive   rar t -p***    data + PswCheck + MAC-CRC OK
  RAR5 encrypted empty file      rar t          rejected (no password)
                                 rar t -p***    all files OK
  RAR5 encrypted, non-ASCII pw   rar t -p***    all files OK (UTF-16 password)
  RAR5 RR archive                rar t / rv     recovery record 100% OK / clean
  RAR5 damaged RR archive        rar r          file recovered from RR
  RAR5 encrypted + RR, damaged   rar r -p***    file recovered from RR
  RAR5 -hp archive               rar t -p***    all files OK
  RAR5 -hp archive               rar t          rejected (no password)
  RAR5 -hp + RR archive          rar t -p***    all files OK
  RAR5 -hp + RR, 1 byte flipped  rar r -p***    file recovered, rar t clean
  RAR5 RR ND/NR (NR>=2)          rar t          recovery record 100% OK per record
  RAR5 RR, 1 damaged shard       rar r          block recovered, payload identical
  RAR5 RR, 2 damaged shards/NR=2 rar r          both blocks recovered, payload identical
  RAR5 RR, shard > 64 KiB        rar t / rar r  OK (S is not capped: one record per idx)
  RAR5 RR, 1.2 GB streamed       rar t / rar r  record 100%, 8 KiB shard repaired
  C# bindings (samples/Smoke)    -              create/list/test/extract/enc/pw/RR OK
  KDF lg2 12 / 15 / 16 / 20      rar t -p***    all files OK (files and -hp)
  SDK self test/extract          -              OK; wrong password => -5

  tools/interop_matrix.py automates these as 37 cases and also byte-compares
  'rar x' output with the input (see Tests below).

  Header-encrypted archives cannot be walked by rarsdk_RecoverArchive(): it
  parses block headers by hand, and those are encrypted. It returns
  RARSDK_E_UNSUPPORTED (-10) in that case instead of claiming corruption.

  The official Rar.exe used as the oracle lives on the repository's
  'research' branch (it is a proprietary redistribution). See
  ../fetch_winrar.bat and ../PUBLISHING.md.

LArc test matrix (test_larc.exe, 2026-09-10)
--------------------------------------------
  SHA-256 / HMAC-SHA256 / PBKDF2                  RFC vectors + roundtrip
  AES-256 ECB / CBC                               FIPS-197 + roundtrip
  LZ77+Huffman 8KB text                           8000 -> 178, decode OK
  PPM order=6, 180B text                          180 -> 129, decode OK
  LArc store: hello.txt                           list + extract OK
  LArc lzh:   8000B                               list + extract OK
  LArc enc:   2048B AES+LZH ("MyPassword")        decrypt + extract OK
  LArc wrong password                             rejected (rc=-5)
  LArc tampered archive (1 byte flipped)          detected (rc=-2)

Scratch / research files (rrparse*.c, rrmk*.c, rrcrc*.c, rrclone.c,
myblake2.c, blake_ref.c, test_*.cpp) are kept for reference; they are
not part of the build.
