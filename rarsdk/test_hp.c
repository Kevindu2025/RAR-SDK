/*
 * test_hp.c - interoperability checks that need the official WinRAR binary.
 *
 * The SDK reading its own output proves nothing: a symmetric mistake (wrong
 * padding on both sides, a password encoded the same wrong way in the writer
 * and the reader) is invisible to it. Every check here therefore asks the
 * official Rar.exe 7.23 to accept what the SDK wrote.
 *
 * Covered:
 *   * header encryption (-hp): HEAD_CRYPT layout, per-block IVs, and the RR
 *     locator offset, which lives inside the encrypted MAIN header,
 *   * file encryption with a non-ASCII password (UnRAR's dll interface
 *     decodes narrow passwords with the ANSI code page, so the bridge must
 *     convert - a UTF-8 mismatch makes a correct password look wrong),
 *   * encryption of an empty file (WinRAR encrypts it too),
 *   * a recovery record whose covered region is an odd number of bytes, which
 *     is what happens when the file data is AES-padded (the stored parity
 *     block must be exactly as long as the data block, no even-size rounding),
 *   * a real repair: damage one byte, require 'rar r' to rebuild from the
 *     recovery record rather than fall back to "rebuilt".
 *
 * Requires Rar.exe at %RAREXE% or at ..\Rar.exe next to the SDK directory
 * (research branch). build_tests.bat only builds this program when it exists.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <stdint.h>
#include <process.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#endif

#include "rarsdk.h"

#define PASSWORD L"HeadEncryptPw"
#define UPASSWORD L"P@ssw0rd-\u4e2d\u6587"

static int g_fail = 0;

static void check(const char *label, int ok)
{
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", label);
    if (!ok) g_fail++;
}

static const wchar_t *rar_exe(void);

/* Run Rar.exe with an argument vector, return its exit code.
   _wspawnv() passes the program and every argument separately, so no shell
   quoting is involved - a non-ASCII password through cmd.exe would be
   mangled by the console code page. */
static int run_rar(const wchar_t *cmd, const wchar_t *a1,
                   const wchar_t *a2, const wchar_t *a3)
{
    const wchar_t *argv[7];
    int n = 0;
    argv[n++] = rar_exe();
    argv[n++] = cmd;
    argv[n++] = L"-y";
    if (a1) argv[n++] = a1;
    if (a2) argv[n++] = a2;
    if (a3) argv[n++] = a3;
    argv[n] = NULL;

    intptr_t rc = _wspawnv(_P_WAIT, rar_exe(), argv);
    return (int)rc;
}

static const wchar_t *rar_exe(void)
{
    static wchar_t path[MAX_PATH];
    const wchar_t *env = _wgetenv(L"RAREXE");
    if (env && env[0]) { wcsncpy(path, env, MAX_PATH - 1); path[MAX_PATH - 1] = 0; return path; }
    wcscpy(path, L"D:\\tmp\\RAR\\Rar.exe");
    return path;
}

/* Archives are created under %TEMP%, not in the caller's working directory,
   so the check also works when started from a read-only directory. */
static void enter_scratch_dir(void)
{
#ifdef _WIN32
    wchar_t tmp[MAX_PATH], dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    if (n == 0 || n >= MAX_PATH) return;
    _snwprintf(dir, MAX_PATH, L"%srarsdk_test_hp", tmp);
    _wmkdir(dir);
    _wchdir(dir);
#endif
}

/* Create an archive with one in-memory file. Returns 1 on success. */
static int create_one(const wchar_t *arc, unsigned flags, const wchar_t *pw,
                      const wchar_t *name, const unsigned char *data,
                      size_t size, unsigned rrPercent)
{
    struct rarsdk_create_params cp;
    memset(&cp, 0, sizeof cp);
    cp.arcName = arc;
    cp.flags = flags;
    cp.password = pw;
    cp.kdfLg2 = 15;
    cp.rrPercent = rrPercent;

    RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
    if (!w) return 0;
    int rc = rarsdk_CreateAddData(w, name, data, size);
    if (rc == 0) rc = rarsdk_CreateClose(w);
    else rarsdk_CreateClose(w);
    return rc == 0;
}

/* Flip one byte inside the stored file data. Offsets 8..25 are headers; the
   payload of the first entry starts well before 400 in every case here.
   Deliberately NOT near the end of the file: the recovery record itself is
   the last block and damaging it destroys the data needed for the repair. */
static int damage_archive(const wchar_t *src, const wchar_t *dst)
{
    FILE *f = _wfopen(src, L"rb");
    if (!f) return 0;
    if (_fseeki64(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    long long n = _ftelli64(f);
    if (n < 1024) { fclose(f); return 0; }
    unsigned char *buf = (unsigned char*)malloc((size_t)n);
    if (!buf) { fclose(f); return 0; }
    _fseeki64(f, 0, SEEK_SET);
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    if (got != (size_t)n) { free(buf); return 0; }

    buf[400] ^= 0xFF;
    f = _wfopen(dst, L"wb");
    if (!f) { free(buf); return 0; }
    size_t put = fwrite(buf, 1, (size_t)n, f);
    fclose(f);
    free(buf);
    return put == (size_t)n;
}

int main(void)
{
    const wchar_t *arc = L"hp_test.rar";
    enter_scratch_dir();

    printf("=== RAR5 interop checks (official Rar.exe) ===\n");

    /* ---------- 1. header encryption ---------- */
    {
        unsigned char data[4096];
        for (size_t i = 0; i < sizeof data; i++)
            data[i] = (unsigned char)(i * 7 + 3);

        check("CreateOpen with WF_ENCRYPT_HEAD",
              create_one(arc, RARSDK_WF_ENCRYPT_HEAD, PASSWORD,
                         L"secret.txt", data, sizeof data, 0));
        check("SDK TestArchive with correct password",
              rarsdk_TestArchive(arc, PASSWORD) == RARSDK_OK);
        check("SDK TestArchive with wrong password rejected",
              rarsdk_TestArchive(arc, L"wrongpassword") == RARSDK_E_PASSWORD);
        check("SDK TestArchive without password rejected",
              rarsdk_TestArchive(arc, NULL) == RARSDK_E_PASSWORD);
    }

    printf("\n  -- official Rar.exe --\n");
    {
        int rc = run_rar(L"t", L"-p" L"HeadEncryptPw", arc, NULL);
        check("official 'rar t -p<password>' accepts the archive", rc == 0);
        rc = run_rar(L"t", NULL, arc, NULL);
        check("official 'rar t' without password rejects it", rc != 0);
    }

    /* ---------- 2. header encryption + recovery record ----------
       The RR locator offset lives inside the encrypted MAIN header and is
       patched at close time, so this exercises the re-encrypt path too. */
    {
        unsigned char data[2048];
        for (size_t i = 0; i < sizeof data; i++)
            data[i] = (unsigned char)(i * 11 + 5);

        check("CreateOpen with WF_ENCRYPT_HEAD + RR",
              create_one(L"hp_rr_test.rar", RARSDK_WF_ENCRYPT_HEAD, PASSWORD,
                         L"rr.txt", data, sizeof data, 5));
        check("SDK TestArchive (hp+rr, correct password)",
              rarsdk_TestArchive(L"hp_rr_test.rar", PASSWORD) == RARSDK_OK);
        int rc = run_rar(L"t", L"-p" L"HeadEncryptPw", L"hp_rr_test.rar", NULL);
        check("official 'rar t -p<password>' accepts hp+rr archive", rc == 0);
    }

    /* ---------- 3. non-ASCII password ---------- */
    {
        unsigned char data[700];
        for (size_t i = 0; i < sizeof data; i++)
            data[i] = (unsigned char)(i * 17 + 3);

        check("CreateOpen with a non-ASCII password",
              create_one(L"uni_test.rar", RARSDK_WF_ENCRYPT_FILES, UPASSWORD,
                         L"uni.bin", data, sizeof data, 0));
        check("SDK TestArchive with the non-ASCII password",
              rarsdk_TestArchive(L"uni_test.rar", UPASSWORD) == RARSDK_OK);
        int rc = run_rar(L"t", L"-p" L"P@ssw0rd-\u4e2d\u6587",
                         L"uni_test.rar", NULL);
        check("official 'rar t -p<non-ASCII>' accepts the archive", rc == 0);
    }

    /* ---------- 4. empty file is encrypted too ---------- */
    {
        check("CreateOpen with an encrypted empty file",
              create_one(L"empty_enc.rar", RARSDK_WF_ENCRYPT_FILES, PASSWORD,
                         L"empty.bin", NULL, 0, 0));
        check("SDK TestArchive (empty file, correct password)",
              rarsdk_TestArchive(L"empty_enc.rar", PASSWORD) == RARSDK_OK);
        int rc = run_rar(L"t", L"-p" L"HeadEncryptPw", L"empty_enc.rar", NULL);
        check("official 'rar t -p<password>' accepts it", rc == 0);
        rc = run_rar(L"t", NULL, L"empty_enc.rar", NULL);
        check("official 'rar t' without password rejects it", rc != 0);
    }

    /* ---------- 5. recovery record, odd-size covered region ----------
       With file encryption the packed file data is padded to 16 bytes, which
       makes the covered region (and therefore the RR data block) an odd number
       of bytes. The parity block must be exactly that size. */
    {
        unsigned char data[3000];
        for (size_t i = 0; i < sizeof data; i++)
            data[i] = (unsigned char)(i * 37 + 5);

        check("CreateOpen with WF_ENCRYPT_FILES + RR",
              create_one(L"rr_files_test.rar", RARSDK_WF_ENCRYPT_FILES, PASSWORD,
                         L"rf.bin", data, sizeof data, 5));
        check("SDK TestArchive (files+rr)", 
              rarsdk_TestArchive(L"rr_files_test.rar", PASSWORD) == RARSDK_OK);

        int rc = run_rar(L"t", L"-p" L"HeadEncryptPw", L"rr_files_test.rar", NULL);
        check("official 'rar t' accepts files+rr archive", rc == 0);

        check("damage one byte of the stored data",
              damage_archive(L"rr_files_test.rar", L"rr_files_dmg.rar"));
        rc = run_rar(L"t", L"-p" L"HeadEncryptPw", L"rr_files_dmg.rar", NULL);
        check("official 'rar t' detects the damage", rc != 0);

        rc = run_rar(L"r", L"-p" L"HeadEncryptPw", L"rr_files_dmg.rar", NULL);
        check("official 'rar r' succeeds", rc == 0);
        check("'rar r' rebuilt from the recovery record (fixed.* written)",
              _waccess(L"fixed.rr_files_dmg.rar", 0) == 0);
        if (_waccess(L"fixed.rr_files_dmg.rar", 0) == 0) {
            rc = run_rar(L"t", L"-p" L"HeadEncryptPw",
                         L"fixed.rr_files_dmg.rar", NULL);
            check("repaired archive passes official 'rar t'", rc == 0);
            check("repaired archive passes SDK TestArchive",
                  rarsdk_TestArchive(L"fixed.rr_files_dmg.rar", PASSWORD) == RARSDK_OK);
        }
    }

    printf("\n=== %s (%d failure(s)) ===\n",
           g_fail ? "FAILED" : "PASSED", g_fail);
    return g_fail ? 1 : 0;
}
