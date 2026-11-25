/*
 * test_hp.c - interoperability check for RAR5 header encryption (-hp).
 *
 * The SDK can write archives whose headers are encrypted (HEAD_CRYPT block,
 * RARSDK_WF_ENCRYPT_HEAD). This program writes such an archive and then
 * asks the official WinRAR 7.23 'Rar.exe' to verify it, because only the
 * official tool proves the format is right - the SDK reading its own output
 * would not catch a symmetric mistake.
 *
 * Requires Rar.exe at the path given by the RAREXE environment variable, or
 * at D:\tmp\RAR\Rar.exe.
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
#endif

#include "rarsdk.h"

#define PASSWORD L"HeadEncryptPw"

static int g_fail = 0;

static void check(const char *label, int ok)
{
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", label);
    if (!ok) g_fail++;
}

/* Run Rar.exe with an argument vector, return its exit code.
   _wspawnv() passes the program and every argument separately, so no shell
   quoting is involved - a quoted path handed to cmd /c would be mangled. */
static const wchar_t *rar_exe(void);

static int run_rar(const wchar_t *a1, const wchar_t *a2, const wchar_t *a3)
{
    const wchar_t *argv[6];
    int n = 0;
    argv[n++] = rar_exe();
    argv[n++] = L"t";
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
    if (env && env[0]) { wcsncpy(path, env, MAX_PATH - 1); return path; }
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

int main(void)
{
    const wchar_t *arc = L"hp_test.rar";
    enter_scratch_dir();

    printf("=== RAR5 header encryption (-hp) interop check ===\n");

    /* --- write an archive with encrypted headers --- */
    {
        struct rarsdk_create_params cp;
        memset(&cp, 0, sizeof cp);
        cp.arcName = arc;
        cp.flags = RARSDK_WF_ENCRYPT_HEAD;
        cp.password = PASSWORD;
        cp.kdfLg2 = 15;
        RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
        check("CreateOpen with WF_ENCRYPT_HEAD", w != NULL);
        if (!w) return 1;

        unsigned char data[4096];
        for (size_t i = 0; i < sizeof data; i++)
            data[i] = (unsigned char)(i * 7 + 3);

        int rc = rarsdk_CreateAddData(w, L"secret.txt", data, sizeof data);
        check("CreateAddData", rc == 0);
        rc = rarsdk_CreateClose(w);
        check("CreateClose", rc == 0);
    }

    /* the SDK must be able to read it back with the password */
    check("SDK TestArchive with correct password",
          rarsdk_TestArchive(arc, PASSWORD) == RARSDK_OK);
    check("SDK TestArchive with wrong password rejected",
          rarsdk_TestArchive(arc, L"wrongpassword") == RARSDK_E_PASSWORD);

    /* --- now the authoritative check: official Rar.exe --- */
    printf("\n  -- official Rar.exe --\n");
    {
        int rc = run_rar(L"-p" L"HeadEncryptPw", arc, NULL);
        check("official 'rar t -p<password>' accepts the archive", rc == 0);

        rc = run_rar(NULL, arc, NULL);
        check("official 'rar t' without password rejects it", rc != 0);
    }

    /* --- header encryption combined with a recovery record ---
       The RR locator offset lives inside the encrypted MAIN header and is
       patched at close time, so this exercises the re-encrypt path too. */
    {
        struct rarsdk_create_params cp;
        memset(&cp, 0, sizeof cp);
        cp.arcName = L"hp_rr_test.rar";
        cp.flags = RARSDK_WF_ENCRYPT_HEAD;
        cp.password = PASSWORD;
        cp.kdfLg2 = 15;
        cp.rrPercent = 5;
        RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
        check("CreateOpen with WF_ENCRYPT_HEAD + RR", w != NULL);
        if (w) {
            unsigned char data[2048];
            for (size_t i = 0; i < sizeof data; i++)
                data[i] = (unsigned char)(i * 11 + 5);
            check("CreateAddData (hp+rr)", rarsdk_CreateAddData(w, L"rr.txt", data, sizeof data) == 0);
            check("CreateClose (hp+rr)", rarsdk_CreateClose(w) == 0);

            check("SDK TestArchive (hp+rr, correct password)",
                  rarsdk_TestArchive(L"hp_rr_test.rar", PASSWORD) == RARSDK_OK);
            int rc = run_rar(L"-p" L"HeadEncryptPw", L"hp_rr_test.rar", NULL);
            check("official 'rar t -p<password>' accepts hp+rr archive", rc == 0);
        }
    }

    printf("\n=== %s (%d failure(s)) ===\n",
           g_fail ? "FAILED" : "PASSED", g_fail);
    return g_fail ? 1 : 0;
}
