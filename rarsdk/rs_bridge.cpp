/* rs_bridge.cpp - extraction API bridges onto the UnRAR engine (dll.cpp)
 * + rarsdk_RecoverArchive (rr repair via 'rar r' engine call in UnRAR? -
 * UnRAR source lacks the 'r' command; we expose RR test via blocks recovered
 * only when possible. Actually UnRAR cannot repair archives. We provide
 * rarsdk_RecoverArchive as an RR validation pass: verify RR checksums. */
#include "rs_internal.h"
#include "unrar_dll_iface.h"

/* Pull in the entire UnRAR library */
extern "C" {
HANDLE PASCAL RAROpenArchiveEx(struct RAROpenArchiveDataEx *r);
int    PASCAL RARCloseArchive(HANDLE hArcData);
int    PASCAL RARReadHeaderEx(HANDLE hArcData, struct RARHeaderDataEx *hd);
int    PASCAL RARProcessFileW(HANDLE hArcData, int Operation, const wchar_t *DestPath, const wchar_t *DestName);
int    PASCAL RARProcessFile(HANDLE hArcData, int Operation, char *DestPath, char *DestName);
void   PASCAL RARSetCallback(HANDLE hArcData, UNRARCALLBACK Callback, LPARAM UserData);
void   PASCAL RARSetPassword(HANDLE hArcData, char *Password);
int    PASCAL RARGetDllVersion(void);
}

RARAPI int RARCALL rarsdk_GetDllVersion(void)
{
  return RARGetDllVersion();
}

/* Static text for a RARSDK_E_* code. Never returns NULL, so bindings can
   print it directly; the pointer has static storage duration. */
RARAPI const char* RARCALL rarsdk_ErrorString(int code)
{
  switch (code) {
  case RARSDK_OK:            return "ok";
  case RARSDK_E_PARAM:       return "invalid parameter";
  case RARSDK_E_IO:          return "i/o error";
  case RARSDK_E_NOMEM:       return "out of memory";
  case RARSDK_E_FORMAT:      return "malformed or unsupported archive";
  case RARSDK_E_PASSWORD:    return "password missing or wrong";
  case RARSDK_E_EXISTS:      return "output file exists";
  case RARSDK_E_WRITE:       return "cannot create output file";
  case RARSDK_E_RANGE:       return "value out of range";
  case RARSDK_E_INTERNAL:    return "internal error";
  case RARSDK_E_UNSUPPORTED: return "unsupported feature";
  default:                   return "unknown error";
  }
}

RARAPI void* RARCALL rarsdk_OpenArchiveEx(struct RAROpenArchiveDataEx *data)
{
  return RAROpenArchiveEx(data);
}

RARAPI int RARCALL rarsdk_CloseArchive(void *hArc)
{
  return RARCloseArchive((HANDLE)hArc);
}

RARAPI int RARCALL rarsdk_ReadHeaderEx(void *hArc, struct RARHeaderDataEx *hd)
{
  return RARReadHeaderEx((HANDLE)hArc, hd);
}

RARAPI int RARCALL rarsdk_ProcessFileW(void *hArc, int operation,
                                        const wchar_t *destPath, const wchar_t *destName)
{
  return RARProcessFileW((HANDLE)hArc, operation, destPath, destName);
}

RARAPI int RARCALL rarsdk_ProcessFile(void *hArc, int operation,
                                      const char *destPath, const char *destName)
{
  return RARProcessFile((HANDLE)hArc, operation, (char*)destPath, (char*)destName);
}

RARAPI void RARCALL rarsdk_SetCallback(void *hArc, UNRARCALLBACK callback,
                                        unsigned long userData)
{
  RARSetCallback((HANDLE)hArc, callback, (LPARAM)userData);
}

/* UnRAR's dll interface stores a password by calling CharToWide(), which on
   Windows decodes the buffer with CP_ACP - not UTF-8 (see unrar/unicode.cpp and
   unrar/dll.cpp:463). Handing it UTF-8 bytes therefore mangles every non-ASCII
   password: the writer hashes UTF-8 (CryptData::SetKey50 -> WideToUtf) while the
   reader re-interprets those bytes in the ANSI code page, so the KDF never
   matches and a correct password is reported as wrong.
   Convert to the ANSI code page here so both sides agree. Returns 0 when the
   password cannot be represented there (the character would become '?'), so
   callers can report an honest failure instead of testing a different
   password. */
static int narrow_password(const wchar_t *password, char *dst, size_t cap)
{
  dst[0] = 0;
  if (!password || !*password) return 1;

  UINT acp = GetACP();
  /* WC_NO_BEST_FIT_CHARS is invalid together with CP_UTF8. */
  DWORD flags = (acp == CP_UTF8) ? 0 : WC_NO_BEST_FIT_CHARS;
  BOOL usedDefault = FALSE;
  int n = WideCharToMultiByte(acp, flags, password, -1, dst, (int)cap, NULL,
                              (flags & WC_NO_BEST_FIT_CHARS) ? &usedDefault : NULL);
  if (n <= 0 || usedDefault) {
    if (n > 0) memset(dst, 0, (size_t)n);
    dst[0] = 0;
    return 0;
  }
  return 1;
}

RARAPI void RARCALL rarsdk_SetPassword(void *hArc, const char *password)
{
  RARSetPassword((HANDLE)hArc, (char*)password);
}

RARAPI void RARCALL rarsdk_SetPasswordW(void *hArc, const wchar_t *password)
{
  char narrow[1024];
  if (!narrow_password(password, narrow, sizeof narrow)) {
    /* No way to report an error from a void setter; fall back to UTF-8, which
       is what a UTF-8 ANSI code page expects and what older SDK builds did. */
    int n = WideCharToMultiByte(CP_UTF8, 0, password, -1, narrow, sizeof narrow, NULL, NULL);
    if (n <= 0) narrow[0] = 0;
  }
  RARSetPassword((HANDLE)hArc, narrow);
  memset(narrow, 0, sizeof narrow);
}

static int g_pwCallbackMode = 0; /* unused placeholder */

/* UnRAR reports failures as positive ERAR_* codes (including from
   OpenResult). The SDK surface is negative-code based, so map them. */
static int map_open_result(unsigned res)
{
  switch (res) {
  case ERAR_BAD_PASSWORD:
  case ERAR_MISSING_PASSWORD: return RARSDK_E_PASSWORD;
  case ERAR_BAD_ARCHIVE:
  case ERAR_UNKNOWN_FORMAT:
  case ERAR_BAD_DATA:         return RARSDK_E_FORMAT;
  case ERAR_NO_MEMORY:        return RARSDK_E_NOMEM;
  default:                    return RARSDK_E_IO;
  }
}

/* Entry listing over the same UnRAR pass used by extraction. RARProcessFileW
   with RAR_SKIP advances to the next header without writing anything. */
RARAPI int RARCALL rarsdk_ListArchive(const wchar_t *arcName,
                                      const wchar_t *password,
                                      rarsdk_entry_callback cb, void *user)
{
  if (!arcName || !cb) return RARSDK_E_PARAM;

  struct RAROpenArchiveDataEx od;
  memset(&od, 0, sizeof od);
  od.ArcNameW = (wchar_t*)arcName;
  od.OpenMode = RAR_OM_LIST;
  HANDLE h = RAROpenArchiveEx(&od);
  if (!h) return map_open_result(od.OpenResult);

  if (password) {
    char narrow[1024];
    if (!narrow_password(password, narrow, sizeof narrow)) {
      RARCloseArchive(h);
      return RARSDK_E_UNSUPPORTED;
    }
    RARSetPassword(h, narrow);
    memset(narrow, 0, sizeof narrow);
  }

  int rc = RARSDK_OK;
  struct RARHeaderDataEx hd;
  for (;;) {
    memset(&hd, 0, sizeof hd);
    int r = RARReadHeaderEx(h, &hd);
    if (r == ERAR_END_ARCHIVE) break;
    if (r != 0) {
      rc = (r == ERAR_BAD_PASSWORD || r == ERAR_MISSING_PASSWORD)
             ? RARSDK_E_PASSWORD : RARSDK_E_FORMAT;
      break;
    }

    unsigned flags = 0;
    if (hd.Flags & RHDF_DIRECTORY) flags |= 1;
    if (hd.Flags & RHDF_ENCRYPTED) flags |= 2;
    if (hd.Flags & RHDF_SPLITBEFORE) flags |= 4;
    if (hd.Flags & RHDF_SPLITAFTER)  flags |= 8;
    if (hd.Flags & RHDF_SOLID)       flags |= 16;

    unsigned long long unp = (unsigned long long)hd.UnpSize
                           | ((unsigned long long)hd.UnpSizeHigh << 32);
    unsigned long long pack = (unsigned long long)hd.PackSize
                            | ((unsigned long long)hd.PackSizeHigh << 32);

    if (cb(user, hd.FileNameW, unp, pack, flags, hd.FileCRC, hd.Method) != 0) {
      /* early stop is not an error */
      break;
    }

    if (hd.Flags & RHDF_DIRECTORY) {
      /* directory entries have no payload; RARProcessFileW would complain on
         some archives, so just continue to the next header. */
      continue;
    }
    int pr = RARProcessFileW(h, RAR_SKIP, NULL, NULL);
    if (pr != 0) { rc = RARSDK_E_FORMAT; break; }
  }

  RARCloseArchive(h);
  return rc;
}

struct TestCtx { const wchar_t *password; int failures; };

static int CALLBACK test_callback(UINT msg, LPARAM ud, LPARAM p1, LPARAM p2)
{
  if (msg == UCM_NEEDPASSWORDW || msg == UCM_NEEDPASSWORD) {
    /* supply password through UserData-provided buffer: we cannot here,
       rely on RARSetPassword before starting */
    return -1; /* abort password prompt */
  }
  return 1; /* proceed */
}

RARAPI int RARCALL rarsdk_TestArchive(const wchar_t *arcName, const wchar_t *password)
{
  struct RAROpenArchiveDataEx od;
  memset(&od, 0, sizeof od);
  od.ArcNameW = (wchar_t*)arcName;
  od.OpenMode = RAR_OM_EXTRACT;
  HANDLE h = RAROpenArchiveEx(&od);
  if (!h) return map_open_result(od.OpenResult);
  if (password) {
    char narrow[1024];
    if (!narrow_password(password, narrow, sizeof narrow)) {
      RARCloseArchive(h);
      return RARSDK_E_UNSUPPORTED;
    }
    RARSetPassword(h, narrow);
    memset(narrow, 0, sizeof narrow);
  }
  struct RARHeaderDataEx hd;
  memset(&hd, 0, sizeof hd);
  int rc = 0;
  for (;;) {
    int r = RARReadHeaderEx(h, &hd);
    if (r == ERAR_END_ARCHIVE) break;
    if (r != 0) { rc = (r == ERAR_BAD_PASSWORD || r == ERAR_MISSING_PASSWORD) ? RARSDK_E_PASSWORD : RARSDK_E_FORMAT; break; }
    int pr = RARProcessFileW(h, RAR_TEST, NULL, NULL);
    if (pr != 0) { rc = (pr == ERAR_BAD_PASSWORD || pr == ERAR_MISSING_PASSWORD) ? RARSDK_E_PASSWORD : RARSDK_E_FORMAT; break; }
  }
  RARCloseArchive(h);
  return rc;
}

RARAPI int RARCALL rarsdk_ExtractArchive(const wchar_t *arcName,
                                          const wchar_t *destDir,
                                          const wchar_t *password)
{
  struct RAROpenArchiveDataEx od;
  memset(&od, 0, sizeof od);
  od.ArcNameW = (wchar_t*)arcName;
  od.OpenMode = RAR_OM_EXTRACT;
  HANDLE h = RAROpenArchiveEx(&od);
  if (!h) return map_open_result(od.OpenResult);
  if (password) {
    char narrow[1024];
    if (!narrow_password(password, narrow, sizeof narrow)) {
      RARCloseArchive(h);
      return RARSDK_E_UNSUPPORTED;
    }
    RARSetPassword(h, narrow);
    memset(narrow, 0, sizeof narrow);
  }
  struct RARHeaderDataEx hd;
  memset(&hd, 0, sizeof hd);
  int rc = 0;
  for (;;) {
    int r = RARReadHeaderEx(h, &hd);
    if (r == ERAR_END_ARCHIVE) break;
    if (r != 0) { rc = (r == ERAR_BAD_PASSWORD || r == ERAR_MISSING_PASSWORD) ? RARSDK_E_PASSWORD : RARSDK_E_FORMAT; break; }
    int pr = RARProcessFileW(h, RAR_EXTRACT, destDir, NULL);
    if (pr != 0) { rc = (pr == ERAR_BAD_PASSWORD || pr == ERAR_MISSING_PASSWORD) ? RARSDK_E_PASSWORD : RARSDK_E_FORMAT; break; }
  }
  RARCloseArchive(h);
  return rc;
}

RARAPI int RARCALL rarsdk_IsArchive(const wchar_t *arcName, unsigned int *flags)
{
  struct RAROpenArchiveDataEx od;
  memset(&od, 0, sizeof od);
  od.ArcNameW = (wchar_t*)arcName;
  od.OpenMode = RAR_OM_LIST;
  HANDLE h = RAROpenArchiveEx(&od);
  if (!h) {
    int r = map_open_result(od.OpenResult);
    return (r == RARSDK_E_IO || r == RARSDK_E_NOMEM) ? r : 1;  /* 1 = not a RAR */
  }
  if (flags) *flags = od.Flags;
  RARCloseArchive(h);
  return RARSDK_OK;
}

/* RR presence + checksum verification (read RR service, validate CRC64 chain)
   Returns: >0 RR present & valid; 0 no RR; <0 error */
RARAPI int RARCALL rarsdk_RecoverArchive(const wchar_t *arcName)
{
  /* Walk archive to find RR service block (via RAR API: list until
     HEAD_SERVICE 'RR'? UnRAR dll doesn't expose service headers directly.
     Fall back to manual file parsing: */
  FILE *f = _wfopen(arcName, L"rb");
  if (!f) return RARSDK_E_IO;
  _fseeki64(f, 0, SEEK_END);
  long long fsz = _ftelli64(f);
  _fseeki64(f, 0, SEEK_SET);
  unsigned char *b = (unsigned char*)malloc((size_t)fsz);
  if (fread(b, 1, (size_t)fsz, f) != (size_t)fsz) { fclose(f); free(b); return RARSDK_E_IO; }
  fclose(f);

  crc64_init_wrap();
  long pos = 8, rrStart = -1, rrSub = -1; long long rrSubLen = 0;
  while (pos < fsz - 4) {
    long bs = pos;
    pos += 4;
    unsigned long long hs = 0; unsigned shift = 0;
    while (pos < fsz) { unsigned char c = b[pos++]; hs |= (unsigned long long)(c & 0x7f) << shift; shift += 7; if (!(c & 0x80)) break; }
    long hdrEnd = pos + (long)hs;
    unsigned long long t = 0; shift = 0;
    while (pos < fsz) { unsigned char c = b[pos++]; t |= (unsigned long long)(c & 0x7f) << shift; shift += 7; if (!(c & 0x80)) break; }
    unsigned long long flags = 0; shift = 0;
    while (pos < fsz) { unsigned char c = b[pos++]; flags |= (unsigned long long)(c & 0x7f) << shift; shift += 7; if (!(c & 0x80)) break; }
    unsigned long long extra = 0, data = 0;
    if (flags & 1) { shift = 0; while (pos < fsz) { unsigned char c = b[pos++]; extra |= (unsigned long long)(c&0x7f)<<shift; shift+=7; if(!(c&0x80))break; } }
    if (flags & 2) { shift = 0; while (pos < fsz) { unsigned char c = b[pos++]; data |= (unsigned long long)(c&0x7f)<<shift; shift+=7; if(!(c&0x80))break; } }
    if (t == 4) {
      /* HEAD_CRYPT: the header chain is encrypted, so block sizes and types
         are unreadable without the password. Report it as unsupported rather
         than pretending the archive is corrupt. */
      free(b);
      return RARSDK_E_UNSUPPORTED;
    }
    if (t == 3) {
      /* check name == 'RR' inside body */
      rrStart = bs; rrSub = hdrEnd; rrSubLen = (long long)data;
    }
    pos = hdrEnd + (long)data;
  }
  if (rrStart < 0) { free(b); return 0; }

  unsigned char *sd = b + rrSub;
  if (rrSubLen < 72 || memcmp(sd, "\x7B\x52\x42\x7D", 4) != 0) { free(b); return RARSDK_E_FORMAT; }

  unsigned hlen, X, S, subLen;
  memcpy(&hlen, sd + 16, 4);
  memcpy(&X, sd + 34, 4);
  memcpy(&S, sd + 42, 4);
  memcpy(&subLen, sd + 50, 4);
  unsigned ND = (unsigned)sd[58] | ((unsigned)sd[59] << 8);
  unsigned NR = (unsigned)sd[60] | ((unsigned)sd[61] << 8);
  free(b);
  b = NULL;
  if (!hlen || !S || !ND || !NR) return RARSDK_E_FORMAT;
  if (hlen != 8u * ND + 72) return RARSDK_E_FORMAT;
  if ((long long)subLen * (long long)NR != rrSubLen) return RARSDK_E_FORMAT;
  if ((long long)hlen + (long long)S > (long long)subLen) return RARSDK_E_FORMAT;
  if ((long long)X > rrStart) return RARSDK_E_FORMAT;

  /* Re-read: per-record CRC64 chain/ECC CRC plus the shard CRC table, which
     needs the covered archive prefix. */
  f = _wfopen(arcName, L"rb");
  if (!f) return RARSDK_E_IO;
  b = (unsigned char*)malloc((size_t)fsz);
  if (!b || fread(b, 1, (size_t)fsz, f) != (size_t)fsz) {
    fclose(f); free(b); return RARSDK_E_IO;
  }
  fclose(f);
  crc64_init_wrap();
  sd = b + rrSub;

  int ok = 1;
  for (unsigned r = 0; r < NR && ok; r++) {
    unsigned char *rec = sd + (size_t)r * subLen;
    if (memcmp(rec, "\x7B\x52\x42\x7D", 4) != 0) { ok = 0; break; }
    unsigned sub2;
    memcpy(&sub2, rec + 12, 4);
    if (sub2 != subLen) { ok = 0; break; }
    unsigned long long seed = crc64_upd_w(~(uint64_t)0, rec + 12, (size_t)hlen - 12);
    unsigned long long cr = ~crc64_upd_w(seed, rec + hlen, S);
    unsigned lo = (unsigned)cr, hi = (unsigned)(cr >> 32);
    unsigned sLo, sHi;
    memcpy(&sLo, rec + 4, 4); memcpy(&sHi, rec + 8, 4);
    if (lo != sLo || hi != sHi) { ok = 0; break; }
    for (unsigned j = 0; j < ND; j++) {
      unsigned long long shLo = (unsigned long long)j * S;
      if (shLo >= X) break;
      unsigned long long shLen = (unsigned long long)X - shLo;
      if (shLen > S) shLen = S;
      unsigned long long sc = crc64_upd_w(0, b + (size_t)shLo, (size_t)shLen);
      unsigned long long want;
      memcpy(&want, rec + 64 + 8 * j, 8);
      if (sc != want) { ok = 0; break; }
    }
  }
  free(b);
  return ok ? 1 : RARSDK_E_FORMAT;
}
