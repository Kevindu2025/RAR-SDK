/* rs_create.cpp - RAR5 archive creation (store method + encryption + RR)
 *
 * Format: RAR 5.0 (Rar.txt spec + verified against WinRAR 7.23 interop).
 * Blocks: signature | MAIN(with locator) | FILE.. | RR(service, optional) | ENDARC
 *
 * RR record layout (verified by byte-level analysis of WinRAR 7.23 output
 * and by successful 'rar t' / 'rar r' repair interop testing):
 *   subdata:
 *     u32 magic 0x7D42527B
 *     u32 crc64lo, u32 crc64hi  (halves of ~crc64(crc64(-1, sd+12, 68), ECC, Xpad))
 *     u32 subLen (total subdata length)
 *     u32 0x50 (version/const)
 *     u8 1, u8 1
 *     u64 0 (offset)
 *     u32 X, u32 X, u32 0, u32 Xpad, u32 0, u32 subLen, u32 0
 *     u16 ND=1, u16 NR=1, u16 idx=0
 *     u64 shardCrc64 = crc64(0, covered)
 *     u64 random
 *     ECC: Xpad bytes = RS parity (ND=1: copy of archive [0..X), pad byte)
 */
#include "rs_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
static int wchar_to_utf8(const wchar_t *w, char **out)
{
  int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
  if (n <= 0) return 0;
  *out = (char*)malloc((size_t)n);
  if (!*out) return 0;
  WideCharToMultiByte(CP_UTF8, 0, w, -1, *out, n, NULL, NULL);
  return 1;
}
static FILE *wfopen_read(const wchar_t *n)  { return _wfopen(n, L"rb"); }
static FILE *wfopen_write(const wchar_t *n) { return _wfopen(n, L"wb"); }
#else
#include <unistd.h>
static int wchar_to_utf8(const wchar_t *w, char **out)
{
  size_t n = wcstombs(NULL, w, 0) + 1;
  *out = (char*)malloc(n);
  if (!*out) return 0;
  wcstombs(*out, w, n);
  return 1;
}
static FILE *wfopen_read(const wchar_t *n) { return fopen(n, "rb"); }
static FILE *wfopen_write(const wchar_t *n) { return fopen(n, "wb"); }
#endif

static const unsigned char RAR5_MARK[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};

void rs_putv(Buf *b, unsigned long long v)
{
  unsigned char tmp[10];
  size_t n = rarsdk_PutVint(v, tmp, sizeof tmp);
  buf_add(b, tmp, n);
}

static void put32b(Buf *b, unsigned v)
{
  unsigned char t[4] = {(unsigned char)v,(unsigned char)(v>>8),(unsigned char)(v>>16),(unsigned char)(v>>24)};
  buf_add(b, t, 4);
}

static void put64b(Buf *b, unsigned long long v)
{
  unsigned char t[8];
  for (int i = 0; i < 8; i++) t[i] = (unsigned char)(v >> (i*8));
  buf_add(b, t, 8);
}

/* CRC64 (RAR5 poly, reflected, init 0) */


static uint64_t crc64tab[256];
static int crc64_init_done = 0;
static void crc64_init(void)
{
  if (crc64_init_done) return;
  for (unsigned i = 0; i < 256; i++) {
    uint64_t c = i;
    for (int k = 0; k < 8; k++)
      c = (c & 1) ? (c >> 1) ^ 0xC96C5795D7870F42ULL : c >> 1;
    crc64tab[i] = c;
  }
  crc64_init_done = 1;
}
static uint64_t crc64_upd(uint64_t crc, const unsigned char *p, size_t n)
{
  while (n--) crc = crc64tab[(crc ^ *p++) & 0xff] ^ (crc >> 8);
  return crc;
}

/* Write a block: CRC | vint hdrSize | content | data.
   emitData == 0 writes the header only and leaves the data area to the caller,
   which is what lets the recovery record be streamed record by record instead
   of being assembled in RAM. */
static void write_block_core(RARSDK_WRITER *w, unsigned htype, unsigned hflags,
                             const unsigned char *body, size_t bodySize,
                             const unsigned char *extra, size_t extraSize,
                             size_t dataSize, const unsigned char *data,
                             int emitData)
{
  Buf blk, hdr;
  buf_init(&blk); buf_init(&hdr);

  rs_putv(&blk, htype);
  rs_putv(&blk, hflags);
  if (hflags & HFL_EXTRA) rs_putv(&blk, extraSize);
  if (hflags & HFL_DATA)  rs_putv(&blk, dataSize);
  if (body && bodySize) buf_add(&blk, body, bodySize);
  if (extra && extraSize) buf_add(&blk, extra, extraSize);

  unsigned char vs[10];
  size_t vsn = rarsdk_PutVint(blk.size, vs, sizeof vs);

  unsigned char *tmp = (unsigned char*)malloc(vsn + blk.size);
  memcpy(tmp, vs, vsn);
  memcpy(tmp + vsn, blk.data, blk.size);
  unsigned crc = rarsdk_CRC32(0xffffffff, tmp, vsn + blk.size) ^ 0xffffffff;
  free(tmp);

  put32b(&hdr, crc);
  buf_add(&hdr, vs, vsn);
  buf_add(&hdr, blk.data, blk.size);

  /* Header encryption (RAR5 -hp). UnRAR's Archive::FullHeaderSize() treats an
     encrypted header as  IV[16] + ALIGN(HeadSize,16), i.e. every block after
     HEAD_CRYPT carries its own 16-byte IV, the plaintext header (CRC + size
     vint + body) is zero padded up to the AES block size, and the whole thing
     is AES-256-CBC encrypted with the CHFL key. The data area is not encrypted
     here - file data has its own FHEXTRA_CRYPT keys. */
  int encHead = w->headerEncrypted && htype != HEAD_CRYPT;
  unsigned char iv[16];
  memset(iv, 0, sizeof iv);
  size_t plainSize = hdr.size;

  if (encHead) {
    size_t pad = (16 - (hdr.size & 15)) & 15;
    for (size_t i = 0; i < pad; i++) buf_add1(&hdr, 0);

    /* The first encrypted header (MAIN) uses the InitV that CreateOpen wrote
       right after HEAD_CRYPT; every later block gets a fresh IV of its own,
       written immediately before the encrypted bytes. */
    if (htype == HEAD_MAIN) memcpy(iv, w->hdrInitV, 16);
    else                    rs_rand_bytes(iv, 16);

    if (htype == HEAD_MAIN) {
      buf_free(&w->mainHdr); buf_init(&w->mainHdr);
      buf_add(&w->mainHdr, hdr.data, hdr.size);
      w->mainHdrPlain = plainSize;
      memcpy(w->mainHdrIV, iv, 16);
      w->mainHdrOff = (unsigned long long)_ftelli64(w->f);
    }

    if (htype != HEAD_MAIN) fwrite(iv, 1, 16, w->f);
    RARSDK_AES aes;
    rs_aes_init(&aes, 0 /*encrypt*/, w->hdrKey, 256, iv);
    rs_aes_cbc(&aes, hdr.data, hdr.size);
    memset(&aes, 0, sizeof aes);
  } else if (htype == HEAD_MAIN) {
    buf_free(&w->mainHdr); buf_init(&w->mainHdr);
    buf_add(&w->mainHdr, hdr.data, hdr.size);
    w->mainHdrPlain = plainSize;
    w->mainHdrOff = (unsigned long long)_ftelli64(w->f);
  }

  fwrite(hdr.data, 1, hdr.size, w->f);
  if (emitData && data && dataSize)
    fwrite(data, 1, dataSize, w->f);

  buf_free(&hdr); buf_free(&blk);
}

static void write_block(RARSDK_WRITER *w, unsigned htype, unsigned hflags,
                        const unsigned char *body, size_t bodySize,
                        const unsigned char *extra, size_t extraSize,
                        const unsigned char *data, size_t dataSize)
{
  write_block_core(w, htype, hflags, body, bodySize, extra, extraSize,
                   dataSize, data, 1);
}

/* Header only; the caller writes exactly dataSize bytes afterwards. */
static void write_block_decl(RARSDK_WRITER *w, unsigned htype, unsigned hflags,
                             const unsigned char *body, size_t bodySize,
                             const unsigned char *extra, size_t extraSize,
                             size_t dataSize)
{
  write_block_core(w, htype, hflags, body, bodySize, extra, extraSize,
                   dataSize, NULL, 0);
}

/* 5-byte padded vint (WinRAR locator style) */
static void put_vint5b(Buf *b, unsigned long long v)
{
  unsigned char t[5];
  t[0] = (unsigned char)((v      ) & 0x7f) | 0x80;
  t[1] = (unsigned char)((v >> 7 ) & 0x7f) | 0x80;
  t[2] = (unsigned char)((v >> 14) & 0x7f) | 0x80;
  t[3] = (unsigned char)((v >> 21) & 0x7f) | 0x80;
  t[4] = (unsigned char)((v >> 28) & 0x7f);
  buf_add(b, t, 5);
}

/* ---------------- create / add / close ---------------- */

RARAPI RARSDK_WRITER* RARCALL rarsdk_CreateOpen(const struct rarsdk_create_params *p)
{
  if (!p || !p->arcName) return NULL;
  if ((p->flags & (RARSDK_WF_ENCRYPT_FILES | RARSDK_WF_ENCRYPT_HEAD)) && !p->password)
    return NULL;

  RARSDK_WRITER *w = (RARSDK_WRITER*)calloc(1, sizeof *w);
  if (!w) return NULL;
  buf_init(&w->rrStream);

  w->f = wfopen_write(p->arcName);
  if (!w->f) { free(w); return NULL; }
  w->arcName = p->arcName;

  w->flags = p->flags;
  w->rrPercent = p->rrPercent > 100 ? 100 : p->rrPercent;
  w->rrND = p->rrND; w->rrNR = p->rrNR;
  w->kdfLg2 = p->kdfLg2 ? p->kdfLg2 : RARSDK_KDF_LG2_DEFAULT;
  if (w->kdfLg2 > RARSDK_KDF_LG2_MAX) { fclose(w->f); free(w); return NULL; }

  if (p->password && !wchar_to_utf8(p->password, &w->passwordUtf8)) {
    fclose(w->f); free(w); return NULL;
  }

  fwrite(RAR5_MARK, 1, 8, w->f);

  /* --- HEAD_CRYPT (header encryption) --- */
  if (p->flags & RARSDK_WF_ENCRYPT_HEAD) {
    w->headerEncrypted = 1;
    rs_rand_bytes(w->hdrSalt, 16);
    rs_rand_bytes(w->hdrInitV, 16);

    unsigned char key[32], hashKey[32];
    rarsdk_Rar5KDF(w->passwordUtf8, w->hdrSalt, w->kdfLg2, key, hashKey, w->hdrPswCheck);

    Buf body; buf_init(&body);
    rs_putv(&body, 0);                       /* version 0 */
    rs_putv(&body, CHFL_CRYPT_PSWCHECK);
    buf_add1(&body, w->kdfLg2);
    buf_add(&body, w->hdrSalt, 16);
    buf_add(&body, w->hdrPswCheck, 8);
    unsigned char dg[32]; sha256(w->hdrPswCheck, 8, dg);
    buf_add(&body, dg, 4);

    /* HEAD_CRYPT has no data area: its header flags are 0 and the 16-byte
       InitV follows the header as raw bytes. That InitV is the IV of the
       first encrypted header (MAIN); every later block brings its own. */
    write_block(w, HEAD_CRYPT, 0, body.data, body.size, NULL, 0, NULL, 0);
    buf_free(&body);

    /* The MAIN block starts here, IV included: RAR5 locator offsets are
       relative to the block start and UnRAR's CurBlockPos points at the IV
       of an encrypted block (see Archive::FullHeaderSize). */
    w->mainStart = (unsigned long long)_ftelli64(w->f);
    fwrite(w->hdrInitV, 1, 16, w->f);

    memcpy(w->hdrKey, key, 32);
    memset(key, 0, sizeof key); memset(hashKey, 0, sizeof hashKey);
  }

  /* --- MAIN header with RR locator (offset patched at close) --- */
  if (!w->headerEncrypted)   /* encrypted: already set before the InitV */
    w->mainStart = (unsigned long long)_ftelli64(w->f);

  Buf extra; buf_init(&extra);
  if (w->rrPercent) {
    Buf fld; buf_init(&fld);
    rs_putv(&fld, MHEXTRA_LOCATOR_RR);
    put_vint5b(&fld, 0);   /* RR offset placeholder 5-byte padded vint */
    rs_putv(&extra, 1 + fld.size);
    rs_putv(&extra, MHEXTRA_LOCATOR);
    buf_add(&extra, fld.data, fld.size);
    buf_free(&fld);
  }

  Buf mainBody; buf_init(&mainBody);
  rs_putv(&mainBody, w->rrPercent ? MHFL_PROTECT : 0);

  write_block(w, HEAD_MAIN, extra.size ? HFL_EXTRA | HFL_SKIPIFUNKNOWN : HFL_SKIPIFUNKNOWN,
              mainBody.data, mainBody.size,
              extra.size ? extra.data : NULL, extra.size, NULL, 0);

  w->dataStart = (unsigned long long)_ftelli64(w->f);
  w->haveRR = 0;
  w->rrRewriteOff = 0;
  w->mainRROffVintPos = 0;
  w->pendTailSize = 0;
  buf_free(&extra); buf_free(&mainBody);
  return w;
}

/* Build FHEXTRA area for file entries */
static void build_file_extra(Buf *extra, int useCrypt, const unsigned char *salt,
                              const unsigned char *initV, unsigned char lg2,
                              const unsigned char *pswCheck,
                              const unsigned char *blake2,
                              int useHTime, unsigned long long mtime,
                              int mtimeSet, int ctimeSet, int atimeSet,
                              unsigned long long ctime, unsigned long long atime)
{
  buf_init(extra);

  if (useCrypt) {
    Buf c; buf_init(&c);
    rs_putv(&c, 0);
    rs_putv(&c, FHEXTRA_CRYPT_PSWCHECK | FHEXTRA_CRYPT_HASHMAC);
    buf_add1(&c, lg2);
    buf_add(&c, salt, 16);
    buf_add(&c, initV, 16);
    buf_add(&c, pswCheck, 8);
    unsigned char dg[32]; sha256(pswCheck, 8, dg);
    buf_add(&c, dg, 4);
    rs_putv(extra, 1 + c.size);
    rs_putv(extra, FHEXTRA_CRYPT);
    buf_add(extra, c.data, c.size);
    buf_free(&c);
  }

  if (blake2) {
    Buf h; buf_init(&h);
    rs_putv(&h, FHEXTRA_HASH_BLAKE2);
    buf_add(&h, blake2, 32);
    rs_putv(extra, 1 + h.size);
    rs_putv(extra, FHEXTRA_HASH);
    buf_add(extra, h.data, h.size);
    buf_free(&h);
  }

  if (useHTime && (mtimeSet || ctimeSet || atimeSet)) {
    Buf t; buf_init(&t);
    unsigned tf = 0;
    if (mtimeSet) tf |= FHEXTRA_HTIME_MTIME;
    if (ctimeSet) tf |= FHEXTRA_HTIME_CTIME;
    if (atimeSet) tf |= FHEXTRA_HTIME_ATIME;
    rs_putv(&t, tf);
    if (mtimeSet) put64b(&t, mtime);
    if (ctimeSet) put64b(&t, ctime);
    if (atimeSet) put64b(&t, atime);
    rs_putv(extra, 1 + t.size);
    rs_putv(extra, FHEXTRA_HTIME);
    buf_add(extra, t.data, t.size);
    buf_free(&t);
  }
}

static int add_entry(RARSDK_WRITER *w, const struct rarsdk_add_params *ap,
                     const unsigned char *inData, size_t inSize)
{
  if (!w || !ap) return RARSDK_E_PARAM;
  unsigned method = ap->method;
  /* 5 (PPMd) and anything above are not implemented by this writer. */
  if (method != RARSDK_MSTORE) return RARSDK_E_UNSUPPORTED;

  char *nameUtf8 = NULL;
  const wchar_t *nm = ap->arcName ? ap->arcName : ap->srcName;
  if (!nm) return RARSDK_E_PARAM;
  if (!wchar_to_utf8(nm, &nameUtf8)) return RARSDK_E_NOMEM;

  const unsigned char *data = NULL;
  unsigned char *fileBuf = NULL;
  size_t dataSize = 0;
  if (inData) {
    data = inData; dataSize = inSize;
  } else if (ap->isDir) {
    /* directory entry: no payload */
  } else if (!ap->srcName) {
    /* rarsdk_CreateAddData(..., NULL, 0) is the documented way to store an
       empty file. Without this branch it fell through to the file reader and
       called _wfopen(NULL), which fail-fasts the host process. Anything with
       a size but no buffer is a caller error. */
    if (inSize != 0) { free(nameUtf8); return RARSDK_E_PARAM; }
  } else {
    FILE *sf = wfopen_read(ap->srcName);
    if (!sf) { free(nameUtf8); return RARSDK_E_IO; }
    _fseeki64(sf, 0, SEEK_END);
    long long fsz = _ftelli64(sf);
    _fseeki64(sf, 0, SEEK_SET);
    if (fsz < 0) { fclose(sf); free(nameUtf8); return RARSDK_E_IO; }
    fileBuf = (unsigned char*)malloc(fsz ? (size_t)fsz : 1);
    if (!fileBuf) { fclose(sf); free(nameUtf8); return RARSDK_E_NOMEM; }
    if (fsz > 0 && fread(fileBuf, 1, (size_t)fsz, sf) != (size_t)fsz) {
      fclose(sf); free(fileBuf); free(nameUtf8); return RARSDK_E_IO;
    }
    fclose(sf);
    data = fileBuf; dataSize = (size_t)fsz;
  }

  unsigned char blake[32];
  rarsdk_Blake2sp(data ? data : (const unsigned char*)"", dataSize, blake);
  unsigned crc = rarsdk_CRC32(0xffffffff, data, dataSize) ^ 0xffffffff;

  /* Compress first, encrypt second. Encrypting the source bytes and then
     trying to compress would only ever see ciphertext. */
  unsigned char *compBuf = NULL;
  size_t compSize = 0;
  unsigned compDict = 0;
  /* Directories carry no payload, so they are always stored. */
  if (ap->isDir) method = RARSDK_MSTORE;
  const unsigned char *payload = compBuf ? compBuf : data;
  size_t payloadSize = compBuf ? compSize : dataSize;

  /* WinRAR encrypts empty files too: it still writes the CRYPT extra (salt,
     IV, PswCheck) and pads the data area to one AES block. Skipping empty
     entries here made an "encrypted" archive fully readable - and testable -
     without a password. */
  int encrypt = (w->flags & RARSDK_WF_ENCRYPT_FILES) && !ap->isDir;
  unsigned char salt[16], initV[16], pswCheck[8];
  RARSDK_AES fa; RARSDK_AES *faPtr = NULL;
  unsigned char *packed = NULL;

  if (encrypt) {
    rs_rand_bytes(salt, 16);
    rs_rand_bytes(initV, 16);
    unsigned char key[32], hashKey[32];
    rarsdk_Rar5KDF(w->passwordUtf8, salt, w->kdfLg2, key, hashKey, pswCheck);
    size_t packedSize = (payloadSize + 15) & ~(size_t)15;  /* AES block pad */
    if (packedSize == 0) packedSize = 16;   /* empty payload: one zero block */
    packed = (unsigned char*)calloc(1, packedSize ? packedSize : 1);
    if (!packed) { free(compBuf); free(fileBuf); free(nameUtf8); return RARSDK_E_NOMEM; }
    if (payloadSize) memcpy(packed, payload, payloadSize);
    rs_aes_init(&fa, 0 /*encrypt*/, key, 256, initV);
    faPtr = &fa;
    rarsdk_AESProcess(faPtr, packed, packedSize);
    /* CRC32 stored as MAC: hmac_sha256(hashKey, LE(crc)) folded to 32 bits */
    {
      unsigned char raw[4] = { (unsigned char)crc, (unsigned char)(crc>>8),
                               (unsigned char)(crc>>16), (unsigned char)(crc>>24) };
      unsigned char mac[32];
      rs_hmac_sha256(hashKey, 32, raw, 4, mac);
      unsigned macCrc = 0;
      for (int i = 0; i < 32; i++)
        macCrc ^= (unsigned)mac[i] << ((i & 3) * 8);
      crc = macCrc;
    }
    memset(key, 0, 32); memset(hashKey, 0, 32);
  }
  size_t storedDataSize = encrypt ? ((payloadSize + 15) & ~(size_t)15) : payloadSize;
  if (encrypt && storedDataSize == 0) storedDataSize = 16;

  const unsigned char *storeData = (encrypt && packed) ? packed : payload;

  Buf body; buf_init(&body);
  unsigned fileFlags = 0;
  if (ap->isDir) fileFlags |= FHFL_DIRECTORY;
  if (ap->addCrc32 && dataSize <= 0xffffffff) fileFlags |= FHFL_CRC32;
  if (ap->mtime) fileFlags |= FHFL_UTIME;

  rs_putv(&body, fileFlags);
  rs_putv(&body, (unsigned long long)dataSize);
  rs_putv(&body, ap->isDir ? 0x10 : 0x20);
  if (ap->mtime) {
    unsigned ut = (unsigned)((ap->mtime / 10000000ULL) - 11644473600ULL);
    unsigned char t4[4] = {(unsigned char)ut,(unsigned char)(ut>>8),(unsigned char)(ut>>16),(unsigned char)(ut>>24)};
    buf_add(&body, t4, 4);
  }
  if (fileFlags & FHFL_CRC32) put32b(&body, crc);

  /* compInfo: version 0 (RAR5), method, dictionary size code (0x20000 << n). */
  unsigned compInfo = ((method & 7u) << 7) | ((compDict & 0xfu) << 10);
  rs_putv(&body, compInfo);
  rs_putv(&body, HOST5_WINDOWS);
  rs_putv(&body, strlen(nameUtf8));
  buf_add(&body, nameUtf8, strlen(nameUtf8));

  Buf extra; buf_init(&extra);
  if (encrypt) {
    /* With HASHMAC flag WinRAR stores no separate hash record;
       integrity is carried by the MAC-converted CRC32 field. */
    build_file_extra(&extra, 1, salt, initV, w->kdfLg2, pswCheck, NULL,
                     ap->ctime || ap->atime, ap->mtime, ap->mtime != 0,
                     ap->ctime != 0, ap->atime != 0, ap->ctime, ap->atime);
  } else {
    build_file_extra(&extra, 0, NULL, NULL, 0, NULL, blake,
                     ap->ctime || ap->atime, ap->mtime, ap->mtime != 0,
                     ap->ctime != 0, ap->atime != 0, ap->ctime, ap->atime);
  }

  write_block(w, HEAD_FILE,
              HFL_DATA | HFL_SKIPIFUNKNOWN | (extra.size ? HFL_EXTRA : 0),
              body.data, body.size,
              extra.size ? extra.data : NULL, extra.size,
              storeData, storedDataSize);

  buf_free(&body); buf_free(&extra);
  free(nameUtf8); free(fileBuf); free(packed); free(compBuf);
  return RARSDK_OK;
}

RARAPI int RARCALL rarsdk_CreateAddFile(RARSDK_WRITER *w, const struct rarsdk_add_params *ap)
{
  if (!ap) return RARSDK_E_PARAM;
  return add_entry(w, ap, NULL, 0);
}

RARAPI int RARCALL rarsdk_CreateAddData(RARSDK_WRITER *w, const wchar_t *arcName,
                                        const void *data, size_t dataSize)
{
  struct rarsdk_add_params ap;
  memset(&ap, 0, sizeof ap);
  ap.srcName = NULL;
  ap.arcName = arcName;
  ap.method = RARSDK_MSTORE;
  ap.addCrc32 = 1;
  return add_entry(w, &ap, (const unsigned char*)data, dataSize);
}

RARAPI int RARCALL rarsdk_CreateAddDir(RARSDK_WRITER *w, const wchar_t *dirName)
{
  struct rarsdk_add_params ap;
  memset(&ap, 0, sizeof ap);
  ap.arcName = dirName;
  ap.method = RARSDK_MSTORE;
  ap.isDir = 1;
  return add_entry(w, &ap, NULL, 0);
}

/* Rewrite the plaintext MAIN header in place (and in the file), clearing bits
   in its arcflags field. The header already has a fixed size, so only a flag
   whose vint keeps the same length may be cleared - MHFL_PROTECT (0x08 -> 0)
   qualifies. Used when an RR was requested but cannot be encoded: leaving the
   flag set makes Rar.exe report "recovery record is damaged" for a perfectly
   good archive. */
static size_t rd_vint(const unsigned char *b, size_t n, size_t i,
                      unsigned long long *v)
{
  unsigned long long r = 0; unsigned sh = 0;
  while (i < n) {
    unsigned c = b[i++];
    r |= (unsigned long long)(c & 0x7f) << sh;
    if (!(c & 0x80)) { *v = r; return i; }
    sh += 7;
    if (sh > 63) break;
  }
  return 0;
}

static void main_clear_arcflags(RARSDK_WRITER *w, unsigned bits)
{
  unsigned char *reg = w->mainHdr.data;
  size_t region = w->mainHdrPlain;
  if (!reg || region < 8) return;
  size_t i = 4;                       /* skip header CRC */
  unsigned long long size, type, flags, extra = 0, data = 0;
  if (!(i = rd_vint(reg, region, i, &size))) return;
  size_t body = i;
  if (body + (size_t)size > region) return;
  if (!(i = rd_vint(reg, region, i, &type)) || type != HEAD_MAIN) return;
  if (!(i = rd_vint(reg, region, i, &flags))) return;
  if ((flags & HFL_EXTRA) && !(i = rd_vint(reg, region, i, &extra))) return;
  if ((flags & HFL_DATA)  && !(i = rd_vint(reg, region, i, &data)))  return;
  if (i >= body + (size_t)size) return;
  reg[i] &= (unsigned char)~bits;

  unsigned newCrc = rarsdk_CRC32(0xffffffff, reg + 4, (size_t)(body - 4 + size))
                    ^ 0xffffffff;
  reg[0] = (unsigned char)newCrc; reg[1] = (unsigned char)(newCrc >> 8);
  reg[2] = (unsigned char)(newCrc >> 16); reg[3] = (unsigned char)(newCrc >> 24);

  size_t writeLen = region;
  if (w->headerEncrypted && w->mainHdr.size >= region) {
    writeLen = (region + 15) & ~(size_t)15;
    RARSDK_AES aes;
    rs_aes_init(&aes, 0 /*encrypt*/, w->hdrKey, 256, w->mainHdrIV);
    rs_aes_cbc(&aes, w->mainHdr.data, writeLen);
    memset(&aes, 0, sizeof aes);
  }
  fflush(w->f);
  _fseeki64(w->f, (long long)w->mainHdrOff, SEEK_SET);
  fwrite(w->mainHdr.data, 1, writeLen, w->f);
  fflush(w->f);
  _fseeki64(w->f, 0, SEEK_END);
}

/* Patch the MAIN RR locator (5-byte padded vint) before the covered bytes are
   read, so the parity covers the final header bytes. Returns nothing: the file
   handle is left at EOF. */
static void patch_rr_locator(RARSDK_WRITER *w, unsigned long long rrOff)
{
  if (!w->mainHdr.data || w->mainHdrPlain <= 6) return;
  unsigned long long rrRel = rrOff - w->mainStart;
  unsigned char *reg = w->mainHdr.data;
  size_t region = w->mainHdrPlain;
  int patched = 0;

  for (size_t i = 0; i + 5 < region; i++) {
    if (reg[i] == 0x02 && reg[i+1] == 0x80 && reg[i+2] == 0x80 &&
        reg[i+3] == 0x80 && reg[i+4] == 0x80 && reg[i+5] == 0x00) {
      reg[i+1] = (unsigned char)((rrRel      ) & 0x7f) | 0x80;
      reg[i+2] = (unsigned char)((rrRel >> 7 ) & 0x7f) | 0x80;
      reg[i+3] = (unsigned char)((rrRel >> 14) & 0x7f) | 0x80;
      reg[i+4] = (unsigned char)((rrRel >> 21) & 0x7f) | 0x80;
      reg[i+5] = (unsigned char)((rrRel >> 28) & 0x7f);
      unsigned long long hsize = 0; unsigned shift = 0; size_t vi = 4;
      for (;;) {
        unsigned char c = reg[vi++];
        hsize |= (unsigned long long)(c & 0x7f) << shift;
        shift += 7;
        if (!(c & 0x80)) break;
      }
      unsigned newCrc = rarsdk_CRC32(0xffffffff, reg + 4,
                                     (size_t)(vi - 4 + hsize)) ^ 0xffffffff;
      reg[0] = (unsigned char)newCrc; reg[1] = (unsigned char)(newCrc>>8);
      reg[2] = (unsigned char)(newCrc>>16); reg[3] = (unsigned char)(newCrc>>24);
      patched = 1;
      break;
    }
  }

  if (patched) {
    size_t writeLen = region;
    if (w->headerEncrypted && w->mainHdr.size >= region) {
      writeLen = (region + 15) & ~(size_t)15;
      RARSDK_AES aes;
      rs_aes_init(&aes, 0 /*encrypt*/, w->hdrKey, 256, w->mainHdrIV);
      rs_aes_cbc(&aes, w->mainHdr.data, writeLen);
      memset(&aes, 0, sizeof aes);
    }
    fflush(w->f);
    _fseeki64(w->f, (long long)w->mainHdrOff, SEEK_SET);
    fwrite(w->mainHdr.data, 1, writeLen, w->f);
    fflush(w->f);
  }
  fflush(w->f);
  _fseeki64(w->f, 0, SEEK_END);
}

/* One RS16 shard byte range: shard j covers [j*S, j*S + len), clipped to X.
   The final shard is short; the caller rounds it up to an even length for the
   GF(2^16) pass (cov is zero-filled past X, so this only adds zeros). */
static size_t rr_shard_len(unsigned long long X, size_t S, unsigned j)
{
  unsigned long long lo = (unsigned long long)j * S;
  if (lo >= X) return 0;
  unsigned long long hi = lo + S;
  if (hi > X) hi = X;
  return (size_t)(hi - lo);
}

/* Streaming limits. RR_IO_CHUNK is even so a chunk boundary never splits a
   GF(2^16) symbol; RR_ECC_BUDGET bounds the parity held in RAM (records are
   processed in batches, one pass over the archive per batch). */
#define RR_IO_CHUNK   (1u << 20)
#define RR_ECC_BUDGET (64u << 20)

static int rr_read_at(FILE *f, unsigned long long off, void *buf, size_t len)
{
  if (_fseeki64(f, (long long)off, SEEK_SET) != 0) return 0;
  return fread(buf, 1, len, f) == len;
}

/* Assemble one record into sd: fixed subdata header, shard CRC table, the
   shared tail qword, the ECC block, then the CRC64 chain over [12..hlen)+ECC. */
static void rr_make_record(unsigned char *sd, size_t hlen, size_t S, size_t subLen,
                           unsigned long long X, unsigned ND, unsigned NR, unsigned r,
                           unsigned shortLen, const uint64_t *shardCrc,
                           uint64_t tailRand, const unsigned char *ecc)
{
  unsigned f16 = (unsigned)hlen;
  unsigned s32 = (unsigned)S, sub32 = (unsigned)subLen;
  unsigned long long o64 = 0;               /* single segment, no sub-offset */
  memcpy(sd + 16, &f16, 4);
  sd[20] = 1; sd[21] = 1;
  memcpy(sd + 22, &o64, 8);
  memcpy(sd + 30, &shortLen, 4);
  { unsigned x32 = (unsigned)X; memcpy(sd + 34, &x32, 4); }
  memset(sd + 38, 0, 4);
  memcpy(sd + 42, &s32, 4);
  memset(sd + 46, 0, 4);
  memcpy(sd + 50, &sub32, 4);
  memset(sd + 54, 0, 4);
  sd[58] = (unsigned char)(ND & 0xff); sd[59] = (unsigned char)(ND >> 8);
  sd[60] = (unsigned char)(NR & 0xff); sd[61] = (unsigned char)(NR >> 8);
  sd[62] = (unsigned char)(r & 0xff);  sd[63] = (unsigned char)(r >> 8);

  for (unsigned j = 0; j < ND; j++) {
    uint64_t sc = shardCrc[j];
    memcpy(sd + 64 + 8 * j, &sc, 8);
  }
  memcpy(sd + 64 + 8 * (size_t)ND, &tailRand, 8);
  memcpy(sd + hlen, ecc, S);

  unsigned magic32 = 0x7D42527B;
  memcpy(sd + 0, &magic32, 4);
  memcpy(sd + 12, &sub32, 4);
  uint64_t seed = crc64_upd(~(uint64_t)0, sd + 12, hlen - 12);
  uint64_t cc = ~crc64_upd(seed, sd + hlen, S);
  uint32_t lo = (uint32_t)cc, hi = (uint32_t)(cc >> 32);
  memcpy(sd + 4, &lo, 4);
  memcpy(sd + 8, &hi, 4);
}

/* WinRAR-style ND/NR sharded recovery record.
   Field layout verified byte-for-byte against real -rr archives (including a
   150 MiB one: ND=200, S=786434, subLen=808170 - a single record per index,
   S is NOT capped at 64 KiB):
     hlen   = 8*ND + 72
     S      = even_ceil(X / ND)
     subLen = hlen + S
     [64+8j]    = crc64(0, shard j)   for j = 0..ND-1  (short last shard: exact
                  length, NOT zero-padded)
     [64+8*ND]  = extra qword, the SAME value in every record (WinRAR repeats
                  it; the tester fails records whose copies differ)
     ECC        = S bytes, RS16 over the ND data shards
     [58]=ND, [60]=NR, [62]=idx, service extra value = 10
   The MAIN locator must be patched first so parity covers the final header. */
static int write_rr_shards(RARSDK_WRITER *w, unsigned long long rrStart,
                           unsigned ND, unsigned NR)
{
  if (!ND || !NR || ND + NR > 65535) return RARSDK_E_PARAM;
  unsigned long long X = rrStart;
  if (!X) return RARSDK_E_PARAM;
  /* Practical ceiling: ND grows with the archive, so both the shard
     count and the GF(2^16) work grow quadratically. 4 GiB stays in
     the range where a create takes minutes, not hours. */
  if (X > 0x100000000ULL) return RARSDK_E_UNSUPPORTED;

  /* Keep shards sane. Very small shards (WinRAR never produces them: it sizes
     ND from the archive, so S stays >= ~1 KiB) make the short last shard a
     nuisance for repair - with S=90 and a 11-byte last shard, 'rar r' flagged
     both blocks and recovered nothing. Cap ND so S stays >= 512 bytes. */
  if (X / ND < 512) {
    unsigned long long ndMax = X / 512;
    if (ndMax < 2) ndMax = 2;
    if (ndMax < ND) ND = (unsigned)ndMax;
  }

  /* S must be even: the RS16 pass works on 16-bit symbols.
     A record's subdata must also stay below 1 MiB: Rar.exe reads the RR
     subdata through a 1 MiB buffer and reports anything larger as a damaged
     record. WinRAR's own creator keeps S under that limit by growing ND
     (150 MiB -> ND=200, S=786434, subLen=808170). Grow ND the same way
     instead of failing; the caller's ND is a minimum. */
  unsigned long long Sll = 0;
  unsigned guard = 0;
  for (;;) {
    Sll = (X + ND - 1) / ND;
    Sll += Sll & 1;
    if (!Sll || Sll > 0x10000000ULL) return RARSDK_E_UNSUPPORTED;
    size_t hlenTmp = 8u * (size_t)ND + 72;
    if (Sll + hlenTmp <= 0x100000ULL) break;
    if (++guard > 32 || ND >= 60000) return RARSDK_E_UNSUPPORTED;
    unsigned long long maxS = 0x100000ULL - 72ULL - 8ULL * ND;
    unsigned long long need = (X + maxS - 1) / maxS;
    ND = (unsigned)(need > ND ? need : ND + 1);
  }
  size_t S = (size_t)Sll;
  if ((unsigned long long)S * ND < X) return RARSDK_E_PARAM;
  if (ND + NR > 65535) return RARSDK_E_PARAM;

  patch_rr_locator(w, rrStart);

  size_t hlen = 8u * (size_t)ND + 72, subLen = hlen + S;
  size_t total = subLen * (size_t)NR;
  unsigned shortLen = (unsigned)(X - (unsigned long long)(ND - 1) * S);

  /* The trailing qword past the shard CRC table is random, but it is the SAME
     value in every record (verified against WinRAR -rr archives: both records
     carried 0x08337439122f8e84).  Tester rejects mismatching ones. */
  uint64_t tailRand;
  {
    uint64_t m1 = (uint64_t)time(NULL) * 0x9E3779B97F4A7C15ULL
                ^ (uint64_t)X * 0xBF58476D1CE4E5B9ULL
                ^ (uint64_t)ND * 0x94D049BB133111EBULL
                ^ (uint64_t)NR * 0x2545F4914F6CDD1DULL;
    m1 ^= m1 >> 29; m1 *= 0xBF58476D1CE4E5B9ULL; m1 ^= m1 >> 32;
    tailRand = m1 ? m1 : 1;
  }

  /* The covered prefix is read back from disk in fixed chunks, so the writer
     never holds archive-sized buffers. Only the parity for one batch of
     records is kept in RAM (RR_ECC_BUDGET). */
  wchar_t tmpArc[1024];
  wcsncpy(tmpArc, w->arcName, 1023); tmpArc[1023] = 0;
  FILE *rf = _wfopen(tmpArc, L"rb");
  if (!rf) return RARSDK_E_IO;

  unsigned char *cbuf = (unsigned char*)malloc(RR_IO_CHUNK + 64);
  uint64_t *shardCrc = (uint64_t*)malloc((size_t)ND * sizeof(uint64_t));
  if (!cbuf || !shardCrc) {
    free(cbuf); free(shardCrc); fclose(rf); return RARSDK_E_NOMEM;
  }
  memset(cbuf, 0, RR_IO_CHUNK + 64);
  crc64_init();

  /* Shard CRC64 table. It depends only on the data, so every record carries
     the same ND qwords; compute it once. */
  for (unsigned j = 0; j < ND; j++) {
    size_t sl = rr_shard_len(X, S, j);
    unsigned long long base = (unsigned long long)j * S;
    uint64_t sc = 0;
    size_t done = 0;
    while (done < sl) {
      size_t n = sl - done; if (n > RR_IO_CHUNK) n = RR_IO_CHUNK;
      if (!rr_read_at(rf, base + done, cbuf, n)) {
        free(cbuf); free(shardCrc); fclose(rf); return RARSDK_E_IO;
      }
      sc = crc64_upd(sc, cbuf, n);
      done += n;
    }
    shardCrc[j] = sc;
  }

  /* Service header first: it declares the full data area, then each record is
     appended as soon as its ECC batch is ready. */
  Buf body; buf_init(&body);
  rs_putv(&body, 0);                          /* fileFlags */
  rs_putv(&body, (unsigned long long)total);  /* unpSize */
  rs_putv(&body, 0);                          /* attr */
  buf_add1(&body, 0x80); buf_add1(&body, 0x00); /* compInfo = 0 */
  rs_putv(&body, 0);                          /* hostOS */
  rs_putv(&body, 2);
  buf_add1(&body, 'R'); buf_add1(&body, 'R');
  Buf extra; buf_init(&extra);
  rs_putv(&extra, 2);
  rs_putv(&extra, FHEXTRA_SUBDATA);
  buf_add1(&extra, 10);
  write_block_decl(w, HEAD_SERVICE, HFL_EXTRA | HFL_DATA | HFL_SKIPIFUNKNOWN,
                   body.data, body.size, extra.data, extra.size, total);
  buf_free(&body); buf_free(&extra);

  RARSDK_RS16 *rs = rarsdk_RS16Init(ND, NR, NULL);
  if (!rs) { free(cbuf); free(shardCrc); fclose(rf); return RARSDK_E_NOMEM; }

  size_t batch = RR_ECC_BUDGET / S;
  if (batch < 1) batch = 1;
  if (batch > NR) batch = NR;

  unsigned char *eccBuf = (unsigned char*)malloc(batch * S);
  unsigned char *sd = (unsigned char*)malloc(subLen);
  if (!eccBuf || !sd) {
    free(eccBuf); free(sd); rarsdk_RS16Free(rs);
    free(cbuf); free(shardCrc); fclose(rf); return RARSDK_E_NOMEM;
  }

  int ok = 1;
  for (unsigned r0 = 0; r0 < NR && ok; r0 += (unsigned)batch) {
    unsigned bn = NR - r0; if (bn > batch) bn = (unsigned)batch;
    memset(eccBuf, 0, (size_t)bn * S);

    for (size_t o = 0; o < S && ok; o += RR_IO_CHUNK) {
      size_t clen = S - o; if (clen > RR_IO_CHUNK) clen = RR_IO_CHUNK;
      for (unsigned j = 0; j < ND; j++) {
        size_t sl = (j + 1 == ND) ? (size_t)shortLen : S;
        if (o >= sl) break;                    /* lengths decrease only at j = ND-1 */
        size_t take = sl - o; if (take > clen) take = clen;
        if (!rr_read_at(rf, (unsigned long long)j * S + o, cbuf, take)) { ok = 0; break; }
        size_t piece = take;
        if (piece & 1) cbuf[piece++] = 0;      /* GF(2^16): pad odd tail */
        for (unsigned r = 0; r < bn; r++)
          rarsdk_RS16UpdateECC(rs, j, r, cbuf, eccBuf + (size_t)r * S + o, piece);
      }
    }

    for (unsigned r = 0; r < bn && ok; r++) {
      rr_make_record(sd, hlen, S, subLen, X, ND, NR, r0 + r, shortLen,
                     shardCrc, tailRand, eccBuf + (size_t)r * S);
      if (fwrite(sd, 1, subLen, w->f) != subLen) ok = 0;
    }
  }

  fclose(rf);
  rarsdk_RS16Free(rs);
  free(sd); free(eccBuf); free(shardCrc); free(cbuf);
  if (!ok) return RARSDK_E_IO;
  w->haveRR = 1;
  return RARSDK_OK;
}

/* ---------------- close: RR + ENDARC ---------------- */

RARAPI int RARCALL rarsdk_CreateClose(RARSDK_WRITER *w)
{
  if (!w) return RARSDK_E_PARAM;
  int ret = RARSDK_OK;

  if (w->rrPercent) {
    /* covered = everything written so far (from offset 0 incl. signature) */
    unsigned long long rrStart = (unsigned long long)_ftelli64(w->f);
    unsigned ND, NR;
    if (w->rrND) {
      ND = w->rrND;
      NR = w->rrNR ? w->rrNR : (ND / 4 ? ND / 4 : 1);
    } else {
      /* Auto layout, same shape WinRAR produces: shards around 1 MiB, parity
         equal to rrPercent of the covered region (ND data + NR parity shards).
         ND is only a starting point - write_rr_shards raises it further if a
         record's subdata would exceed the 1 MiB the tester accepts. */
      unsigned long long x = rrStart;
      ND = (unsigned)((x + 0xFFFFFULL) / 0x100000ULL);
      if (ND < 8) ND = 8;
      if (ND > 30000) ND = 30000;
      ND = (ND + 1) & ~1u;
      NR = (unsigned)((unsigned long long)ND * (w->rrPercent ? w->rrPercent : 3) / 100u);
      if (NR < 1) NR = 1;
      if (NR > ND) NR = ND;
    }
    /* Streaming writer: the archive is re-read chunk by chunk, so only the
       parity of one batch of records is held in RAM. The coverage ceiling is
       inside write_rr_shards (CPU bound, not memory bound). */
    int sr = write_rr_shards(w, rrStart, ND, NR);
    if (sr != RARSDK_OK) { ret = sr; main_clear_arcflags(w, MHFL_PROTECT); }
    goto endarc;
  }
endarc:
  /* ENDARC */
  {
    Buf endBody; buf_init(&endBody);
    rs_putv(&endBody, 0);
    write_block(w, HEAD_ENDARC, HFL_SKIPIFUNKNOWN,
                endBody.data, endBody.size, NULL, 0, NULL, 0);
    buf_free(&endBody);
  }

  fclose(w->f);
  free(w->passwordUtf8);
  memset(w->hdrKey, 0, sizeof w->hdrKey);
  buf_free(&w->mainHdr);
  buf_free(&w->rrStream);
  free(w);
  return ret;
}

/* ------------- one-shot helpers ------------- */

RARAPI int RARCALL rarsdk_PackFileToArchive(const wchar_t *arcName,
                                            const wchar_t *srcName,
                                            const wchar_t *storedName)
{
  struct rarsdk_create_params cp;
  memset(&cp, 0, sizeof cp);
  cp.arcName = arcName;
  cp.rrPercent = 0;
  RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
  if (!w) return RARSDK_E_IO;

  struct rarsdk_add_params ap;
  memset(&ap, 0, sizeof ap);
  ap.srcName = srcName;
  ap.arcName = storedName;
  ap.method = RARSDK_MSTORE;
  ap.addCrc32 = 1;
  int r = rarsdk_CreateAddFile(w, &ap);
  if (r == RARSDK_OK) r = rarsdk_CreateClose(w);
  else rarsdk_CreateClose(w);
  return r;
}

RARAPI int RARCALL rarsdk_PackDataToArchive(const wchar_t *arcName,
                                            const wchar_t *storedName,
                                            const void *data, size_t size)
{
  struct rarsdk_create_params cp;
  memset(&cp, 0, sizeof cp);
  cp.arcName = arcName;
  RARSDK_WRITER *w = rarsdk_CreateOpen(&cp);
  if (!w) return RARSDK_E_IO;
  int r = rarsdk_CreateAddData(w, storedName, data, size);
  if (r == RARSDK_OK) r = rarsdk_CreateClose(w);
  else rarsdk_CreateClose(w);
  return r;
}

/* C-linkage wrappers for bridge */
extern "C" unsigned long long crc64_upd_w(unsigned long long crc, const unsigned char *p, size_t n)
{
  return crc64_upd(crc, p, n);
}
extern "C" void crc64_init_wrap(void) { crc64_init(); }