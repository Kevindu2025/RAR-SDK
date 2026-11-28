#include "rarsdk.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* RR sharding harness.
   Env: RR_ND, RR_NR, RR_METHOD (0=store,1..4=LZ), RR_OUT (archive path),
        RR_SRC (payload path) */
int wmain(void) {
  wchar_t arc[512];
  wchar_t src[512];
  const char *po = getenv("RR_OUT");
  if (po && *po) {
    MultiByteToWideChar(CP_ACP, 0, po, -1, arc, 512);
  } else {
    wcscpy(arc, L"C:\\Users\\Kevin\\AppData\\Local\\Temp\\rr_shard_test\\d.rar");
  }
  {
    const char *ps = getenv("RR_SRC");
    if (ps && *ps) {
      MultiByteToWideChar(CP_ACP, 0, ps, -1, src, 512);
    } else {
      wcscpy(src, L"C:\\Users\\Kevin\\AppData\\Local\\Temp\\rr_shard_test\\d.bin");
    }
  }
  struct rarsdk_create_params p; memset(&p,0,sizeof p);
  p.arcName=arc; p.rrPercent=(size_t)strtoul(getenv("RR_PCT")?getenv("RR_PCT"):"10",NULL,0);
  p.rrND=(unsigned)strtoul(getenv("RR_ND")?getenv("RR_ND"):"8",NULL,0);
  p.rrNR=(unsigned)strtoul(getenv("RR_NR")?getenv("RR_NR"):"2",NULL,0);
  unsigned method=(unsigned)strtoul(getenv("RR_METHOD")?getenv("RR_METHOD"):"0",NULL,0);
  RARSDK_WRITER *w=rarsdk_CreateOpen(&p);
  if(!w){printf("open failed\n");return 1;}
  struct rarsdk_add_params ap; memset(&ap,0,sizeof ap);
  ap.srcName=src; ap.method=method;
  int rc=rarsdk_CreateAddFile(w,&ap); printf("add %d method %u\n",rc,method); fflush(stdout);
  rc=rarsdk_CreateClose(w); printf("close %d\n",rc); fflush(stdout);
  return rc==0?0:2;
}
