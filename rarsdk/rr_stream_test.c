/* rr_stream_test.c - proves the streaming RR writer does not hold the covered
   archive in RAM. Adds RR_MB megabytes through rarsdk_CreateAddData (so the
   file-add path never buffers the archive), trims the working set, then
   samples peak memory while CreateClose builds the recovery record.

   Env: RR_MB (total payload megabytes), RR_PCT (recovery percent),
        RR_OUT (archive path) */
#include "rarsdk.h"
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_maxMB;
static HANDLE g_stop;
static int g_startMB;

static DWORD WINAPI sampler(LPVOID unused)
{
  PROCESS_MEMORY_COUNTERS pmc;
  (void)unused;
  while (WaitForSingleObject(g_stop, 20) == WAIT_TIMEOUT) {
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) {
      LONG v = (LONG)(pmc.WorkingSetSize >> 20);
      LONG cur;
      do { cur = g_maxMB; if (v <= cur) break; }
      while (InterlockedCompareExchange(&g_maxMB, v, cur) != cur);
    }
  }
  return 0;
}

static int curMB(void)
{
  PROCESS_MEMORY_COUNTERS pmc;
  if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) return -1;
  return (int)(pmc.WorkingSetSize >> 20);
}

int wmain(void)
{
  wchar_t arc[512];
  int mb = getenv("RR_MB") ? atoi(getenv("RR_MB")) : 64;
  const char *po = getenv("RR_OUT");
  if (po && *po) MultiByteToWideChar(CP_ACP, 0, po, -1, arc, 512);
  else wcscpy(arc, L"C:\\Users\\Kevin\\AppData\\Local\\Temp\\rr_stream\\d.rar");

  struct rarsdk_create_params p;
  memset(&p, 0, sizeof p);
  p.arcName = arc;
  p.rrPercent = (size_t)(getenv("RR_PCT") ? atoi(getenv("RR_PCT")) : 3);

  RARSDK_WRITER *w = rarsdk_CreateOpen(&p);
  if (!w) { printf("open failed\n"); return 1; }

  unsigned char *buf = (unsigned char*)malloc(1u << 20);
  if (!buf) return 1;
  srand(12345);
  for (unsigned i = 0; i < (1u << 20); i++) buf[i] = (unsigned char)rand();

  wchar_t name[64];
  for (int i = 0; i < mb; i++) {
    _snwprintf(name, 64, L"part%05d.bin", i);
    int rc = rarsdk_CreateAddData(w, name, buf, 1u << 20);
    if (rc != 0) { printf("add %d failed %d\n", i, rc); return 1; }
  }
  free(buf);

  EmptyWorkingSet(GetCurrentProcess());
  g_startMB = curMB();
  g_maxMB = g_startMB;
  g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
  HANDLE th = CreateThread(NULL, 0, sampler, NULL, 0, NULL);

  int rc = rarsdk_CreateClose(w);

  SetEvent(g_stop);
  WaitForSingleObject(th, 5000);
  CloseHandle(th);
  CloseHandle(g_stop);

  printf("close=%d baseline=%dMB peak=%ldMB delta=%ldMB\n",
         rc, g_startMB, (long)g_maxMB, (long)g_maxMB - g_startMB);
  return rc == 0 ? 0 : 2;
}
