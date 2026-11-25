/*
 * la_aes.cpp - thin wrapper: dispatches to AES-NI implementation in la_aes_opt.cpp
 *
 * The full implementation lives in la_aes_opt.cpp (compiled with SSE2/SSE4.1/
 * AES-NI intrinsics). This file remains as the build-script's first member in
 * the la_* group so the existing build_rarsdk.bat continues to link la_aes.obj;
 * we forward every symbol to the impl file's copies.
 *
 * Symbol model: la_aes_opt.cpp owns the definitions; this file is here only
 * to keep the build script's two-file symmetry and to satisfy old callers.
 * Do NOT add new function bodies here - put them in la_aes_opt.cpp.
 */
#include "rarsdk.h"

/* All definitions live in la_aes_opt.cpp. Nothing here. */