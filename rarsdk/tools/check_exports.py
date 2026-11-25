"""Verify that the SDK's public surface is consistent across all three places
it is declared:

  1. rarsdk.h        the public declarations
  2. rarsdk.def      the linker export list
  3. bin\\rarsdk.dll  what the DLL actually exports

A function that is declared but not exported is invisible to callers. A
function in the .def that the DLL does not export was silently aliased to
another symbol - that is exactly what happened to rarsdk_LArcWriterFree,
whose definitions in la_larc.cpp lacked the RARAPI (__declspec(dllexport))
attribute, so the linker resolved it to rarsdk_LArcReaderClose instead.

Usage:
  python tools/check_exports.py            # header vs .def only (no DLL needed)
  python tools/check_exports.py --dll      # also inspect bin\\rarsdk.dll

Exit code 0 = consistent, 1 = problems found.
"""
import os
import re
import subprocess
import sys

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# RARAPI ... rarsdk_name (   -- a public declaration in the header
DECL_RE = re.compile(r'^\s*RARAPI\s+.*?\brarsdk_[A-Za-z0-9_]+\s*\(')
# a bare symbol name on its own line in the .def file
DEF_RE = re.compile(r'^\s*(rarsdk_[A-Za-z0-9_]+)\s*$')


def header_symbols():
    path = os.path.join(SDK, 'rarsdk.h')
    with open(path, encoding='utf-8') as f:
        text = f.read()
    names = set()
    for line in text.splitlines():
        if DECL_RE.match(line):
            m = re.search(r'\b(rarsdk_[A-Za-z0-9_]+)\s*\(', line)
            if m:
                names.add(m.group(1))
    return names


def def_symbols():
    path = os.path.join(SDK, 'rarsdk.def')
    with open(path, encoding='utf-8') as f:
        lines = f.readlines()
    names = set()
    for line in lines:
        line = line.split(';')[0].strip()
        if line and not line.upper().startswith(('LIBRARY', 'EXPORTS')):
            m = DEF_RE.match(line)
            if m:
                names.add(m.group(1))
    return names


def dll_symbols():
    """Read the export table. Returns (names, alias_map).

    alias_map maps an exported name to the name it was aliased to, which
    dumpbin prints as 'name = othername'. A non-empty alias means the
    symbol was resolved to a different function.
    """
    dll = os.path.join(SDK, 'bin', 'rarsdk.dll')
    if not os.path.exists(dll):
        return None, None

    dumpbin = None
    for root, _dirs, files in os.walk(r'C:\Program Files (x86)\Microsoft Visual Studio'):
        if 'dumpbin.exe' in files:
            p = os.path.join(root, 'dumpbin.exe')
            if 'Hostx64' in p:
                dumpbin = p
                break
    if not dumpbin:
        return None, None

    out = subprocess.run([dumpbin, '/exports', dll],
                         capture_output=True, text=True, errors='replace').stdout
    names = set()
    aliases = {}
    for line in out.splitlines():
        m = re.match(r'\s+\d+\s+[0-9A-F]+\s+[0-9A-F]{8}\s+(\S+)(?:\s*=\s*(\S+))?', line)
        if m:
            names.add(m.group(1))
            # /LTCG prints "name = name" for every export; only a cross-name
            # binding means the linker resolved the export to another symbol.
            if m.group(2) and m.group(2) != m.group(1):
                aliases[m.group(1)] = m.group(2)
    return names, aliases


def main():
    want_dll = '--dll' in sys.argv

    hdr = header_symbols()
    dfn = def_symbols()

    problems = []

    missing_in_def = sorted(hdr - dfn)
    extra_in_def = sorted(dfn - hdr)

    for n in missing_in_def:
        problems.append('declared in rarsdk.h but NOT exported in rarsdk.def: %s' % n)
    for n in extra_in_def:
        problems.append('exported in rarsdk.def but NOT declared in rarsdk.h: %s' % n)

    print('rarsdk.h  : %d public declarations' % len(hdr))
    print('rarsdk.def: %d exports' % len(dfn))

    if want_dll:
        dll, aliases = dll_symbols()
        if dll is None:
            print('dll       : (bin\\rarsdk.dll not found or dumpbin unavailable)')
        else:
            print('rarsdk.dll: %d exports' % len(dll))
            missing = sorted(dfn - dll)
            extra = sorted(dll - dfn)
            for n in missing:
                problems.append('in rarsdk.def but NOT exported by the DLL: %s' % n)
            for n in extra:
                problems.append('exported by the DLL but not listed in rarsdk.def: %s' % n)
            # An alias means the linker bound the name to a different symbol.
            for name, target in sorted(aliases.items()):
                problems.append('export ALIASED: %s was bound to %s' % (name, target))

    print()
    if problems:
        print('PROBLEMS FOUND (%d):' % len(problems))
        for p in problems:
            print('  - %s' % p)
        return 1

    print('OK - the public surface is consistent')
    return 0


if __name__ == '__main__':
    sys.exit(main())
