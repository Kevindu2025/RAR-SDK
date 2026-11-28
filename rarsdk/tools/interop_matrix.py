"""Interoperability matrix: drive the SDK writer through ctypes and hold every
archive it produces against the official WinRAR `Rar.exe`.

This is a differential test, not a unit test. The SDK reading its own output
would pass even if both sides shared the same mistake; only the official tool
proves the byte format. Each case is checked three ways:

  1. `rar t` with the right password succeeds (and fails without it, when the
     archive is encrypted),
  2. `rar x` unpacks byte-identical content,
  3. the SDK's own TestArchive/ExtractArchive agree with it.

Recovery-record cases additionally damage one byte and require `rar r` to
repair the archive back to a clean `rar t`.

Usage:
  python tools/interop_matrix.py                 # run everything
  python tools/interop_matrix.py -k crypt        # only cases matching 'crypt'
  python tools/interop_matrix.py -v              # echo Rar.exe output on failure

Needs bin\\rarsdk.dll, Rar.exe (..\\Rar.exe or %RAREXE%) and pycryptodome is
NOT required. Exit code 0 when every case passes.
"""
import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zlib

SDK = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DLL = os.path.join(SDK, 'bin', 'rarsdk.dll')
RAR = os.environ.get('RAREXE') or os.path.join(os.path.dirname(SDK), 'Rar.exe')

WF_ENCRYPT_FILES = 0x01
WF_ENCRYPT_HEAD = 0x02


# --------------------------------------------------------------------------
# ctypes bindings
# --------------------------------------------------------------------------
class CreateParams(ctypes.Structure):
    _fields_ = [('arcName', ctypes.c_wchar_p),
                ('flags', ctypes.c_uint),
                ('password', ctypes.c_wchar_p),
                ('kdfLg2', ctypes.c_uint),
                ('rrPercent', ctypes.c_size_t),
                ('rrND', ctypes.c_uint),
                ('rrNR', ctypes.c_uint)]


class AddParams(ctypes.Structure):
    _fields_ = [('srcName', ctypes.c_wchar_p),
                ('arcName', ctypes.c_wchar_p),
                ('data', ctypes.c_void_p),
                ('dataSize', ctypes.c_size_t),
                ('method', ctypes.c_uint),
                ('kdfLg2', ctypes.c_uint),
                ('addCrc32', ctypes.c_int),
                ('isDir', ctypes.c_int),
                ('mtime', ctypes.c_ulonglong),
                ('ctime', ctypes.c_ulonglong),
                ('atime', ctypes.c_ulonglong)]


def load_dll():
    if not os.path.exists(DLL):
        raise SystemExit('missing %s - run build_rarsdk.bat first' % DLL)
    d = ctypes.WinDLL(DLL)
    d.rarsdk_CreateOpen.restype = ctypes.c_void_p
    d.rarsdk_CreateOpen.argtypes = [ctypes.POINTER(CreateParams)]
    d.rarsdk_CreateAddData.restype = ctypes.c_int
    d.rarsdk_CreateAddData.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                       ctypes.c_void_p, ctypes.c_size_t]
    d.rarsdk_CreateAddFile.restype = ctypes.c_int
    d.rarsdk_CreateAddFile.argtypes = [ctypes.c_void_p,
                                       ctypes.POINTER(AddParams)]
    d.rarsdk_CreateAddDir.restype = ctypes.c_int
    d.rarsdk_CreateAddDir.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    d.rarsdk_CreateClose.restype = ctypes.c_int
    d.rarsdk_CreateClose.argtypes = [ctypes.c_void_p]
    d.rarsdk_TestArchive.restype = ctypes.c_int
    d.rarsdk_TestArchive.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p]
    d.rarsdk_ExtractArchive.restype = ctypes.c_int
    d.rarsdk_ExtractArchive.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p,
                                        ctypes.c_wchar_p]
    return d


# --------------------------------------------------------------------------
# Rar.exe helper - argument vector, never a shell string
# --------------------------------------------------------------------------
VERBOSE = '-v' in sys.argv


def rar(args, cwd=None):
    o = subprocess.run([RAR] + args, capture_output=True, cwd=cwd)
    if VERBOSE and o.returncode != 0:
        sys.stdout.write((o.stdout + o.stderr).decode('gbk', 'replace'))
    return o.returncode


# --------------------------------------------------------------------------
# case model
# --------------------------------------------------------------------------
class Case:
    def __init__(self, name, entries, flags=0, password=None, rr=0, lg2=0,
                 damage=False, kdf_check=True):
        self.name = name
        self.entries = entries        # list of ('data'|'dir', name, bytes)
        self.flags = flags
        self.password = password
        self.rr = rr
        self.lg2 = lg2
        self.damage = damage
        self.kdf_check = kdf_check
        self.empty = not entries      # an archive with no entries at all

    @property
    def has_payload(self):
        return any(kind == 'data' for kind, _n, _d in self.entries)


def payload(n, seed=0):
    return bytes(((i * 37 + seed * 11 + 5) & 0xff) for i in range(n))


def build(dll, case, path):
    cp = CreateParams(path, case.flags, case.password, case.lg2, case.rr)
    w = dll.rarsdk_CreateOpen(ctypes.byref(cp))
    if not w:
        return 'CreateOpen returned NULL'
    try:
        for kind, name, data in case.entries:
            if kind == 'dir':
                rc = dll.rarsdk_CreateAddDir(w, name)
            else:
                buf = ctypes.create_string_buffer(data, len(data)) if data else None
                rc = dll.rarsdk_CreateAddData(w, name, buf, len(data))
            if rc != 0:
                return 'add %r -> rc %d' % (name, rc)
        rc = dll.rarsdk_CreateClose(w)
        if rc != 0:
            return 'CreateClose -> rc %d' % rc
    finally:
        pass
    return None


def expected_files(case):
    out = {}
    for kind, name, data in case.entries:
        if kind == 'data':
            out[name.replace('\\', '/')] = data
    return out


def tree_bytes(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            full = os.path.join(dirpath, f)
            rel = os.path.relpath(full, root).replace('\\', '/')
            out[rel] = open(full, 'rb').read()
    return out


def run_case(dll, case, work):
    problems = []
    arc = os.path.join(work, case.name + '.rar')
    if os.path.exists(arc):
        os.remove(arc)

    err = build(dll, case, arc)
    if err:
        return ['build failed: ' + err]
    if not os.path.exists(arc):
        return ['archive was not created']

    enc = bool(case.flags & (WF_ENCRYPT_FILES | WF_ENCRYPT_HEAD))
    pw = ['-p' + case.password] if enc else []

    # An archive with no entries is legal (MAIN + ENDARC) but Rar.exe answers
    # "no files to test/extract" -> rc 10, which is not a format error.
    ok_rc = (0, 10) if case.empty else (0,)

    # 1. official test with the right password
    rc = rar(['t', '-y'] + pw + [arc])
    if rc not in ok_rc:
        problems.append('rar t rc=%d (expected %s)'
                        % (rc, ' or '.join(str(x) for x in ok_rc)))

    # 2. a password must actually be required when encrypting
    if enc and not case.empty:
        rc = rar(['t', '-y', arc])
        if rc == 0:
            problems.append('rar t without password unexpectedly succeeded')

    # 3. official extraction, byte-compared
    outdir = os.path.join(work, case.name + '.x')
    shutil.rmtree(outdir, ignore_errors=True)
    os.makedirs(outdir)
    rc = rar(['x', '-y', '-o+'] + pw + [arc, outdir + os.sep])
    if rc not in ok_rc:
        problems.append('rar x rc=%d (expected %s)'
                        % (rc, ' or '.join(str(x) for x in ok_rc)))
    else:
        want = expected_files(case)
        got = tree_bytes(outdir)
        for name, data in want.items():
            if name not in got:
                problems.append('rar x missing %r' % name)
            elif got[name] != data:
                problems.append('rar x content mismatch %r (%d vs %d bytes)'
                                % (name, len(got[name]), len(data)))

    # 4. the SDK's own extraction
    sdkdir = os.path.join(work, case.name + '.sdk')
    shutil.rmtree(sdkdir, ignore_errors=True)
    rc = dll.rarsdk_ExtractArchive(arc, sdkdir,
                                   case.password if enc else None)
    if rc != 0:
        problems.append('SDK ExtractArchive rc=%d' % rc)
    else:
        got = tree_bytes(sdkdir)
        for name, data in expected_files(case).items():
            if got.get(name) != data:
                problems.append('SDK extract mismatch %r' % name)

    rc = dll.rarsdk_TestArchive(arc, case.password if enc else None)
    if rc != 0:
        problems.append('SDK TestArchive rc=%d' % rc)
    if enc:
        rc = dll.rarsdk_TestArchive(arc, 'definitely-not-the-password')
        if rc != -5:
            problems.append('SDK TestArchive wrong password -> %d (expected -5)' % rc)

    # 5. recovery record: damage a byte, repair, verify
    if case.damage:
        dmg = os.path.join(work, case.name + '.dmg.rar')
        shutil.copy(arc, dmg)
        blob = bytearray(open(dmg, 'rb').read())
        # flip a byte inside the stored file data. NOT near the end of the
        # file: the recovery record itself is the last block, and damaging it
        # destroys the very data needed for the repair (thus "no RR found").
        pos = 400 if len(blob) > 1200 else len(blob) // 2
        blob[pos] ^= 0xFF
        open(dmg, 'wb').write(blob)
        rc = rar(['t', '-y'] + pw + [dmg])
        if rc == 0:
            problems.append('damaged archive still passes rar t '
                            '(damage not applied?)')
        # Rar.exe writes fixed.<name> into its *current directory*, not next to
        # the archive, so run it from the case workspace.
        rc = rar(['r', '-y'] + pw + [dmg], cwd=work)
        if rc != 0:
            problems.append('rar r rc=%d' % rc)
        fixed = os.path.join(work, 'fixed.' + case.name + '.dmg.rar')
        rebuilt = os.path.join(work, 'rebuilt.' + case.name + '.dmg.rar')
        if not os.path.exists(fixed):
            if os.path.exists(rebuilt):
                problems.append('rar r did not use the recovery record '
                                '(produced rebuilt.* instead of fixed.*)')
            else:
                problems.append('rar r produced no fixed archive')
        else:
            rc = rar(['t', '-y'] + pw + [fixed])
            if rc != 0:
                problems.append('repaired archive fails rar t (rc=%d)' % rc)

    return problems


def make_cases():
    cases = []

    # ---- plain store, payload sizes around the AES block boundary ----
    for n in (0, 1, 15, 16, 17, 63, 64, 65, 4096, 70000):
        cases.append(Case('store_%05d' % n,
                          [('data', 'd%d.bin' % n, payload(n))]))
    cases.append(Case('store_empty_archive', []))
    cases.append(Case('store_three_files',
                      [('data', 'a.txt', b'alpha'),
                       ('data', 'b.bin', payload(1000, 1)),
                       ('data', 'c.bin', payload(17, 2))]))
    cases.append(Case('store_dir_and_file',
                      [('dir', 'sub', None),
                       ('data', 'sub/f.txt', b'inside a directory')]))
    cases.append(Case('store_unicode',
                      [('data', '\u4e2d\u6587\u540d\u5b57.txt',
                        '\u4f60\u597d\uff0c\u4e16\u754c'.encode('utf-8'))]))
    cases.append(Case('store_deep_path',
                      [('data', 'a/b/c/d/e/deep.bin', payload(300))]))
    cases.append(Case('store_longname',
                      [('data', 'x' * 200 + '.bin', payload(64))]))
    cases.append(Case('store_many_files',
                      [('data', 'f%02d.bin' % i, payload(50 + i, i))
                       for i in range(50)]))

    # ---- file encryption across block boundaries ----
    pw = 'P@ssw0rd-\u4e2d\u6587'
    for n in (0, 1, 15, 16, 17, 1000):
        cases.append(Case('crypt_%05d' % n,
                          [('data', 'e%d.bin' % n, payload(n))],
                          flags=WF_ENCRYPT_FILES, password=pw))
    cases.append(Case('crypt_multi',
                      [('data', 'one.bin', payload(100, 3)),
                       ('data', 'two.bin', payload(4096, 4))],
                      flags=WF_ENCRYPT_FILES, password=pw))

    # ---- header encryption, alone and combined ----
    cases.append(Case('head_only',
                      [('data', 'h.txt', payload(500))],
                      flags=WF_ENCRYPT_HEAD, password=pw))
    cases.append(Case('head_empty_archive', [],
                      flags=WF_ENCRYPT_HEAD, password=pw))
    cases.append(Case('head_plus_files',
                      [('data', 'hf.bin', payload(999)),
                       ('dir', 'dir', None)],
                      flags=WF_ENCRYPT_HEAD | WF_ENCRYPT_FILES, password=pw))

    # ---- recovery records, with and without encryption ----
    cases.append(Case('rr_plain',
                      [('data', 'r.bin', payload(3000))], rr=5, damage=True))
    cases.append(Case('rr_head',
                      [('data', 'rh.bin', payload(3000))],
                      flags=WF_ENCRYPT_HEAD, password=pw, rr=5, damage=True))
    cases.append(Case('rr_files',
                      [('data', 'rf.bin', payload(3000))],
                      flags=WF_ENCRYPT_FILES, password=pw, rr=5, damage=True))
    cases.append(Case('rr_all',
                      [('data', 'ra.bin', payload(3000))],
                      flags=WF_ENCRYPT_HEAD | WF_ENCRYPT_FILES,
                      password=pw, rr=5, damage=True))

    # ---- other KDF costs (WinRAR's default is 15) ----
    for lg2 in (12, 16, 20):
        cases.append(Case('lg2_%02d_files' % lg2,
                          [('data', 'k.bin', payload(100))],
                          flags=WF_ENCRYPT_FILES, password=pw, lg2=lg2))
        cases.append(Case('lg2_%02d_head' % lg2,
                          [('data', 'k.bin', payload(100))],
                          flags=WF_ENCRYPT_HEAD, password=pw, lg2=lg2))
    return cases


def main():
    if not os.path.exists(RAR):
        print('Rar.exe not found (%s).\nThis tool needs the official binary; it '
              'lives on the research branch - see fetch_winrar.bat.' % RAR)
        return 2

    only = None
    if '-k' in sys.argv:
        only = sys.argv[sys.argv.index('-k') + 1]

    dll = load_dll()
    work = tempfile.mkdtemp(prefix='rarsdk_matrix_')
    cases = make_cases()
    if only:
        cases = [c for c in cases if only in c.name]

    print('=== rarsdk interop matrix ===')
    print('dll: %s' % DLL)
    print('rar: %s' % RAR)
    print('work: %s' % work)
    print('cases: %d%s\n' % (len(cases), (' (filter %r)' % only) if only else ''))

    failures = 0
    started = time.time()
    for i, case in enumerate(cases, 1):
        t0 = time.time()
        try:
            problems = run_case(dll, case, work)
        except Exception as exc:  # keep the matrix going, report at the end
            problems = ['exception: %r' % exc]
        status = 'PASS' if not problems else 'FAIL'
        print('  [%s] %3d/%3d %-22s %5.1fs'
              % (status, i, len(cases), case.name, time.time() - t0))
        for p in problems:
            print('         - %s' % p)
        if problems:
            failures += 1

    print('\n=== %d case(s), %d failure(s), %.1fs ==='
          % (len(cases), failures, time.time() - started))
    if failures == 0:
        shutil.rmtree(work, ignore_errors=True)
    else:
        print('case workspace kept for inspection: %s' % work)
    return 1 if failures else 0


if __name__ == '__main__':
    raise SystemExit(main())
