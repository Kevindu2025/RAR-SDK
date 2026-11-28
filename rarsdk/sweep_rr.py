"""RR sharding sweep: create archives with the SDK for many ND/NR/method/payload
combinations, verify with Rar.exe t, then corrupt one shard, let Rar.exe repair
and compare the extracted payload with the source.

Usage: python -u sweep_rr.py [--no-repair]
"""
import os, subprocess, sys, shutil, random

TMP = os.path.join(os.environ['TEMP'], 'rr_sweep')
RAR = r'D:\tmp\RAR\Rar.exe'
HARNESS = r'D:\tmp\RAR\rarsdk\bin\rrshard2.exe'
DO_REPAIR = '--no-repair' not in sys.argv

def make_payload(path, size, seed):
    rnd = random.Random(seed)
    words = [b'alpha ', b'beta ', b'gamma ', b'delta ', b'epsilon ', b'zeta ']
    out = bytearray()
    while len(out) < size:
        if rnd.random() < 0.5:
            out += rnd.choice(words)
        else:
            out += bytes([rnd.getrandbits(8)])
    open(path, 'wb').write(bytes(out[:size]))

def run(args, cwd=None, env=None):
    p = subprocess.run(args, cwd=cwd, env=env, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode('mbcs', 'replace')

def main():
    shutil.rmtree(TMP, ignore_errors=True)
    os.makedirs(TMP)
    src = os.path.join(TMP, 'd.bin')
    arc = os.path.join(TMP, 'd.rar')
    cases = []
    for nd, nr in [(8, 1), (8, 2), (16, 4), (32, 8), (4, 2), (2, 1), (64, 16), (200, 2)]:
        for size in (60000, 700000, 3000000):
            for method in (0, 3):
                cases.append((nd, nr, size, method))

    fails = []
    for nd, nr, size, method in cases:
        make_payload(src, size, size ^ nd ^ nr ^ method)
        for f in os.listdir(TMP):
            if f != 'd.bin':
                p = os.path.join(TMP, f)
                shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else os.remove(p)
        env = dict(os.environ, RR_ND=str(nd), RR_NR=str(nr),
                   RR_METHOD=str(method), RR_OUT=arc, RR_SRC=src)
        rc, out = run([HARNESS], env=env)
        tag = 'ND=%-4d NR=%-3d size=%-8d m%d' % (nd, nr, size, method)
        if rc != 0:
            print('%s CREATE FAIL rc=%d %s' % (tag, rc, out.strip().replace('\n', ' ')))
            fails.append(tag)
            continue
        rc, out = run([RAR, 't', arc], cwd=TMP)
        ok_t = (rc == 0)
        # corrupt one range inside the first shard
        data = bytearray(open(arc, 'rb').read())
        # damage 64 bytes strictly inside shard 1 so exactly one shard is hit
        import struct as _st
        mo = data.find(bytes([0x7b, 0x52, 0x42, 0x7d]))
        S = _st.unpack_from('<I', data, mo + 42)[0] if mo >= 0 else 0
        if S and 2 * S <= len(data):
            span = max(4, min(64, S // 2))
            off = S + S // 2 - span // 2
        elif S:
            span = max(2, min(8, S // 2))
            off = S // 2
        else:
            off = min(len(data) // 4, 12345)
            span = min(300, max(8, len(data) // 8))
        for i in range(off, min(off + span, len(data))):
            data[i] ^= 0x5A
        open(arc, 'wb').write(data)
        rc_t2, out2 = run([RAR, 't', arc], cwd=TMP)
        det = ('RR-ok' if '100%' in out else '?')
        rep = ''
        if DO_REPAIR:
            rc_r, outr = run([RAR, 'r', '-y', arc], cwd=TMP)
            fixed = os.path.join(TMP, 'fixed.d.rar')
            if not os.path.exists(fixed):
                rep = 'NOFIXED'
            else:
                rc_t3, out3 = run([RAR, 't', fixed], cwd=TMP)
                outdir = os.path.join(TMP, 'x')
                run([RAR, 'x', '-y', fixed, outdir + '\\'], cwd=TMP)
                got = None
                for root, _, files in os.walk(outdir):
                    for f in files:
                        got = os.path.join(root, f)
                same = got is not None and open(got, 'rb').read() == open(src, 'rb').read()
                rep = 'repair-test=%s content=%s' % ('ok' if rc_t3 == 0 else 'FAIL(%d)' % rc_t3,
                                                     'ok' if same else 'MISMATCH')
        status = 'OK' if ok_t and (not DO_REPAIR or rep.startswith('repair-test=ok content=ok')) else 'FAIL'
        if status != 'OK':
            fails.append(tag)
        print('%s t=%s %s corrupt_test_rc=%d %s' % (tag, 'ok' if ok_t else 'FAIL(%d)' % rc,
                                                   det, rc_t2, rep))
    print('\nfails: %d' % len(fails))
    for f in fails:
        print('  ', f)
    return 1 if fails else 0

sys.exit(main())
