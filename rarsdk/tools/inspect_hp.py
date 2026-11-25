"""Inspect a RAR5 archive with encrypted headers (-hp).

Decrypts the header chain block by block and prints the plaintext structure,
so the writer's output can be compared against WinRAR's layout. It also
resolves MHEXTRA_LOCATOR's recovery-record offset and compares it with the
real position of the "RR" service block (whose data area stays plaintext).

Usage:  python tools/inspect_hp.py <archive.rar> <password>
"""
import sys
import hashlib
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rar5_kdf import rar5_pbkdf2

try:
    from Crypto.Cipher import AES
except ImportError:  # pragma: no cover
    print('pycryptodome is required (pip install pycryptodome)')
    raise SystemExit(2)

MARK = b'Rar!\x1a\x07\x01\x00'
TYPE_NAMES = {1: 'MAIN', 2: 'FILE', 3: 'SERVICE', 4: 'HEAD_CRYPT', 5: 'ENDARC'}


def getv(b, p):
    v = 0
    shift = 0
    while True:
        c = b[p]
        p += 1
        v |= (c & 0x7f) << shift
        shift += 7
        if not (c & 0x80):
            return v, p


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    path, password = sys.argv[1], sys.argv[2].encode('utf-8')
    d = open(path, 'rb').read()
    if d[:8] != MARK:
        print('not a RAR5 archive')
        return 1

    pos = 8
    key = None
    iv = None
    blocks = []
    svc_blocks = []

    while pos < len(d):
        block_start = pos
        if iv is not None:
            # every encrypted block is preceded by its own 16-byte IV
            if pos + 16 > len(d):
                break
            iv = d[pos:pos + 16]
            pos += 16
            hdr_pos = pos
            # decrypt enough: header size lives in the first bytes
            raw = d[hdr_pos:]
            avail = (len(raw) // 16) * 16
            plain = AES.new(key, AES.MODE_CBC, iv).decrypt(raw[:avail])
        else:
            hdr_pos = pos
            plain = d[hdr_pos:]

        if hdr_pos + 7 > len(d):
            break
        hsize, p = getv(plain, 4)
        head_total = 4 + (p - 4) + hsize
        if hsize == 0 or head_total > len(plain):
            print('  <cannot decrypt header at %d>' % block_start)
            break
        crc = int.from_bytes(plain[0:4], 'little')
        calc = __import__('zlib').crc32(plain[4:head_total]) & 0xffffffff
        htype, q = getv(plain, p)
        flags, q = getv(plain, q)

        extra_size = data_size = 0
        if flags & 1:
            extra_size, q = getv(plain, q)
        if flags & 2:
            data_size, q = getv(plain, q)
        body_start = q

        # an encrypted header occupies ALIGN(head_total,16) bytes after its IV
        span = head_total if iv is None else (head_total + 15) & ~15

        name = TYPE_NAMES.get(htype, '?%d' % htype)
        print('  @%-6d %-10s size=%-3d flags=0x%x crc=%s%s'
              % (block_start, name, hsize, flags, 'ok' if crc == calc else 'BAD',
                 '  (plaintext)' if iv is None else ''))

        # locate the extra area: header body ends where extra begins
        body_len = hsize - (q - p) - extra_size - data_size
        extra_pos = body_start + body_len

        if htype == 4:  # HEAD_CRYPT
            ver, r = getv(plain, body_start)
            encflags, r = getv(plain, r)
            lg2 = plain[r]
            salt = plain[r + 1:r + 17]
            initv = d[hdr_pos + head_total:hdr_pos + head_total + 16]
            key, _h, psw = rar5_pbkdf2(password, salt, lg2)
            print('             ver=%d encflags=0x%x lg2=%d salt=%s pswcheck=%s'
                  % (ver, encflags, lg2, salt.hex(), psw.hex()))
            print('             InitV=%s' % initv.hex())
            iv = initv
            pos = hdr_pos + span
        elif htype == 1:  # MAIN: dump locator RR offset
            r = extra_pos
            end = extra_pos + extra_size
            while r < end:
                fsize, r = getv(plain, r)
                fend = r + fsize
                ftype, r2 = getv(plain, r)
                if ftype == 1:
                    lflags, r2 = getv(plain, r2)
                    if lflags & 1:
                        _q, r2 = getv(plain, r2)
                    if lflags & 2:
                        rr_off, r2 = getv(plain, r2)
                        print('             locator: RR offset = %d' % rr_off)
                        blocks.append(('RROffset', rr_off, block_start))
                    print('             locator flags = 0x%x' % lflags)
                r = fend
            pos = hdr_pos + span + data_size
        else:
            pos = hdr_pos + span + data_size

        if htype == 3:  # SERVICE - remember where the RR block starts
            svc_blocks.append(block_start)

        if htype == 5:  # ENDARC
            break

    # cross-check the locator offset against the real service block position
    magic = b'\x7b\x52\x42\x7d'
    rr_data = d.find(magic)
    if rr_data >= 0:
        print('  RR subdata magic at file offset %d (data area)' % rr_data)

    ok = True
    for kind, off, bstart in blocks:
        target = bstart + off
        if svc_blocks and target == svc_blocks[0]:
            print('  locator check: MAIN@%d + %d = SERVICE@%d  OK'
                  % (bstart, off, target))
        else:
            print('  locator check: MAIN@%d + %d = %d, SERVICE block at %s  MISMATCH'
                  % (bstart, off, target,
                     svc_blocks[0] if svc_blocks else 'none'))
            ok = False
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
