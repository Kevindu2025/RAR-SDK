"""Generate the C initializer for the RAR5 KDF regression vectors.

Reads the reference implementation in rar5_kdf.py and emits ready-to-paste C
for test_all.c. The vectors come from archives produced by the official
WinRAR 7.23 'rar a -p<pwd>' - the salt/pswcheck pairs are read straight out
of those archives' FHEXTRA_CRYPT records.

Usage:  python tools/gen_kdf_vectors.py <pwd>:<salt-hex> [<pwd>:<salt-hex> ...]
"""
import sys
from rar5_kdf import rar5_pbkdf2


def fmt(name, vals, per_line=8):
    """Format a byte array as C initializer lines."""
    out = []
    for i in range(0, len(vals), per_line):
        chunk = vals[i:i + per_line]
        out.append('                ' + ','.join('0x%02x' % b for b in chunk) + ',')
    text = '\n'.join(out)
    return text.rstrip(',')


def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return 1
    print('        static const struct kdf_vector V[] = {')
    for n, a in enumerate(args):
        pwd, salt_hex = a.split(':', 1)
        salt = bytes.fromhex(salt_hex)
        key, hk, psw = rar5_pbkdf2(pwd.encode('utf-8'), salt, 15)
        print('            { "%s",' % pwd)
        print(fmt('salt', salt) + ',')
        print(fmt('key', key) + ',')
        print(fmt('hashKey', hk) + ',')
        print(fmt('pswCheck', psw) + ' }' + (',' if n < len(args) - 1 else ''))
    print('        };')
    return 0


if __name__ == '__main__':
    sys.exit(main())
