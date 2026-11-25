import re, sys
src = open(sys.argv[1], encoding='utf-8').read()
i = src.index('static const struct kdf_vector V[]')
blk = src[i:src.index('\n        };', i)]
parts = re.split(r'\{\s*"', blk)[1:]
ok = True
for p in parts:
    name = p.split('"')[0]
    nums = re.findall(r'0x([0-9a-fA-F]{2})', p)
    # salt[16] key[32] hashKey[32] pswCheck[8]
    groups = [('salt', nums[0:16]), ('key', nums[16:48]),
              ('hashKey', nums[48:80]), ('pswCheck', nums[80:88])]
    for gname, g in groups:
        exp = {'salt': 16, 'key': 32, 'hashKey': 32, 'pswCheck': 8}[gname]
        status = 'ok' if len(g) == exp else 'MISMATCH'
        if len(g) != exp:
            ok = False
        print('  %-14s %-9s got %2d want %2d  %s' % (name, gname, len(g), exp, status))
    # also print hex for cross-check
    for gname, g in groups:
        print('    %-9s = %s' % (gname, ''.join(g)))
print()
print('ARRAY SHAPES OK' if ok else 'ARRAY SHAPES WRONG')
