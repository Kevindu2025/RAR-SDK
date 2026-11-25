"""Add the missing RARAPI (__declspec(dllexport)) marker to public rarsdk_*
definitions in the la_*.cpp files.

Those functions were declared RARAPI in rarsdk.h and listed in rarsdk.def,
but their definitions in la_larc.cpp / la_lzh.cpp / la_ppm.cpp / la_sha256.cpp
/ la_aes_opt.cpp lacked the attribute. Because they sit inside extern "C" the
linker still resolved the .def names, but the exports were not reliably
emitted - rarsdk_LArcWriterFree ended up aliased to rarsdk_LArcReaderClose.

Run from the rarsdk directory:  python tools/fix_export_attrs.py
"""
import re
import sys

FILES = ['la_larc.cpp', 'la_lzh.cpp', 'la_ppm.cpp', 'la_sha256.cpp',
         'la_aes_opt.cpp']

# A definition line: optional leading spaces, a return type, RARCALL, the
# function name. The return type may contain '*' and spaces.
DEF_RE = re.compile(
    r'^(?P<indent>[ \t]*)'
    r'(?P<ret>(?:const\s+)?[A-Za-z_][A-Za-z0-9_]*(?:\s*\*)?(?:\s+[A-Za-z_][A-Za-z0-9_]*)?)'
    r'(?P<space>\s+)'
    r'RARCALL\s+'
    r'(?P<name>rarsdk_[A-Za-z0-9_]+)\s*\('
)


def fix(path):
    with open(path, encoding='utf-8') as f:
        lines = f.readlines()

    changed = 0
    out = []
    for line in lines:
        m = DEF_RE.match(line.rstrip('\n'))
        if m and 'RARAPI' not in line:
            new = ('%sRARAPI %s%sRARCALL %s' %
                   (m.group('indent'), m.group('ret'), m.group('space'),
                    m.group('name')))
            # m.end() points just past the '(' of the parameter list
            out.append(new + line[m.end() - 1:])
            changed += 1
        else:
            out.append(line)

    if changed:
        with open(path, 'w', encoding='utf-8') as f:
            f.writelines(out)
    return changed


def main():
    total = 0
    for path in FILES:
        try:
            n = fix(path)
        except FileNotFoundError:
            print('  %-20s (missing, skipped)' % path)
            continue
        total += n
        print('  %-20s %d definition(s) annotated' % (path, n))
    print()
    print('%d definition(s) fixed' % total)
    return 0


if __name__ == '__main__':
    sys.exit(main())
