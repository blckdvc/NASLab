#!/usr/bin/env python3
"""Lists every user-facing string literal of the sources (the localization keys)."""
import re, glob, sys
STR = r'"((?:[^"\\]|\\.)*)"'
pats = [r'\bL\(\s*' + STR, r'\b(?:Text|Button|Label|Toggle|Section|CommandMenu|Picker|Window)\(\s*' + STR, r'\.help\(\s*' + STR]
keys = []
for f in sorted(glob.glob('Sources/Naslab/*.swift')):
    src = open(f, encoding='utf-8').read()
    for p in pats:
        for m in re.finditer(p, src):
            k = m.group(1)
            if k and k not in keys and not re.fullmatch(r'[\W\d]*|Naslab|Plugin|OK', k) and '\\(' not in k:
                keys.append(k)
if len(sys.argv) > 1:
    have = set(re.findall(r'^' + STR + r'\s*=', open(sys.argv[1], encoding='utf-8').read(), re.M))
    keys = [k for k in keys if k not in have]
print('\n'.join(keys))
