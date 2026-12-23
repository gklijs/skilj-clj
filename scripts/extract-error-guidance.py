"""Prints skilj's error guidance table (skilj-core/src/error.rs, GUIDANCE) as
code TAB hint TAB guide, for resources/skilj/error_guidance.tsv:

    python3 -I scripts/extract-error-guidance.py ~/projects/skilj > resources/skilj/error_guidance.tsv
"""
import re
import sys

source = open(sys.argv[1] + "/skilj-core/src/error.rs", encoding="utf-8").read()
table = source[source.index("pub static GUIDANCE"):]
table = table[:table.index("\n];")]
string = r'"((?:[^"\\]|\\.)*)"'
print("# skilj's error guidance (skilj-core/src/error.rs GUIDANCE): code, hint, guide.")
print("# Generated with scripts/extract-error-guidance.py.")
for code, hint, guide in re.findall(r"entry\(\s*" + string + r",\s*" + string + r",\s*" + string + r"\s*\)", table):
    unescape = lambda s: s.encode().decode("unicode_escape").encode("latin-1").decode("utf-8")
    print("\t".join(unescape(x) for x in (code, hint, guide)))
