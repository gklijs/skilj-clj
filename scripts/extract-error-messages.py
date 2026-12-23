"""Prints skilj's error codes and message templates, as code TAB message, for
resources/skilj/error_messages.tsv, from the thiserror enums of skilj-core
the port can raise (event_store::Error, access_control::Error, projections::Error and the
top-level Error):

    python3 -I scripts/extract-error-messages.py ~/projects/skilj > resources/skilj/error_messages.tsv

A template keeps Rust's {placeholders}; skilj.rest fills them in.
"""
import re
import sys

root = sys.argv[1] + "/skilj-core/src/"
string = r'"((?:[^"\\]|\\[\s\S])*)"'

def enum_messages(path, enum="pub enum Error"):
    src = open(root + path, encoding="utf-8").read()
    body = src[src.index(enum):]
    body = body[:re.search(r"\n}\n", body).start()]
    messages = {}
    for m in re.finditer(r"#\[error\(\s*((?:" + string + r"\s*)+)(?:,[^\]]*)?\)\]\s*(?:(?:#\[[^\]]*\]|//[^\n]*)\s*)*([A-Z][A-Za-z]*)", body):
        parts = re.findall(string, m.group(1))
        text = "".join(parts)
        text = re.sub(r"\\\n\s*", "", text)
        messages[m.group(3)] = text.encode().decode("unicode_escape").encode("latin-1").decode("utf-8")
    codes = {}
    for m in re.finditer(r"Error::([A-Z][A-Za-z]*)(?:\s*\([^)]*\)|\s*\{[^}]*\})?\s*=>\s*" + string, src):
        codes.setdefault(m.group(1), m.group(2))
    return [(codes[v], msg) for v, msg in messages.items() if v in codes]

print("# skilj's error codes and message templates (thiserror attributes in skilj-core).")
print("# Generated with scripts/extract-error-messages.py.")
seen = set()
for path in ["event_store/mod.rs", "access_control/mod.rs", "projections/mod.rs", "bootstrap/mod.rs", "secrets/mod.rs", "encryption/mod.rs", "approvals.rs", "error.rs"]:
    for code, msg in enum_messages(path):
        if code not in seen:
            seen.add(code)
            print(code + "\t" + msg.replace("\n", " "))
