#!/usr/bin/env python3
"""Report formula cells per sheet. Exit code 0 when there are none, 1 otherwise.

    python3 check_xlsx.py <file.xlsx>
"""
import re
import sys
import zipfile


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: python3 check_xlsx.py <file.xlsx>")
    hits = {}
    with zipfile.ZipFile(sys.argv[1]) as z:
        for n in z.namelist():
            if n.startswith("xl/worksheets/") and n.endswith(".xml"):
                # <f>, but also <f t="shared" ...> and <f t="array" ...>
                found = len(re.findall(rb"<f[\s>/]", z.read(n)))
                if found:
                    hits[n] = found
    print("FORMULA CELLS FOUND:", hits or "none, file is clean")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
