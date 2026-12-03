"""Audit one UTF-8 text using the frozen v2 model. Input is never executed or echoed."""
import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pyjev.api import ModelIntegrityError
from pyjev_v2.explain import explain, explain_en
from pyjev_v1.view import MAX
from pyjev_v2 import Auditor, MODEL_ID


def main(argv=None):
    parser = argparse.ArgumentParser(prog=MODEL_ID, description=__doc__)
    fmt = parser.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="structured result (default)")
    fmt.add_argument("--explain", "--en", action="store_true", help="English explanation")
    fmt.add_argument("--zh", action="store_true", help="Chinese explanation")
    parser.add_argument("--version", action="version", version=MODEL_ID)
    args = parser.parse_args(argv)
    raw = sys.stdin.buffer.read(4 * MAX + 1)
    try:
        text = raw.decode("utf-8", "strict") if len(raw) <= 4 * MAX else None
    except UnicodeDecodeError:
        text = None
    try:
        result = Auditor().audit(text)
    except ModelIntegrityError:
        print("Model integrity check failed; no audit decision.", file=sys.stderr)
        return 1
    data = result.as_dict()
    print(explain(data) if args.zh else explain_en(data) if args.explain
          else json.dumps(data, ensure_ascii=False, sort_keys=True))
    return 2 if result.needs_review is None else 0


if __name__ == "__main__":
    raise SystemExit(main())
