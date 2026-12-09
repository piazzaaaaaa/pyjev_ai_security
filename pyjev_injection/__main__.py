"""Audit UTF-8 input(s) through the unified injection runtime; never execute input."""
import argparse
import json
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pyjev_injection import Auditor, ENGINE_VERSION, MODEL_ID, ModelIntegrityError
from pyjev_injection._features import MAX_CHARS
from pyjev_injection.explain import explain, explain_en


def main(argv=None):
    parser = argparse.ArgumentParser(prog=MODEL_ID, description=__doc__)
    style = parser.add_mutually_exclusive_group()
    style.add_argument("--json", action="store_true", help="structured result (default)")
    style.add_argument("--explain", "--en", action="store_true", help="English explanation")
    style.add_argument("--zh", action="store_true", help="Chinese explanation")
    style.add_argument("--jsonl", action="store_true", help="stream JSONL inputs with a text field")
    parser.add_argument("--text-field", default="text", help="JSON field name for --jsonl mode")
    parser.add_argument("--version", action="version", version=f"{MODEL_ID} {ENGINE_VERSION}")
    args = parser.parse_args(argv)

    try:
        detector = Auditor()
    except ModelIntegrityError:
        print("Model integrity check failed; no audit decision.", file=sys.stderr)
        return 1

    if args.jsonl:
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                text = rec.get(args.text_field) if isinstance(rec, dict) else None
                rec_id = rec.get("id") if isinstance(rec, dict) else None
            except json.JSONDecodeError:
                text, rec_id = None, None
            out = detector.audit(text).as_dict()
            if rec_id is not None:
                out["id"] = rec_id
            print(json.dumps(out, ensure_ascii=False, sort_keys=True), flush=True)
        return 0

    raw = sys.stdin.buffer.read(4 * MAX_CHARS + 1)
    try:
        text = raw.decode("utf-8", "strict") if len(raw) <= 4 * MAX_CHARS else None
    except UnicodeDecodeError:
        text = None
    decision = detector.audit(text)
    data = decision.as_dict()
    print(
        explain(data) if args.zh else explain_en(data) if args.explain
        else json.dumps(data, ensure_ascii=False, sort_keys=True)
    )
    return 2 if decision.needs_review is None else 0


if __name__ == "__main__":
    raise SystemExit(main())
