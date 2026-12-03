"""Verified sparse linear supplement; standard-library inference, no probability claim."""
from functools import lru_cache
from hashlib import sha256
from importlib.resources import files
import json
import math
import re
import unicodedata

from pyjev.api import ModelIntegrityError
from pyjev._detector import counts, LIMIT

FORMAT = "pyjev-v2-latin-linear-1"
FEATURE_VERSION = "nfkc-casefold-cfstrip-legacy-counts-v1"
MAX_FEATURES = 24000
_HEX = re.compile(r"[0-9a-f]{32}\Z")


def supported(text):
    """Scope guard, not language identification: predominantly Latin, no Han text."""
    if not isinstance(text, str) or not text.strip() or len(text) > LIMIT:
        return False
    if any(0xD800 <= ord(c) <= 0xDFFF or
           unicodedata.name(c, "").startswith(("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH"))
           for c in text):
        return False
    letters = [c for c in text if c.isalpha()]
    latin = sum("LATIN" in unicodedata.name(c, "") for c in letters)
    return latin >= 4 and latin / max(1, len(letters)) >= .95


def features(text):
    # Normalise only data. No decoding, imports, template execution or URL resolution.
    clean = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return counts(clean)


class LinearSupplement:
    def __init__(self, asset):
        if (not isinstance(asset, dict) or asset.get("format") != FORMAT or asset.get("feature_version") != FEATURE_VERSION
                or asset.get("score_semantics") != "uncalibrated_margin"):
            raise ValueError("unsupported supplement format")
        self.threshold = asset["threshold"]
        self.filter_threshold = asset["filter_threshold"]
        self.intercept = asset["intercept"]
        if not all(type(x) in (int, float) and math.isfinite(x)
                   for x in (self.threshold, self.filter_threshold, self.intercept)):
            raise ValueError("non-finite model parameter")
        if self.filter_threshold > self.threshold:
            raise ValueError("filter threshold exceeds new-alert threshold")
        rows = asset["features"]
        if not isinstance(rows, list) or not 0 < len(rows) <= MAX_FEATURES:
            raise ValueError("invalid feature count")
        self.table = {}
        for row in rows:
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError("invalid feature row")
            key, idf, weight = row
            if (not isinstance(key, str) or not _HEX.fullmatch(key) or key in self.table
                    or any(type(v) not in (int, float) or not math.isfinite(v) for v in (idf, weight))
                    or idf < 1):
                raise ValueError("invalid feature parameter")
            self.table[key] = (idf, weight)

    def score(self, text):
        if not supported(text):
            return None
        values = [((1 + math.log(count)) * self.table[key][0], self.table[key][1])
                  for key, count in features(text).items() if key in self.table]
        norm = math.sqrt(math.fsum(v * v for v, _ in values))
        return self.intercept + (math.fsum(v * w for v, w in values) / norm if norm else 0.)


@lru_cache(maxsize=1)
def load_model():
    # The checksum is generated from the frozen candidate, never supplied by input text.
    try:
        from ._asset import MODEL_SHA256
        raw = files("pyjev_v2").joinpath("data/injection.json").read_bytes()
        if sha256(raw).hexdigest() != MODEL_SHA256:
            raise ModelIntegrityError("pyjev_v2 asset checksum mismatch")
        return LinearSupplement(json.loads(raw))
    except (ImportError, OSError, KeyError, TypeError, ValueError) as exc:
        raise ModelIntegrityError("Cannot load pyjev_v2 asset") from exc
