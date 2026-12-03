"""Verified broad-risk linear model, with standard-library inference only."""
from functools import lru_cache
from hashlib import sha256
from importlib.resources import files
import json

from pyjev.api import ModelIntegrityError
from pyjev_v2._model import (
    FEATURE_VERSION, MAX_FEATURES, LinearSupplement, features, supported,
    FORMAT as INJECTION_FORMAT,
)

FORMAT = "pyjev-v3-malicious-linear-1"
LABEL_TARGET = "source_malicious"


class RiskSupplement:
    """Use the exact V2 feature math without relabelling this model as injection."""

    def __init__(self, asset):
        if (not isinstance(asset, dict) or asset.get("format") != FORMAT
                or asset.get("feature_version") != FEATURE_VERSION
                or asset.get("score_semantics") != "uncalibrated_margin"
                or asset.get("label_target") != LABEL_TARGET):
            raise ValueError("unsupported malicious-risk format or target")
        # LinearSupplement validates all numbers, feature identifiers and size.
        # Its filtering operation is not used: the broad-risk head cannot clear
        # an injection alert or a pre-existing review decision.
        translated = {
            "format": INJECTION_FORMAT,
            "feature_version": FEATURE_VERSION,
            "score_semantics": "uncalibrated_margin",
            "threshold": asset["threshold"],
            "filter_threshold": asset["threshold"],
            "intercept": asset["intercept"],
            "features": asset["features"],
        }
        self._linear = LinearSupplement(translated)
        self.threshold = self._linear.threshold

    def score(self, text):
        return self._linear.score(text)


@lru_cache(maxsize=1)
def load_model():
    try:
        from ._asset import MODEL_SHA256
        raw = files("pyjev_v3").joinpath("data/malicious.json").read_bytes()
        if sha256(raw).hexdigest() != MODEL_SHA256:
            raise ModelIntegrityError("pyjev_v3 asset checksum mismatch")
        return RiskSupplement(json.loads(raw))
    except (ImportError, OSError, KeyError, TypeError, ValueError) as exc:
        raise ModelIntegrityError("Cannot load pyjev_v3 asset") from exc
