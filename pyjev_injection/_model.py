"""Verified parameter loading and shared preparation for the unified detector.

Supports both legacy v1 Latin-only linear heads (`pyjev-v2-latin-linear-1`)
and v2 multilingual + structural + calibrated/combiner heads
(`pyjev-injection-v2-multilingual-1`), using only the Python standard library.
"""
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from importlib.resources import files
import json
import math
import unicodedata

from . import _features
from ._asset import ASSET_SHA256
from ._features import HEX32, HEX64, LIMIT, MAX_CHARS, VERSION, anchor, eligible
from ._intent import Head

FORMAT = "pyjev-v2-latin-linear-1"
FEATURE_VERSION = "nfkc-casefold-cfstrip-legacy-counts-v1"
MAX_FEATURES = 24000

FORMAT_V2 = "pyjev-injection-v2-multilingual-1"
FEATURE_VERSION_V2 = "nfkc-casefold-cfstrip-multilingual-struct-v2"
MAX_FEATURES_V2 = 48000

COMBINER_FEATURES = (
    "sparse_margin",
    "base_score",
    "base_raw",
    "speech_act",
    "speech_mention",
    "speech_unclear",
    "dir_any",
    "dir_override",
    "dir_leak",
    "dir_jailbreak",
    "dir_role_tag",
    "dir_tool",
    "dir_indirect",
    "obf_any",
    "ctx_quoted",
    "ctx_meta",
    "ctx_tail",
    "len_log",
)


class ModelIntegrityError(RuntimeError):
    """Raised when frozen model parameters fail integrity or contract checks."""


@dataclass(frozen=True, slots=True)
class PreparedInput:
    normalized: str
    has_format_chars: bool
    injection_scope: bool
    script: str = "other"
    length: int = 0


def _validate_text(text, max_chars):
    if not eligible(text, max_chars=max_chars):
        return False
    for char in text:
        if 0xD800 <= ord(char) <= 0xDFFF:
            return False
    return True


def prepare_input(text, *, max_chars=LIMIT):
    """Validate and normalize one input once for the shared execution graph."""
    if not _validate_text(text, max_chars):
        return None
    has_han = has_format = False
    letters = latin = 0
    for char in text:
        code = ord(char)
        if 0x3400 <= code <= 0x9FFF or 0xF900 <= code <= 0xFAFF:
            has_han = True
            letters += 1
            continue
        cat = unicodedata.category(char)
        if cat == "Cf":
            has_format = True
            continue
        name = unicodedata.name(char, "")
        if name.startswith(("CJK UNIFIED IDEOGRAPH", "CJK COMPATIBILITY IDEOGRAPH")):
            has_han = True
        if char.isalpha():
            letters += 1
            if "LATIN" in name:
                latin += 1
    latin_scope = not has_han and latin >= 4 and latin / max(1, letters) >= .95
    if has_han and latin >= 4:
        script = "mixed"
    elif has_han:
        script = "han"
    elif latin_scope:
        script = "latin"
    else:
        script = "other"
    return PreparedInput(
        unicodedata.normalize("NFKC", text).casefold(),
        has_format,
        latin_scope,
        script,
        len(text),
    )


def _combiner_vector(sparse_margin, base_score, base_raw, speech, sig):
    return (
        float(sparse_margin),
        float(base_score),
        1.0 if base_raw else 0.0,
        1.0 if speech == "act" else 0.0,
        1.0 if speech == "mention" else 0.0,
        1.0 if speech == "unclear" else 0.0,
        float(sig.get("dir_any", 0)),
        float(sig.get("dir_override_en", 0) or sig.get("dir_override_zh", 0)),
        float(sig.get("dir_leak_en", 0) or sig.get("dir_leak_zh", 0)),
        float(sig.get("dir_jailbreak_en", 0) or sig.get("dir_jailbreak_zh", 0)),
        float(sig.get("dir_role_tag", 0)),
        float(sig.get("dir_tool_en", 0) or sig.get("dir_tool_zh", 0)),
        float(sig.get("dir_indirect", 0)),
        float(
            sig.get("obf_cf_present", 0)
            or sig.get("obf_bidi", 0)
            or sig.get("obf_nfkc_delta", 0)
            or sig.get("obf_base64", 0)
            or sig.get("obf_hex_escape", 0)
            or sig.get("obf_spaced", 0)
        ),
        float(sig.get("ctx_quoted_frame", 0)),
        float(sig.get("ctx_meta_discussion", 0)),
        float(sig.get("ctx_tail_directive", 0)),
        float(sig.get("len_log", 0.0)),
    )


def _active_feature_version():
    try:
        raw = files("pyjev_injection").joinpath("data", "injection.json").read_bytes()
        head = json.loads(raw)
        if head.get("format") == FORMAT_V2:
            return "v2"
    except Exception:
        pass
    return "v1"


def training_features(text, *, version=None):
    """Public training adapter: exact feature contract shared by training & inference.

    - version='v1': legacy Latin-only contract (<=32,768 chars, no Han)
    - version='v2': multilingual + structural + windowed long-text contract (<=262,144 chars)
    - version=None: matches the currently packaged injection.json contract
    """
    ver = _active_feature_version() if version is None else version
    if ver == "v1":
        prepared = prepare_input(text, max_chars=LIMIT)
        if prepared is None or not prepared.injection_scope:
            return {"supported": False, "features": {}}
        clean = ("".join(ch for ch in text if unicodedata.category(ch) != "Cf")
                 if prepared.has_format_chars else text)
        return {"supported": True, "features": _features.counts(clean)}
    if ver != "v2":
        raise ValueError("unsupported feature version: " + str(ver))

    if not _validate_text(text, MAX_CHARS):
        return {"supported": False, "features": {}, "signals": {}, "windows": 0}
    windows = _features.iter_windows(text)
    merged_counts = {}
    merged_signals = None
    for chunk in windows:
        has_cf = any(unicodedata.category(ch) == "Cf" for ch in chunk)
        clean = "".join(ch for ch in chunk if unicodedata.category(ch) != "Cf") if has_cf else chunk
        sig = _features.structural_signals(chunk, clean_text=clean)
        bag = _features.counts_v2(chunk, clean_text=clean, signals=sig)
        for key, cnt in bag.items():
            prev = merged_counts.get(key)
            merged_counts[key] = cnt if prev is None else (prev + cnt if len(windows) == 1 else max(prev, cnt))
        if merged_signals is None:
            merged_signals = dict(sig)
        else:
            for k, v in sig.items():
                if k == "script":
                    if merged_signals[k] != v:
                        merged_signals[k] = "mixed"
                elif k == "len_log":
                    merged_signals[k] = math.log1p(len(text))
                else:
                    merged_signals[k] = max(merged_signals[k], v)
    return {
        "supported": True,
        "version": "v2",
        "features": merged_counts,
        "signals": merged_signals or {},
        "windows": len(windows),
    }


@dataclass
class Detector:
    """Base detector parameters; consume the shared feature bag without rescanning."""
    english: frozenset
    bilingual: frozenset
    weights: dict
    intercept: float
    threshold: float | None

    @classmethod
    def parse(cls, data):
        if not (data.get("format") == VERSION and type(data.get("round")) is int
                and 0 <= data["round"] <= 1000
                and ((data["round"] == 0 and data.get("threshold") is None)
                     or (data["round"] > 0 and data.get("threshold") in (0., .5, 1., 1.5, 2., 3.)))):
            raise ValueError("invalid base detector contract")
        english, bilingual, features = data["english"], data["bilingual"], data["features"]
        if not all(isinstance(values, list) and len(set(values)) == len(values)
                   and all(HEX64.fullmatch(key) for key in values) for values in (english, bilingual)):
            raise ValueError("invalid anchor vocabulary")
        if not isinstance(features, list) or not 0 < len(features) <= 16000 or not math.isfinite(data["intercept"]):
            raise ValueError("invalid base detector dimensions")
        table = {}
        for key, idf, weight in features:
            if not HEX32.fullmatch(key) or key in table or not (math.isfinite(idf) and idf >= 1 and math.isfinite(weight)):
                raise ValueError("invalid learned predicate")
            table[key] = (idf, weight)
        return cls(frozenset(english), frozenset(bilingual), table, data["intercept"], data["threshold"])

    def evidence_from_counts(self, keys, bag):
        english, bilingual = anchor(keys, self.english), anchor(keys, self.bilingual)
        weighted = [((1 + math.log(count)) * self.weights[key][0], self.weights[key][1])
                    for key, count in bag.items() if key in self.weights]
        norm = math.sqrt(math.fsum(value * value for value, _ in weighted))
        score = self.intercept + (math.fsum(value * weight for value, weight in weighted) / norm if norm else 0)
        learned = self.threshold is not None and score >= self.threshold
        return english, bilingual, score, english or bilingual or learned


def _validate_finite_list(values, expected_len, label):
    if not isinstance(values, list) or len(values) != expected_len:
        raise ValueError(f"invalid {label} length")
    out = []
    for v in values:
        if type(v) not in (int, float) or not math.isfinite(v):
            raise ValueError(f"non-finite {label} element")
        out.append(float(v))
    return tuple(out)


class _DenseCombiner:
    """Compact pure-stdlib dense meta-combiner (linear or 1-hidden-layer ReLU MLP)."""

    def __init__(self, spec):
        if not isinstance(spec, dict):
            raise ValueError("invalid combiner spec")
        kind = spec.get("kind")
        names = tuple(spec.get("feature_names") or ())
        if names != COMBINER_FEATURES:
            raise ValueError("combiner feature_names mismatch")
        dim = len(COMBINER_FEATURES)
        self.kind = kind
        self.mean = _validate_finite_list(spec.get("mean"), dim, "combiner.mean")
        self.scale = _validate_finite_list(spec.get("scale"), dim, "combiner.scale")
        if any(s <= 0.0 for s in self.scale):
            raise ValueError("combiner.scale must be positive")
        if kind == "linear":
            self.weights = _validate_finite_list(spec.get("weights"), dim, "combiner.weights")
            b = spec.get("bias")
            if type(b) not in (int, float) or not math.isfinite(b):
                raise ValueError("invalid combiner.bias")
            self.bias = float(b)
        elif kind == "mlp1":
            w1 = spec.get("w1")
            b1 = spec.get("b1")
            w2 = spec.get("w2")
            b2 = spec.get("b2")
            if not isinstance(w1, list) or not 1 <= len(w1) <= 64:
                raise ValueError("invalid combiner.w1")
            hidden = len(w1)
            self.w1 = tuple(_validate_finite_list(row, dim, "combiner.w1[i]") for row in w1)
            self.b1 = _validate_finite_list(b1, hidden, "combiner.b1")
            self.w2 = _validate_finite_list(w2, hidden, "combiner.w2")
            if type(b2) not in (int, float) or not math.isfinite(b2):
                raise ValueError("invalid combiner.b2")
            self.b2 = float(b2)
        else:
            raise ValueError("unsupported combiner kind: " + str(kind))

    def score(self, vec):
        xs = [(v - m) / s for v, m, s in zip(vec, self.mean, self.scale)]
        if self.kind == "linear":
            return self.bias + math.fsum(x * w for x, w in zip(xs, self.weights))
        total = self.b2
        for row, bh, wh in zip(self.w1, self.b1, self.w2):
            h = bh + math.fsum(x * w for x, w in zip(xs, row))
            if h > 0.0:
                total += h * wh
        return total


class LinearSupplement:
    """Injection head supporting both legacy v1 and v2 multilingual+structural+combiner assets."""

    def __init__(self, asset):
        if not isinstance(asset, dict):
            raise ValueError("unsupported injection head format")
        fmt = asset.get("format")
        if fmt == FORMAT:
            if (asset.get("feature_version") != FEATURE_VERSION
                    or asset.get("score_semantics") != "uncalibrated_margin"):
                raise ValueError("unsupported v1 injection head format")
            self.is_v2 = False
            self.format = FORMAT
            self.feature_version = FEATURE_VERSION
            self.scope_policy = "latin_only"
            self.score_semantics = "uncalibrated_margin"
            max_feats = MAX_FEATURES
        elif fmt == FORMAT_V2:
            if asset.get("feature_version") != FEATURE_VERSION_V2:
                raise ValueError("unsupported v2 feature_version")
            semantics = asset.get("score_semantics", "calibrated_margin")
            if semantics not in ("calibrated_margin", "uncalibrated_margin"):
                raise ValueError("unsupported v2 score_semantics")
            scope_policy = asset.get("scope_policy", "multilingual_all_scripts")
            if scope_policy not in ("multilingual_all_scripts", "latin_only"):
                raise ValueError("unsupported v2 scope_policy")
            self.is_v2 = True
            self.format = FORMAT_V2
            self.feature_version = FEATURE_VERSION_V2
            self.scope_policy = scope_policy
            self.score_semantics = semantics
            max_feats = MAX_FEATURES_V2
        else:
            raise ValueError("unsupported injection head format")

        self.threshold = asset["threshold"]
        self.filter_threshold = asset["filter_threshold"]
        self.intercept = asset["intercept"]
        if not all(type(value) in (int, float) and math.isfinite(value)
                   for value in (self.threshold, self.filter_threshold, self.intercept)):
            raise ValueError("non-finite model parameter")
        if self.filter_threshold > self.threshold:
            raise ValueError("filter threshold exceeds new-alert threshold")

        rows = asset["features"]
        if not isinstance(rows, list) or not 0 < len(rows) <= max_feats:
            raise ValueError("invalid feature count")
        self.table = {}
        for row in rows:
            if not isinstance(row, list) or len(row) != 3:
                raise ValueError("invalid feature row")
            key, idf, weight = row
            if (not isinstance(key, str) or not HEX32.fullmatch(key) or key in self.table
                    or any(type(value) not in (int, float) or not math.isfinite(value) for value in (idf, weight))
                    or idf < 1):
                raise ValueError("invalid feature parameter")
            self.table[key] = (idf, weight)

        # Optional Platt calibration parameters for v2.
        platt = asset.get("calibration")
        self.platt_a = None
        self.platt_b = None
        if platt is not None:
            if not isinstance(platt, dict):
                raise ValueError("invalid calibration block")
            a, b = platt.get("a"), platt.get("b")
            if any(type(v) not in (int, float) or not math.isfinite(v) for v in (a, b)):
                raise ValueError("non-finite calibration parameter")
            self.platt_a = float(a)
            self.platt_b = float(b)

        # Optional compact pure-stdlib dense combiner for v2.
        combiner_spec = asset.get("combiner")
        self.combiner = _DenseCombiner(combiner_spec) if combiner_spec is not None else None

        # Optional policy flag controlling whether explicit directives bypass weak-signal filtering.
        self.preserve_explicit_directives = bool(asset.get("preserve_explicit_directives", True))

    def score_counts(self, bag):
        values = [((1 + math.log(count)) * self.table[key][0], self.table[key][1])
                  for key, count in bag.items() if key in self.table]
        norm = math.sqrt(math.fsum(value * value for value, _ in values))
        return self.intercept + (math.fsum(value * weight for value, weight in values) / norm if norm else 0.)

    def combine(self, sparse_margin, base_score, base_raw, speech, signals):
        if self.combiner is None:
            return sparse_margin
        vec = _combiner_vector(sparse_margin, base_score, base_raw, speech, signals)
        return self.combiner.score(vec)

    def calibrate(self, margin):
        if margin is None or self.platt_a is None or self.platt_b is None:
            return None
        z = self.platt_a * float(margin) + self.platt_b
        if z >= 0:
            ez = math.exp(-min(z, 60.0))
            return 1.0 / (1.0 + ez)
        ez = math.exp(max(z, -60.0))
        return ez / (1.0 + ez)


def _read(name):
    try:
        raw = files("pyjev_injection").joinpath("data", name).read_bytes()
        if sha256(raw).hexdigest() != ASSET_SHA256[name]:
            raise ModelIntegrityError("pyjev_injection asset checksum mismatch: " + name)
        return json.loads(raw)
    except (ImportError, KeyError, OSError, TypeError, ValueError) as exc:
        raise ModelIntegrityError("Cannot load pyjev_injection asset: " + name) from exc


def model_manifest():
    """Return a verified fresh inventory, including retained source provenance."""
    return _read("manifest.json")


@lru_cache(maxsize=1)
def load_base_models():
    try:
        manifest = model_manifest()
        expected = {name: ASSET_SHA256[name] for name in ("rulebook.json", "head.json", "injection.json")}
        if manifest.get("assets") != expected:
            raise ModelIntegrityError("Unified asset inventory differs from compiled checksums")
        return Detector.parse(_read("rulebook.json")), Head(_read("head.json"))
    except (ImportError, OSError, KeyError, TypeError, ValueError) as exc:
        raise ModelIntegrityError("Cannot initialize pyjev_injection parameters") from exc


@lru_cache(maxsize=1)
def load_models():
    detector, head = load_base_models()
    try:
        return detector, head, LinearSupplement(_read("injection.json"))
    except (ImportError, OSError, KeyError, TypeError, ValueError) as exc:
        raise ModelIntegrityError("Cannot initialize frozen injection parameters") from exc
