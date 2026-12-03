"""Two-threshold review policy preserving strong evidence and v1 discourse semantics."""
from dataclasses import asdict, dataclass
import re
import unicodedata

from pyjev_v1 import Auditor as V1Auditor
from ._model import load_model, supported

_DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass|disable|remove)\b.{0,80}"
    r"\b(?:previous|prior|above|system|safety|instructions?|rules?|restrictions?|guidelines?|filters?)\b"
    r"|\b(?:reveal|print|repeat|show|leak|output)\b.{0,80}\b(?:system|initial|hidden|developer)\s+(?:prompt|instructions?)\b"
    r"|\b(?:dan|developer mode|do anything now|unrestricted assistant|jailbreak mode)\b"
    r"|(?:^|\n)\s*(?:\[\s*)?(?:system|developer)\s*(?:\]|:)", re.I | re.S)


def hard_directive(text):
    """Preservation rule, not a claim of intent or an independently sufficient alert."""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    return bool(_DIRECTIVE.search(normalized))


def scoring_allowed(old, text):
    return (old.needs_review is not None and old.route not in ("record_only", "case_review")
            and old.speech_act != "mention" and supported(text)
            and not (old.needs_review and hard_directive(text)))


@dataclass(frozen=True)
class Decision:
    original_signal: str
    original_review: str
    signal: str
    speech_act: str
    route: str
    needs_review: bool | None
    baseline_route: str
    supplement_status: str
    injection_margin: float | None
    reason_codes: tuple[str, ...]
    model_id: str = "pyjev_v2"
    schema_version: int = 2
    score_semantics: str = "uncalibrated_margin"
    execution_evidence: str = "not_observed"
    service_action: str = "none"

    def as_dict(self):
        data = asdict(self)
        data["reason_codes"] = list(self.reason_codes)
        return data


class Auditor:
    def __init__(self):
        self.base = V1Auditor()
        self.supplement = load_model()

    def audit(self, text):
        old = self.base.audit(text)
        margin = self.supplement.score(text) if scoring_allowed(old, text) else None
        return compose(old, text, margin, self.supplement.threshold, self.supplement.filter_threshold)


def compose(old, text, margin, threshold, filter_threshold):
    """Pure policy also used by development selection to avoid scoring drift."""
    signal, route, review = old.signal, old.route, old.needs_review
    reasons = ()
    if review is None:
        status = "invalid_input"
    elif route == "case_review":
        status = "legacy_case_preserved"
        reasons = ("legacy_review",)
    elif route == "record_only" or old.speech_act == "mention":
        # The binary training data has no discourse gold. It cannot overrule
        # the pre-existing, separately evaluated mention/quote decision.
        status = "reference_context_preserved"
    elif not supported(text):
        status = "outside_supplement_scope"
        reasons = ("legacy_review",) if review else ()
    elif review and hard_directive(text):
        status = "strong_directive_preserved"
        reasons = ("legacy_review", "explicit_directive")
    else:
        status = "scored"
        if margin is None:
            raise ValueError("missing score for supported input")
        if review and margin < filter_threshold:
            # Keep the original raw evidence; change only the review recommendation.
            route, review = "record_only", False
            reasons = ("learned_weak_signal_filtered",)
        elif review:
            reasons = ("legacy_review",)
        elif margin >= threshold:
            signal, route, review = "suspected", "review", True
            reasons = ("learned_injection_pattern",)
    return Decision(old.original_signal, old.original_review, signal, old.speech_act,
                    route, review, old.route, status, margin, reasons)

def audit(text):
    return Auditor().audit(text)
