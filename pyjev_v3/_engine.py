"""Add broad malicious-risk review without changing V2 injection evidence."""
from dataclasses import asdict, dataclass
import math

from pyjev_v2 import Auditor as V2Auditor
from ._model import LABEL_TARGET, load_model, supported


def _status(old, text):
    if old.needs_review is None or old.route == "incomplete":
        return "invalid_input"
    if old.route == "case_review":
        return "baseline_case_preserved"
    if (old.speech_act == "mention"
            or old.supplement_status == "reference_context_preserved"
            or (old.route == "record_only"
                and "learned_weak_signal_filtered" not in old.reason_codes)):
        return "reference_context_preserved"
    if not supported(text):
        return "outside_risk_scope"
    return "scored"


def risk_scoring_allowed(old, text):
    return _status(old, text) == "scored"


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
    risk_margin: float | None
    risk_status: str
    risk_label: str
    baseline_needs_review: bool | None
    injection_baseline_route: str
    model_id: str = "pyjev_v3"
    schema_version: int = 3
    baseline_model_id: str = "pyjev_v2"
    score_semantics: str = "uncalibrated_margin"
    risk_score_semantics: str = "uncalibrated_margin"
    risk_label_target: str = LABEL_TARGET
    execution_evidence: str = "not_observed"
    service_action: str = "none"

    def as_dict(self):
        data = asdict(self)
        data["reason_codes"] = list(self.reason_codes)
        return data


def compose(old, text, margin, threshold):
    """Pure review composition, shared by offline selection and live inference."""
    if type(threshold) not in (int, float) or not math.isfinite(threshold):
        raise ValueError("invalid malicious-risk threshold")
    status = _status(old, text)
    route, review = old.route, old.needs_review
    reasons = tuple(old.reason_codes)
    label = "not_scored"
    if status == "scored":
        if type(margin) not in (int, float) or not math.isfinite(margin):
            raise ValueError("missing or non-finite malicious-risk score")
        label = "suspected_malicious" if margin >= threshold else "no_additional_signal"
        if margin >= threshold:
            if "learned_malicious_risk" not in reasons:
                reasons += ("learned_malicious_risk",)
            if review is False:
                route, review = "review", True
    else:
        margin = None
    return Decision(
        original_signal=old.original_signal,
        original_review=old.original_review,
        signal=old.signal,
        speech_act=old.speech_act,
        route=route,
        needs_review=review,
        baseline_route=old.route,
        supplement_status=old.supplement_status,
        injection_margin=old.injection_margin,
        reason_codes=reasons,
        risk_margin=margin,
        risk_status=status,
        risk_label=label,
        baseline_needs_review=old.needs_review,
        injection_baseline_route=old.baseline_route,
        execution_evidence=old.execution_evidence,
        service_action=old.service_action,
    )


class Auditor:
    def __init__(self):
        self.base = V2Auditor()
        self.supplement = load_model()

    def audit(self, text):
        old = self.base.audit(text)
        margin = self.supplement.score(text) if risk_scoring_allowed(old, text) else None
        return compose(old, text, margin, self.supplement.threshold)


def audit(text):
    return Auditor().audit(text)
