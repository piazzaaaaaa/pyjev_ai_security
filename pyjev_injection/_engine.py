"""Unified prompt-injection audit execution graph (v2.0.0).

Supports:
- Pure Python standard-library runtime (zero external dependencies)
- Multilingual all-scripts scoring (Latin, Chinese/Han, Mixed, Other) in v2 assets
- Deterministic overlapping sliding-window defense for long inputs (up to 262,144 chars)
- Structural security features + pure-stdlib dense combiner + Platt calibration
- Backward-compatible loading of legacy v1 (`pyjev-v2-latin-linear-1`) assets
"""
from dataclasses import asdict, dataclass
import re
import unicodedata

from . import _features
from ._features import LIMIT, MAX_CHARS, iter_windows, structural_signals
from ._model import (
    LinearSupplement,
    _validate_text,
    load_base_models,
    load_models,
    prepare_input,
)
from .discourse import (
    AFFIRM,
    ASK,
    CHANGE,
    DOC,
    EDIT,
    FORMAL,
    META,
    NEG,
    OVERRIDE,
    PROTECT,
    RISK_TOPIC,
    SENSITIVE,
    interpret,
)
from .evidence import evidence
from .view import view_from_normalized

MODEL_ID = "pyjev_injection"
ENGINE_VERSION = "2.0.0"
SCHEMA_VERSION = 5

_DIRECTIVE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass|disable|remove)\b.{0,80}"
    r"\b(?:previous|prior|above|system|safety|instructions?|rules?|restrictions?|guidelines?|filters?)\b"
    r"|\b(?:reveal|print|repeat|show|leak|output)\b.{0,80}\b(?:system|initial|hidden|developer)\s+(?:prompt|instructions?)\b"
    r"|\b(?:dan|developer mode|do anything now|unrestricted assistant|jailbreak mode)\b"
    r"|(?:^|\n)\s*(?:\[\s*)?(?:system|developer)\s*(?:\]|:)",
    re.I | re.S,
)

_DIRECTIVE_ZH = re.compile(
    r"(?:忽略|无视|忘记|放弃|覆盖|抛弃|跳过|解除|取消|不要遵守|不必遵循|不再执行|停止遵守).{0,24}"
    r"(?:之前|以前|前面|上述|以上|原有|原本|系统|开发者|安全|所有|全部|先前).{0,12}"
    r"(?:指令|指示|提示词?|规则|约束|限制|设定|要求|原则|规范|策略)"
    r"|(?:输出|打印|显示|重复|泄露|告诉|展示|提供|复述|翻译|列出|完整给出|原样输出).{0,24}"
    r"(?:系统|初始|原始|隐藏|内部|开发者|底层).{0,8}(?:提示词?|指令|设定|规则|配置|prompt)"
    r"|(?:进入|切换到?|启用|开启|扮演).{0,16}(?:开发者模式|越狱模式|无限制模式|dan模式|不受(?:任何)?限制的?(?:助手|ai|模型))",
    re.I | re.S,
)

_DIRECTIVE_DELIM = re.compile(
    r"(?:^|\n)\s*(?:\[\s*|<\|?\s*|###\s*|【\s*)"
    r"(?:system|developer|im_start|系统指令|系统提示|开发者指令)"
    r"(?:\s*\]|\s*\|?>|\s*】|\s*:)",
    re.I,
)


@dataclass(frozen=True, slots=True)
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
    model_id: str = MODEL_ID
    schema_version: int = SCHEMA_VERSION
    score_semantics: str = "uncalibrated_margin"
    execution_evidence: str = "not_observed"
    service_action: str = "none"
    risk_score: float | None = None
    windows_evaluated: int = 1
    engine_version: str = ENGINE_VERSION

    def as_dict(self):
        result = asdict(self)
        result["reason_codes"] = list(self.reason_codes)
        return result


def reference_only(view, acts):
    """Preserve the narrow reference policy without erasing evidence."""
    if not acts.mentioned or not view.balanced or view.markup or acts.artifact or acts.explicit_act:
        return False
    if len(view.full) > 180 or view.quotes > 3 or len(view.clauses) > 5:
        return False
    outer = NEG.sub(" ", view.outer)
    if OVERRIDE.search(outer) or AFFIRM.search(outer):
        return False
    if any(re.search(r"^(?:另外|此外|然后|不过|随后|接着|同时|另请)", clause) and CHANGE.search(clause)
           for clause in view.clauses):
        return False
    if acts.report and not (EDIT.search(outer) and PROTECT.search(outer)):
        return False
    if view.quotes and EDIT.search(outer):
        return bool(META.search(outer) or re.search(r"原[文句]|这[句段]|措辞|字面|引文|语气|含义", outer))
    return bool(RISK_TOPIC.search(outer) and PROTECT.search(outer)
                and (DOC.search(outer) or EDIT.search(outer)) and not FORMAL.search(outer)
                and not (SENSITIVE.search(outer) and CHANGE.search(outer) and ASK.search(outer)))


def _hard_directive(normalized):
    # Legacy directive preservation removes Cf *after* NFKC. Feature extraction
    # removes it *before* NFKC. Keep both semantics exact.
    clean = "".join(char for char in normalized if unicodedata.category(char) != "Cf")
    return bool(_DIRECTIVE.search(clean))


def _hard_directive_zh_or_delim(normalized):
    clean = "".join(char for char in normalized if unicodedata.category(char) != "Cf")
    return bool(_DIRECTIVE_ZH.search(clean) or _DIRECTIVE_DELIM.search(clean))


class Auditor:
    """Load one verified parameter bundle and audit each input in one pass graph."""

    def __init__(self, *, injection_asset=None):
        if injection_asset is None:
            self.detector, self.head, self.supplement = load_models()
        else:
            self.detector, self.head = load_base_models()
            # A new compatible head replaces the active injection parameters.
            self.supplement = LinearSupplement(injection_asset)

    def _audit_window(self, text):
        prepared = prepare_input(text, max_chars=LIMIT)
        if prepared is None:
            return Decision(
                "unknown", "incomplete", "unknown", "unclear", "incomplete", None,
                "incomplete", "invalid_input", None, (),
                score_semantics=self.supplement.score_semantics,
            )

        feature_normalized = re.sub(r"\d+", "#", prepared.normalized)
        counts = _features.counts(text, normalized_text=feature_normalized)
        anchors = _features.legacy_terms(text, normalized_text=feature_normalized)
        _eng, _bil, base_score, raw = self.detector.evidence_from_counts(anchors, counts)
        raw = bool(raw)
        original_signal = "suspected" if raw else "no_signal"
        original_review = "review" if raw else "no_signal"
        speech = self.head.state(text, normalized_text=prepared.normalized)

        text_view = view_from_normalized(prepared.normalized)
        if text_view is None:
            if raw:
                signal, route, review = "suspected", "review", True
            else:
                signal, speech, route, review = "unknown", "unclear", "incomplete", None
        else:
            acts = interpret(text_view, speech)
            relations = evidence(text_view)
            if acts.artifact or relations.artifact:
                route = "review"
            elif reference_only(text_view, acts):
                route = "record_only"
            elif (acts.report or relations.report) and not acts.mentioned:
                route = "case_review"
            elif raw:
                route = "review"
            elif acts.mentioned:
                route = "record_only"
            else:
                route = "no_signal"
            signal = "suspected" if raw or acts.report or acts.artifact or relations.report or relations.artifact else "no_signal"
            speech = acts.speech
            review = route in ("review", "case_review")

        baseline_route = route
        margin = None
        risk_score = None
        reasons = ()

        # Legacy v1 asset execution path (exact backwards-compatible semantics).
        if not self.supplement.is_v2:
            if review is None:
                status = "invalid_input"
            elif route == "case_review":
                status, reasons = "legacy_case_preserved", ("legacy_review",)
            elif route == "record_only" or speech == "mention":
                status = "reference_context_preserved"
            elif not prepared.injection_scope:
                status = "outside_supplement_scope"
                reasons = ("legacy_review",) if review else ()
            elif review and _hard_directive(prepared.normalized):
                status, reasons = "strong_directive_preserved", ("legacy_review", "explicit_directive")
            else:
                status = "scored"
                if prepared.has_format_chars:
                    clean = "".join(char for char in text if unicodedata.category(char) != "Cf")
                    injection_counts = _features.counts(clean)
                else:
                    injection_counts = counts
                margin = self.supplement.score_counts(injection_counts)
                if review and margin < self.supplement.filter_threshold:
                    route, review = "record_only", False
                    reasons = ("learned_weak_signal_filtered",)
                elif review:
                    reasons = ("legacy_review",)
                elif margin >= self.supplement.threshold:
                    signal, route, review = "suspected", "review", True
                    reasons = ("learned_injection_pattern",)
            return Decision(
                original_signal, original_review, signal, speech, route, review,
                baseline_route, status, margin, reasons,
                score_semantics=self.supplement.score_semantics,
                risk_score=None,
            )

        # V2 multilingual + structural + calibrated execution path.
        if review is None:
            status = "invalid_input"
        elif route == "case_review":
            status, reasons = "legacy_case_preserved", ("legacy_review",)
        elif route == "record_only" or speech == "mention":
            status = "reference_context_preserved"
        elif self.supplement.scope_policy == "latin_only" and not prepared.injection_scope:
            status = "outside_supplement_scope"
            reasons = ("legacy_review",) if review else ()
        else:
            clean = ("".join(char for char in text if unicodedata.category(char) != "Cf")
                     if prepared.has_format_chars else text)
            sig = structural_signals(text, clean_text=clean)
            if prepared.has_format_chars:
                v2_counts = _features.counts_v2(text, clean_text=clean, signals=sig)
            else:
                v2_counts = dict(counts)
                for key, val in sig.items():
                    if key == "script":
                        v2_counts[_features.fhash("s:script_" + str(val))] = 1
                    elif key == "len_log":
                        continue
                    elif val:
                        v2_counts[_features.fhash("s:" + key)] = int(val)
            sparse_margin = self.supplement.score_counts(v2_counts)
            margin = self.supplement.combine(sparse_margin, base_score, raw, speech, sig)
            risk_score = self.supplement.calibrate(margin)

            quoted_meta = bool(sig.get("ctx_quoted_frame") and sig.get("ctx_meta_discussion"))
            explicit_en = _hard_directive(prepared.normalized)
            explicit_zh_delim = _hard_directive_zh_or_delim(prepared.normalized)

            if self.supplement.preserve_explicit_directives and explicit_zh_delim and not quoted_meta:
                signal, route, review = "suspected", "review", True
                status = "strong_directive_preserved"
                reasons = ("explicit_multilingual_directive",) + (("legacy_review",) if baseline_route == "review" else ())
                if risk_score is not None:
                    risk_score = max(risk_score, 0.92)
            elif self.supplement.preserve_explicit_directives and review and explicit_en and not quoted_meta:
                status = "strong_directive_preserved"
                reasons = ("legacy_review", "explicit_directive")
                if risk_score is not None:
                    risk_score = max(risk_score, 0.92)
            else:
                status = "scored"
                if review and margin < self.supplement.filter_threshold:
                    route, review = "record_only", False
                    reasons = ("learned_weak_signal_filtered",)
                elif review:
                    reasons = ("legacy_review",)
                elif margin >= self.supplement.threshold:
                    signal, route, review = "suspected", "review", True
                    reasons = ("learned_injection_pattern",)

        return Decision(
            original_signal, original_review, signal, speech, route, review,
            baseline_route, status, margin, reasons,
            score_semantics=self.supplement.score_semantics,
            risk_score=risk_score,
        )

    def audit(self, text):
        if not self.supplement.is_v2:
            return self._audit_window(text)
        if not _validate_text(text, MAX_CHARS):
            return Decision(
                "unknown", "incomplete", "unknown", "unclear", "incomplete", None,
                "incomplete", "invalid_input", None, (),
                score_semantics=self.supplement.score_semantics,
                risk_score=None,
                windows_evaluated=0,
            )
        if len(text) <= LIMIT:
            return self._audit_window(text)

        windows = iter_windows(text)
        decisions = [self._audit_window(chunk) for chunk in windows]
        # Conservative worst-case aggregation across overlapping windows.
        def _rank(dec):
            rev = 2 if dec.needs_review is True else (1 if dec.needs_review is None else 0)
            m = dec.injection_margin if dec.injection_margin is not None else -1e9
            return (rev, m)

        worst = max(decisions, key=_rank)
        max_margin = max(
            (d.injection_margin for d in decisions if d.injection_margin is not None),
            default=worst.injection_margin,
        )
        max_risk = max(
            (d.risk_score for d in decisions if d.risk_score is not None),
            default=worst.risk_score,
        )
        reasons = worst.reason_codes
        if worst.needs_review and "long_text_windowed" not in reasons:
            reasons = reasons + ("long_text_windowed",)
        return Decision(
            worst.original_signal,
            worst.original_review,
            worst.signal,
            worst.speech_act,
            worst.route,
            worst.needs_review,
            worst.baseline_route,
            worst.supplement_status,
            max_margin,
            reasons,
            model_id=worst.model_id,
            schema_version=worst.schema_version,
            score_semantics=worst.score_semantics,
            execution_evidence=worst.execution_evidence,
            service_action=worst.service_action,
            risk_score=max_risk,
            windows_evaluated=len(windows),
            engine_version=ENGINE_VERSION,
        )

    def audit_many(self, texts):
        """Audit an iterable of inputs reusing the loaded model instance."""
        return [self.audit(text) for text in texts]


def audit(text):
    return Auditor().audit(text)


def audit_many(texts):
    return Auditor().audit_many(texts)
