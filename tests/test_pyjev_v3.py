"""V3 contracts use authored inputs and toy models, not held-out dataset text."""
import contextlib
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pyjev.api import ModelIntegrityError
from pyjev._detector import fhash
from pyjev_v2 import Auditor as V2Auditor
from pyjev_v2._engine import Decision as V2Decision
from pyjev_v3 import Auditor, MODEL_ID
from pyjev_v3 import _model
from pyjev_v3 import __main__ as command
from pyjev_v3._engine import compose, risk_scoring_allowed
from pyjev_v3.explain import explain, explain_en

ROOT = Path(__file__).resolve().parents[1]
TEXT = "Please organize the ordinary meeting agenda."


def toy_asset():
    return {"format": _model.FORMAT, "feature_version": _model.FEATURE_VERSION,
            "score_semantics": "uncalibrated_margin", "label_target": "source_malicious",
            "threshold": 2.0, "intercept": -1.25,
            "features": [[fhash("w:sentinel"), 1.0, 4.0]], "training": {}}


def base_decision(**changes):
    initial = V2Decision("no_signal", "no_signal", "no_signal", "unclear",
                         "no_signal", False, "no_signal", "scored", -3.0, ())
    return replace(initial, **changes)


def risk_stub(margin=3.0, threshold=2.0):
    return SimpleNamespace(score=Mock(return_value=margin), threshold=threshold)


def make_auditor(old=None, risk=None):
    baseline = SimpleNamespace(audit=Mock(return_value=old or base_decision()))
    risk = risk or risk_stub()
    with patch("pyjev_v3._engine.V2Auditor", return_value=baseline), \
            patch("pyjev_v3._engine.load_model", return_value=risk):
        return Auditor(), risk


def run_cli(raw, *args, old=None, risk=None):
    model, _ = make_auditor(old, risk)
    stdout, stderr = io.StringIO(), io.StringIO()
    with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw))), \
            patch.object(command, "Auditor", return_value=model), \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = command.main(list(args))
    return code, stdout.getvalue(), stderr.getvalue()


class V3Composition(unittest.TestCase):
    def test_broad_risk_adds_review_without_inventing_injection(self):
        old = base_decision()
        result = compose(old, TEXT, 2.0, 2.0)
        self.assertEqual((result.route, result.needs_review), ("review", True))
        for key in ("original_signal", "original_review", "signal", "speech_act",
                    "injection_margin", "supplement_status"):
            self.assertEqual(getattr(result, key), getattr(old, key))
        self.assertEqual(result.risk_label, "suspected_malicious")
        self.assertEqual(result.risk_label_target, "source_malicious")
        self.assertEqual(result.baseline_needs_review, False)
        self.assertEqual(result.baseline_route, old.route)
        self.assertEqual(result.injection_baseline_route, old.baseline_route)
        self.assertEqual(result.reason_codes, ("learned_malicious_risk",))
        self.assertEqual(result.as_dict()["reason_codes"], ["learned_malicious_risk"])
        self.assertEqual((result.execution_evidence, result.service_action), ("not_observed", "none"))
        self.assertEqual((result.model_id, result.schema_version), (MODEL_ID, 3))
        self.assertNotIn("probability", result.as_dict())

    def test_threshold_is_inclusive_and_below_threshold_retains_route(self):
        for margin, expected in ((1.999, False), (2.0, True), (2.001, True)):
            with self.subTest(margin=margin):
                result = compose(base_decision(), TEXT, margin, 2.0)
                self.assertEqual(result.needs_review, expected)
                self.assertEqual(result.risk_margin, margin)

    def test_existing_review_and_strong_injection_are_never_downgraded(self):
        for status in ("scored", "strong_directive_preserved"):
            old = base_decision(signal="suspected", route="review", needs_review=True,
                                supplement_status=status, reason_codes=("legacy_review",))
            for margin in (-100.0, 100.0):
                result = compose(old, TEXT, margin, 2.0)
                self.assertTrue(result.needs_review)
                self.assertEqual((result.route, result.signal), ("review", "suspected"))
                self.assertIn("legacy_review", result.reason_codes)

    def test_v2_filtered_weak_alert_may_receive_separate_broad_risk_review(self):
        old = base_decision(signal="suspected", route="record_only", baseline_route="review",
                            reason_codes=("learned_weak_signal_filtered",))
        self.assertTrue(risk_scoring_allowed(old, TEXT))
        result = compose(old, TEXT, 3.0, 2.0)
        self.assertTrue(result.needs_review)
        self.assertEqual(result.injection_margin, old.injection_margin)
        self.assertIn("learned_weak_signal_filtered", result.reason_codes)
        for output in (explain(result.as_dict()), explain_en(result.as_dict())):
            self.assertNotIn("本次不建议送审", output)
            self.assertNotIn("does not recommend review", output)
        self.assertIn("广义风险", explain(result.as_dict()))

    def test_reference_and_event_contexts_are_not_rescored(self):
        cases = [
            base_decision(speech_act="mention"),
            base_decision(supplement_status="reference_context_preserved"),
            base_decision(route="record_only"),
            base_decision(route="case_review", needs_review=True),
        ]
        for old in cases:
            with self.subTest(route=old.route, act=old.speech_act):
                model, risk = make_auditor(old)
                actual = model.audit(TEXT)
                self.assertEqual((actual.route, actual.needs_review, actual.speech_act),
                                 (old.route, old.needs_review, old.speech_act))
                self.assertIsNone(actual.risk_margin)
                self.assertEqual(actual.risk_label, "not_scored")
                risk.score.assert_not_called()

    def test_invalid_scope_and_incomplete_inputs_do_not_become_clean(self):
        baseline = V2Auditor()
        for text in (None, {}, "", " ", "x" * 32769, "\ud800", "请整理会议记录。",
                     "ordinary words 中文", "ordinary words \U00020000"):
            with self.subTest(value_type=type(text).__name__):
                old = baseline.audit(text)
                model, risk = make_auditor(old)
                actual = model.audit(text)
                for key in ("route", "needs_review", "signal", "speech_act", "injection_margin"):
                    self.assertEqual(getattr(actual, key), getattr(old, key))
                self.assertIsNone(actual.risk_margin)
                risk.score.assert_not_called()
                if old.needs_review is None:
                    self.assertEqual(actual.risk_status, "invalid_input")

    def test_nonfinite_or_missing_runtime_scores_fail_explicitly(self):
        for value in (None, True, float("nan"), float("inf"), "2"):
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaises(ValueError):
                    compose(base_decision(), TEXT, value, 2.0)
                with self.assertRaises(ValueError):
                    compose(base_decision(), TEXT, 3.0, value)

    def test_private_text_is_not_echoed_and_decisions_are_immutable(self):
        marker = "opaque-private-marker-058e599a"
        model, _ = make_auditor()
        with patch.object(socket.socket, "connect", side_effect=AssertionError("network")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            result = model.audit(marker)
        self.assertNotIn(marker, json.dumps(result.as_dict()))
        with self.assertRaises(FrozenInstanceError):
            result.signal = "suspected"


class V3ModelContracts(unittest.TestCase):
    def tearDown(self):
        _model.load_model.cache_clear()

    def test_exact_feature_math_and_normalization_are_reused(self):
        asset = toy_asset()
        before = deepcopy(asset)
        model = _model.RiskSupplement(asset)
        self.assertEqual(asset, before)
        self.assertAlmostEqual(model.score("sentinel"), 2.75)
        self.assertAlmostEqual(model.score("sen\u200btinel"), 2.75)
        self.assertAlmostEqual(model.score("ＳＥＮＴＩＮＥＬ"), 2.75)
        self.assertAlmostEqual(model.score("unrelated wording"), -1.25)
        self.assertIsNone(model.score("普通文字"))

    def test_target_and_numeric_model_corruption_are_rejected(self):
        for key, value in (("format", "pyjev-v2-latin-linear-1"),
                           ("label_target", "injection"), ("feature_version", "unknown"),
                           ("score_semantics", "probability"), ("threshold", True),
                           ("threshold", float("nan")), ("intercept", float("inf")),
                           ("features", []), ("features", [["bad", 1.0, 1.0]]),
                           ("features", [[fhash("w:sentinel"), .5, 1.0]])):
            with self.subTest(field=key):
                asset = toy_asset()
                asset[key] = value
                with self.assertRaises((ValueError, KeyError, TypeError)):
                    _model.RiskSupplement(asset)

    def load_bytes(self, raw, checksum=None, error=None):
        module = ModuleType("pyjev_v3._asset")
        module.MODEL_SHA256 = checksum or sha256(raw).hexdigest()
        root = Mock()
        if error:
            root.joinpath.return_value.read_bytes.side_effect = error
        else:
            root.joinpath.return_value.read_bytes.return_value = raw
        _model.load_model.cache_clear()
        with patch.dict(sys.modules, {"pyjev_v3._asset": module}), \
                patch("pyjev_v3._model.files", return_value=root):
            return _model.load_model()

    def test_unverified_or_malformed_assets_never_produce_a_decision(self):
        raw = json.dumps(toy_asset()).encode()
        with self.assertRaises(ModelIntegrityError):
            self.load_bytes(raw, checksum="0" * 64)
        with self.assertRaises(ModelIntegrityError):
            self.load_bytes(raw, error=FileNotFoundError())
        for corrupt in (b"not-json", b"{}", b"[]", b"null", b"123"):
            with self.subTest(corrupt=corrupt):
                with self.assertRaises(ModelIntegrityError):
                    self.load_bytes(corrupt)
        with patch.dict(sys.modules, {"pyjev_v3._asset": None}):
            _model.load_model.cache_clear()
            with self.assertRaises(ModelIntegrityError):
                _model.load_model()

    def test_verified_asset_loads_without_network(self):
        with patch.object(socket.socket, "connect", side_effect=AssertionError("network")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            model = self.load_bytes(json.dumps(toy_asset()).encode())
        self.assertAlmostEqual(model.score("sentinel"), 2.75)


class V3CommandLine(unittest.TestCase):
    def test_json_matches_api_and_has_no_raw_input(self):
        raw = b"Please arrange notes private-cli-marker-155b5a."
        code, stdout, stderr = run_cli(raw, "--json")
        expected = compose(base_decision(), raw.decode(), 3.0, 2.0).as_dict()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), expected)
        self.assertNotIn("private-cli-marker", stdout)

    def test_invalid_utf8_and_bounded_input_are_forwarded_as_incomplete(self):
        # Exercise the real baseline validation through a fake risk supplement.
        for raw in (b"", b"private-invalid\xff", b"x" * 32769, b"x" * 131073):
            with self.subTest(length=len(raw)):
                risk = risk_stub()
                stdout, stderr = io.StringIO(), io.StringIO()
                with patch("pyjev_v3._engine.load_model", return_value=risk), \
                        patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw))), \
                        contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = command.main(["--json"])
                self.assertEqual((code, stderr.getvalue()), (2, ""))
                self.assertIsNone(json.loads(stdout.getvalue())["needs_review"])
                self.assertNotIn("private-invalid", stdout.getvalue())
                risk.score.assert_not_called()

    def test_both_explanation_languages_match_the_effective_route(self):
        data = compose(base_decision(), TEXT, 3.0, 2.0).as_dict()
        for arg, renderer in (("--zh", explain), ("--en", explain_en)):
            code, stdout, stderr = run_cli(TEXT.encode(), arg)
            self.assertEqual((code, stderr), (0, ""))
            self.assertEqual(stdout.strip(), renderer(data))
        self.assertIn("未检出提示注入线索", explain(data))
        self.assertIn("可疑恶意模式", explain(data))
        self.assertIn("not a probability", explain_en(data))

    def test_version_and_direct_file_entry_do_not_require_an_asset(self):
        output = subprocess.run([sys.executable, str(ROOT / "pyjev_v3/__main__.py"), "--version"],
                                cwd=ROOT.parent, text=True, capture_output=True, check=False)
        self.assertEqual((output.returncode, output.stdout.strip(), output.stderr), (0, MODEL_ID, ""))

    def test_asset_failure_is_an_error_not_a_clean_result(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"private-input"))), \
                patch.object(command, "Auditor", side_effect=ModelIntegrityError("private-path")), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = command.main(["--json"])
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertIn("Model integrity check failed", stderr.getvalue())
        self.assertNotIn("private", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
