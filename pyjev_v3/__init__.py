"""V2 injection evidence with a separately labelled MPDD malicious-risk supplement."""
from ._engine import Auditor, Decision, audit

MODEL_ID = "pyjev_v3"
__all__ = ["Auditor", "Decision", "MODEL_ID", "audit"]
