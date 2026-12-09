"""Standard-library unified prompt-injection runtime (v2.0.0)."""
from ._engine import Auditor, Decision, ENGINE_VERSION, MODEL_ID, SCHEMA_VERSION, audit, audit_many
from ._features import LIMIT, MAX_CHARS, WINDOW_LIMIT
from ._model import (
    COMBINER_FEATURES,
    FEATURE_VERSION,
    FEATURE_VERSION_V2,
    FORMAT,
    FORMAT_V2,
    ModelIntegrityError,
    model_manifest,
    training_features,
)

__all__ = [
    "Auditor",
    "Decision",
    "ENGINE_VERSION",
    "MODEL_ID",
    "SCHEMA_VERSION",
    "LIMIT",
    "WINDOW_LIMIT",
    "MAX_CHARS",
    "FORMAT",
    "FORMAT_V2",
    "FEATURE_VERSION",
    "FEATURE_VERSION_V2",
    "COMBINER_FEATURES",
    "ModelIntegrityError",
    "audit",
    "audit_many",
    "model_manifest",
    "training_features",
]
