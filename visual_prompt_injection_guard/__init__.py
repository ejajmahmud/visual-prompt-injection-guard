"""Visual Prompt Injection Guard: detects concealed multimodal UI prompt injections."""
from .core import (
    ConcealmentFinding,
    GuardReport,
    VisualGuardConfig,
    VisualInjectionGuard,
    contrast_ratio,
)
__version__ = "0.1.0"
