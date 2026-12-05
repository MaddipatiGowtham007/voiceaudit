"""Detector plug-ins. Importing this package registers all built-in kinds."""

from . import mock_model, rules  # noqa: F401  (registration side effect)
from .base import REGISTRY, Detector, DetectorResult, PolicyError, build_detector

__all__ = ["REGISTRY", "Detector", "DetectorResult", "PolicyError", "build_detector"]
