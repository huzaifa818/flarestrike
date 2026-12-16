"""Backward-compatible import shim. Use reporters.json_report."""
from .json_report import write_report

__all__ = ["write_report"]
