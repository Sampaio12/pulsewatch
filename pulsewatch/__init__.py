"""PulseWatch — uptime & latency monitoring for APIs and websites, stdlib only."""

__version__ = "1.0.0"
__author__ = "Marcelo Sampaio"

from .models import CheckResult, Incident, Target

__all__ = ["CheckResult", "Incident", "Target", "__version__"]
