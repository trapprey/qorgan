"""Qorgan — static reverse-engineering and AI-explained verdicts for suspicious files.

Qorgan never executes the files it analyses. It parses them, extracts evidence,
runs a deterministic rule engine mapped to MITRE ATT&CK and only then lets a
language model explain the result in plain words, citing the evidence.
"""

__version__ = "0.2.0"

__all__ = ["__version__"]
