"""AI layer: explains a finished report and answers questions about it.

The model sees only the structured report, must cite evidence ids, and cannot
change the verdict. Without an API key the offline explainer answers from the
same report deterministically.
"""

from qorgan.ai.assistant import answer, explain

__all__ = ["answer", "explain"]
