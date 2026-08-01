"""VulnScan Python IAST agent (Wave 35).

Install path: PYTHONPATH=agents/python python -c "import vulnscan_iast; vulnscan_iast.install()"

Or: export PYTHONSTARTUP=agents/python/sitecustomize_vulnscan.py

Hooks subprocess, sqlite3, and urllib for honest sink heuristics (not full taint).
"""

from .agent import install, report, flush, cfg

__all__ = ["install", "report", "flush", "cfg"]
