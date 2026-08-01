# Drop-in: PYTHONSTARTUP=agents/python/sitecustomize_vulnscan.py
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
if str(root) not in sys.path:
    sys.path.insert(0, str(root))
import vulnscan_iast  # noqa: F401 — auto-installs on import
