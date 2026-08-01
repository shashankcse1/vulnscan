from __future__ import annotations

import json
import os
import re
import threading
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

_cfg = {
    "api_url": os.environ.get("VULNSCAN_URL", "http://localhost:8080").rstrip("/"),
    "api_key": os.environ.get("VULNSCAN_API_KEY", ""),
    "agent_id": os.environ.get("VULNSCAN_IAST_AGENT_ID", f"python-{os.getpid()}"),
    "app_name": os.environ.get("VULNSCAN_IAST_APP", "python-app"),
    "rasp_block": os.environ.get("VULNSCAN_IAST_RASP_BLOCK", "false").lower() == "true",
    "version": "0.1.0",
}

_queue: list[dict[str, Any]] = []
_lock = threading.Lock()
_installed = False


def cfg() -> dict[str, Any]:
    return dict(_cfg)


def report(event_type: str, severity: str, title: str, location: str, evidence: str = "") -> None:
    evt = {
        "agentId": _cfg["agent_id"],
        "appName": _cfg["app_name"],
        "language": "python",
        "agentVersion": _cfg["version"],
        "eventType": event_type,
        "severity": severity,
        "title": title,
        "location": location,
        "evidence": str(evidence)[:240],
    }
    with _lock:
        _queue.append(evt)
        should_flush = len(_queue) >= 5
    if should_flush:
        flush()
    if _cfg["rasp_block"] and severity in ("CRITICAL", "HIGH"):
        raise RuntimeError(f"[vulnscan-iast] blocked {event_type}: {title}")


def flush() -> None:
    with _lock:
        if not _queue:
            return
        batch = _queue[:50]
        del _queue[:50]
    body = json.dumps(batch).encode("utf-8")
    req = urllib.request.Request(
        _cfg["api_url"] + "/api/v1/iast/events",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    if _cfg["api_key"]:
        req.add_header("X-API-Key", _cfg["api_key"])
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception:
        pass


def _sqli(sql: str) -> bool:
    s = sql.lower()
    return any(
        x in s
        for x in ("' or ", '" or ', " union select", " drop table", "--", " or 1=1", "'='")
    )


def _cmd(cmd: str) -> bool:
    return bool(re.search(r"[;`$|]|&&|\n|\r", cmd))


def _ssrf(url: str) -> bool:
    u = url.lower()
    return any(
        x in u
        for x in ("169.254.169.254", "metadata.google", "metadata.azure.com", "fd00:ec2::254")
    )


def install() -> None:
    global _installed
    if _installed:
        return
    _installed = True

    import subprocess

    _orig_run = subprocess.run
    _orig_popen = subprocess.Popen

    def run_wrapped(*args, **kwargs):
        cmd = args[0] if args else kwargs.get("args", "")
        text = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if _cmd(text):
            report("COMMAND_INJECTION", "CRITICAL", "Suspicious process command", "subprocess.run", text)
        return _orig_run(*args, **kwargs)

    def popen_wrapped(*args, **kwargs):
        cmd = args[0] if args else kwargs.get("args", "")
        text = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
        if _cmd(text):
            report("COMMAND_INJECTION", "CRITICAL", "Suspicious process command", "subprocess.Popen", text)
        return _orig_popen(*args, **kwargs)

    subprocess.run = run_wrapped  # type: ignore[assignment]
    subprocess.Popen = popen_wrapped  # type: ignore[misc,assignment]

    try:
        import sqlite3

        _orig_execute = sqlite3.Cursor.execute

        def execute_wrapped(self, sql, parameters=()):
            if isinstance(sql, str) and _sqli(sql):
                report("SQL_INJECTION", "CRITICAL", "Suspicious SQL observed at runtime", "sqlite3.Cursor.execute", sql)
            return _orig_execute(self, sql, parameters)

        sqlite3.Cursor.execute = execute_wrapped  # type: ignore[method-assign]
    except Exception:
        pass

    _orig_urlopen = urllib.request.urlopen

    def urlopen_wrapped(url, *args, **kwargs):
        target = url.full_url if hasattr(url, "full_url") else str(url)
        if _ssrf(target):
            report("SSRF_METADATA", "CRITICAL", "Metadata endpoint access", target, "Possible SSRF to cloud metadata")
        elif str(target).startswith("http://"):
            host = urlparse(str(target)).hostname or ""
            if host not in ("localhost", "127.0.0.1"):
                report("CLEARTEXT_HTTP", "HIGH", "Cleartext HTTP egress", target, "Outbound HTTP without TLS")
        return _orig_urlopen(url, *args, **kwargs)

    urllib.request.urlopen = urlopen_wrapped  # type: ignore[assignment]

    report("AGENT_START", "INFO", "Python IAST agent started", "vulnscan_iast.install", f"app={_cfg['app_name']}")
    flush()


# Auto-install when imported as site customization
if os.environ.get("VULNSCAN_IAST_AUTO", "true").lower() != "false":
    try:
        install()
    except Exception:
        pass
