"""Asks the sandbox container to run steganalysis tools on attachments.

The sandbox is untrusted: if it is hacked or buggy it can only ADD evidence.
- Only fixed finding kinds are accepted; the note text and the severity come from THIS file.
- Anything wrong (down, slow, bad answer) adds nothing and is written to the audit log.
  The code detectors in hidden_data.py always run, with or without the sandbox.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Sequence

from app.checks.hidden_data import Attachment, Finding
from app.config import SANDBOX_TIMEOUT, SANDBOX_URL
from app.security.audit_log import log_event

MAX_RESPONSE_BYTES = 100_000

# kind -> (severity points, note). Written by us, never copied from the sandbox.
KINDS = {
    "corrupt_image": (2, "the image parser rejected this file as broken or hostile"),
    "metadata_anomaly": (2, "metadata tool reports structural problems or extra data"),
    "long_metadata_comment": (2, "unusually long comment hidden in the image metadata"),
    "embedded_archive": (5, "an archive is embedded inside the file"),
    "embedded_executable": (7, "an executable or script is embedded inside the file"),
    "embedded_image_or_document": (3, "another image or document is embedded inside the file"),
    "lsb_embedded_file": (5, "a file signature was found in the image's least-significant bits"),
    "lsb_readable_text": (3, "readable text was found in the image's least-significant bits"),
}


def scan_attachments(attachments: Sequence[Attachment]) -> list[Finding]:
    """Findings from the sandbox for every attachment. Empty when the sandbox is off or unreachable."""
    if not SANDBOX_URL or not attachments:
        return []
    findings: list[Finding] = []
    for number, att in enumerate(attachments, start=1):
        try:
            report = _call(att.data)
        except Exception as error:  # down, too slow, bad JSON ...
            log_event("sandbox_unavailable", attachment=number, error=type(error).__name__)
            continue
        findings += _to_findings(report, f"attachment {number}")
        if report.get("tools_missing"):
            log_event("sandbox_tools_missing", tools=[str(t)[:20] for t in report["tools_missing"][:6]])
    return findings


def _call(data: bytes) -> dict:
    request = urllib.request.Request(SANDBOX_URL.rstrip("/") + "/scan", data=data, method="POST",
                                     headers={"Content-Type": "application/octet-stream"})
    # Bandit B310 waived: SANDBOX_URL comes from our own config, and its scheme is checked below.
    if urllib.parse.urlparse(SANDBOX_URL).scheme not in ("http", "https"):
        raise ValueError("SANDBOX_URL must start with http:// or https://")
    with urllib.request.urlopen(request, timeout=SANDBOX_TIMEOUT) as response:  # nosec B310
        report = json.loads(response.read(MAX_RESPONSE_BYTES))
    if not isinstance(report, dict):
        raise ValueError("sandbox answer is not an object")
    return report


def _to_findings(report: dict, where: str) -> list[Finding]:
    findings = []
    items = report.get("findings")
    for item in items[:20] if isinstance(items, list) else []:
        if not isinstance(item, dict) or item.get("kind") not in KINDS:
            continue  # unknown kind: ignored
        count = item.get("count")
        if isinstance(count, bool) or not isinstance(count, int) or not 0 < count <= 10_000:
            continue
        severity, note = KINDS[item["kind"]]
        findings.append(Finding("sandbox_" + item["kind"], where, count, severity, [], note))
    return findings
