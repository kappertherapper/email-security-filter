"""Sandbox runner: runs steganalysis tools on ONE untrusted attachment; returns a small detector report.

It is a tiny HTTP server (standard library only) that the app calls over a private Docker network
with no internet (see docker-compose.yml). One request = one file:

    POST /scan   body = the raw attachment bytes   ->   {"tools": [...], "findings": [{"kind", "count"}]}

Rules this file follows:
- The filename is never used. The file type comes from the first bytes, and the file is saved under a random name.
- Every tool has a time limit and its output is cut, so a crafted file cannot hang or flood us.
- The report holds only fixed kind names and counts. Text found INSIDE the file is never copied into it,
  so a hostile file cannot smuggle instructions to the AI through this report.
- Tools that are not installed are listed in "tools_missing"; they are never silently skipped.
"""
import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs a fixed list of tools, never a shell, never user text as arguments
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BYTES = 5 * 1024 * 1024 + 1   # same limit as the app (one byte over = "too large")
TOOL_TIMEOUT = 10                 # seconds per tool
MAX_OUTPUT = 200_000              # bytes of tool output we read
WORK_DIR = os.environ.get("SANDBOX_WORK_DIR", "/tmp/work")  # nosec B108 - the container's tmpfs

SIGNATURES = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"), (b"%PDF", "pdf")]

# binwalk descriptions we care about, mapped to OUR kind names (the description text is never copied).
BINWALK_KINDS = [
    (re.compile(r"zip archive|rar archive|7-zip|gzip compressed|bzip2|tar archive", re.I), "embedded_archive"),
    (re.compile(r"\bELF\b|PE32|executable|Mach-O|shell script", re.I), "embedded_executable"),
    (re.compile(r"PNG image|JPEG image|GIF image|PDF document", re.I), "embedded_image_or_document"),
]
EXIF_WARNING = re.compile(r"warning|error|trailer|extra|garbage|unknown", re.I)
EXIF_COMMENT_TAGS = ("Comment", "UserComment", "XPComment", "ImageDescription")


def sniff(data: bytes):
    for magic, kind in SIGNATURES:
        if data.startswith(magic):
            return kind
    return None


def run_tool(args: list) -> str | None:
    """Run one tool: no shell, a time limit, output cut. None = missing, failed or too slow.

    HOME is the scan's own temp folder: binwalk wants to write its config there (the rest is read-only).
    """
    if shutil.which(args[0]) is None:
        return None
    try:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/usr/local/bin"), "HOME": os.path.dirname(args[-1]), "LANG": "C.UTF-8"}
        done = subprocess.run(args, capture_output=True, timeout=TOOL_TIMEOUT, check=False, env=env)  # nosec B603
    except (subprocess.TimeoutExpired, OSError):
        return None
    return done.stdout[:MAX_OUTPUT].decode("utf-8", errors="replace")


def check_pillow(path: str) -> dict | None:
    try:
        from PIL import Image
    except ImportError:
        return None
    Image.MAX_IMAGE_PIXELS = 50_000_000  # refuse decompression bombs
    try:
        with Image.open(path) as image:
            image.verify()
    except Exception:  # any parser error means a broken or hostile image
        return {"kind": "corrupt_image", "count": 1}
    return None


def check_exiftool(path: str) -> list:
    out = run_tool(["exiftool", "-j", "-G", path])
    if out is None:
        return []
    try:
        tags = json.loads(out)[0]
    except (ValueError, IndexError, KeyError):
        return []
    findings = []
    warnings = [k for k, v in tags.items() if k.endswith(("Warning", "Error")) and EXIF_WARNING.search(str(v))]
    if warnings:
        findings.append({"kind": "metadata_anomaly", "count": len(warnings)})
    comments = [k for k, v in tags.items()
                if k.split(":")[-1] in EXIF_COMMENT_TAGS and isinstance(v, str) and len(v) > 200]
    if comments:
        findings.append({"kind": "long_metadata_comment", "count": len(comments)})
    return findings


def check_binwalk(path: str) -> list:
    out = run_tool(["binwalk", path])
    if out is None:
        return []
    counts = {}
    for line in out.splitlines():
        match = re.match(r"^\s*(\d+)\s+0x[0-9A-Fa-f]+\s+(.*)$", line)
        if not match or int(match.group(1)) == 0:   # offset 0 is the file itself
            continue
        for pattern, kind in BINWALK_KINDS:
            if pattern.search(match.group(2)):
                counts[kind] = counts.get(kind, 0) + 1
                break
    return [{"kind": kind, "count": count} for kind, count in counts.items()]


def check_zsteg(path: str) -> list:
    out = run_tool(["zsteg", "-a", path])
    if out is None:
        return []
    files = text = 0
    for line in out.splitlines():
        if re.search(r"(Zip archive|gzip compressed|ELF|PE32|PDF document|PNG image|OpenPGP)", line):
            files += 1
        else:
            found = re.search(r'text: "([^"]{16,})', line)
            if found and re.fullmatch(r"[\w\s.,:;!?@/'-]+", found.group(1)):  # readable words, not noise
                text += 1
    findings = []
    if files:
        findings.append({"kind": "lsb_embedded_file", "count": files})
    if text:
        findings.append({"kind": "lsb_readable_text", "count": text})
    return findings


def scan(data: bytes) -> dict:
    kind = sniff(data)
    tools = ["pillow", "exiftool", "binwalk"] + (["zsteg"] if kind == "png" else [])
    missing = [t for t in tools if t != "pillow" and shutil.which(t) is None]
    try:
        import PIL  # noqa: F401
    except ImportError:
        missing.append("pillow")

    os.makedirs(WORK_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=WORK_DIR) as folder:
        path = os.path.join(folder, "file." + (kind or "bin"))  # random folder, our own name
        with open(path, "wb") as file:
            file.write(data)
        findings = []
        if kind in ("png", "jpg", "gif"):
            bad = check_pillow(path)
            if bad:
                findings.append(bad)
        findings += check_exiftool(path) + check_binwalk(path)
        if kind == "png":
            findings += check_zsteg(path)
    return {"tools": tools, "tools_missing": missing, "findings": findings}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, body: dict):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802 - health check
        self.reply(200, {"ok": True}) if self.path == "/health" else self.reply(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/scan":
            return self.reply(404, {"error": "not found"})
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.reply(400, {"error": "Content-Length required"})
        if size < 0 or size > MAX_BYTES:
            return self.reply(413, {"error": "file too large"})
        self.reply(200, scan(self.rfile.read(size)))

    def log_message(self, *args):  # no access log: file contents and names never get logged
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()  # nosec B104 - only on the private sandbox network
