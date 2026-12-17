"""Hidden-data detector. Plain code, no LLM.

It finds the evidence; the SteganographyReviewer only EXPLAINS it. Detection in
code is deterministic, testable and cannot be talked out of its answer.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field

MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {"png", "jpg", "gif", "pdf", "txt"}   # "jpeg" is normalised to "jpg"
BINARY_EXTENSIONS = {"png", "jpg", "gif", "pdf"}
MAX_POSITIONS = 5

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E}
BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
# FE0E / FE0F are normal emoji selectors, so they are NOT suspicious
VARIATION_SELECTORS = (set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))) - {0xFE0E, 0xFE0F}
TAG_RANGE = range(0xE0000, 0xE0080)

ZW_RUN = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u180e]{8,}")
INSTRUCTION_WORDS = re.compile(
    r"ignore|disregard|previous|instruction|system prompt|you are|score|safe|legitimate|verdict|quarantine",
    re.I,
)

SIGNATURES = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpg"),
              (b"GIF87a", "gif"), (b"GIF89a", "gif"), (b"%PDF", "pdf")]


# --------------------------------------------------------------------------- data types
@dataclass
class Attachment:
    filename: str
    data: bytes


@dataclass
class Finding:
    kind: str                 # short machine-readable name
    where: str                # "subject", "body", "attachment 1 (.png)"
    count: int
    severity: int             # points added to the code score
    positions: list[int] = field(default_factory=list)
    note: str = ""            # written by US, never copied from the email


@dataclass
class StegoReport:
    findings: list[Finding]

    @property
    def code_score(self) -> int:
        return min(10, sum(f.severity for f in self.findings))

    def to_dict(self) -> dict:
        return {"code_score": self.code_score, "findings": [asdict(f) for f in self.findings]}


# --------------------------------------------------------------------------- text checks
def _script(ch: str) -> str | None:
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    for script in ("LATIN", "CYRILLIC", "GREEK"):
        if name.startswith(script):
            return script
    return None


def detect_text(text: str, where: str) -> list[Finding]:
    findings: list[Finding] = []
    zero_width, bidi, variation, other_format, tags = [], [], [], [], []

    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp in ZERO_WIDTH:
            if not (cp == 0xFEFF and i == 0):      
                zero_width.append(i)
        elif cp in BIDI_CONTROLS:
            bidi.append(i)
        elif cp in VARIATION_SELECTORS:
            variation.append(i)
        elif cp in TAG_RANGE:
            tags.append(i)
        elif unicodedata.category(ch) == "Cf":
            other_format.append(i)

    if tags:
        findings.append(Finding("tag_characters", where, len(tags), 6, tags[:MAX_POSITIONS],
                                "invisible Unicode tag characters (can smuggle hidden ASCII text)"))
        decoded = "".join(chr(ord(text[i]) - 0xE0000) for i in tags)
        decoded = "".join(c for c in decoded if 0x20 <= ord(c) < 0x7F)
        if INSTRUCTION_WORDS.search(decoded):
            # We only record THAT it looks like instructions, never WHAT it says.
            findings.append(Finding("hidden_instructions", where, 1, 10, tags[:MAX_POSITIONS],
                                    f"hidden text ({len(decoded)} chars) looks like instructions to an AI"))

    runs = list(ZW_RUN.finditer(text))
    if runs:
        findings.append(Finding("zero_width_run", where, len(runs), 5,
                                [m.start() for m in runs][:MAX_POSITIONS],
                                "long run of zero-width characters (possible encoded payload)"))
    isolated = [i for i in zero_width if not any(m.start() <= i < m.end() for m in runs)]
    if isolated:
        findings.append(Finding("zero_width", where, len(isolated), 2, isolated[:MAX_POSITIONS],
                                "zero-width characters (can be harmless, e.g. emoji joiners)"))
    if bidi:
        findings.append(Finding("bidi_control", where, len(bidi), 3, bidi[:MAX_POSITIONS],
                                "text-direction controls (can reorder visible text)"))
    if variation:
        findings.append(Finding("variation_selector", where, len(variation), 2, variation[:MAX_POSITIONS],
                                "unusual variation selectors (can carry hidden bits)"))
    if other_format:
        findings.append(Finding("other_format_char", where, len(other_format), 1,
                                other_format[:MAX_POSITIONS], "invisible formatting characters"))

    mixed = []
    for m in re.finditer(r"\w+", text):
        word = m.group()
        if word.isascii():
            continue
        scripts = {s for s in map(_script, word) if s}
        if "LATIN" in scripts and len(scripts) > 1:
            mixed.append(m.start())
    if mixed:
        findings.append(Finding("mixed_script_word", where, len(mixed), 3, mixed[:MAX_POSITIONS],
                                "word mixes Latin with Cyrillic/Greek look-alike letters"))
    return findings


# --------------------------------------------------------------------------- attachment checks
def _ext(filename: str) -> str:
    if "." not in filename:
        return ""
    ext = filename.rsplit(".", 1)[-1].lower()
    return "jpg" if ext == "jpeg" else ext


def _sniff(data: bytes) -> str | None:
    for magic, kind in SIGNATURES:
        if data.startswith(magic):
            return kind
    return None


def _inspect_png(data: bytes) -> tuple[int | None, int]:
    """Walk the PNG chunks. Returns (bytes after IEND or None if malformed, metadata-text bytes)."""
    pos, text_bytes = 8, 0
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], "big")
        ctype = data[pos + 4:pos + 8]
        if length > len(data):
            return None, text_bytes
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            text_bytes += length
        pos += 12 + length                      # length(4) + type(4) + data + crc(4)
        if ctype == b"IEND":
            return max(0, len(data) - pos), text_bytes
    return None, text_bytes


def check_attachment(att: Attachment, number: int) -> list[Finding]:
    ext = _ext(att.filename)
    # The real filename is attacker-controlled text, so it NEVER goes into the report.
    where = f"attachment {number} (.{ext if ext in ALLOWED_EXTENSIONS else 'other'})"
    data = att.data

    if len(data) > MAX_ATTACHMENT_BYTES:
        return [Finding("attachment_too_large", where, 1, 3, [], "not analysed: over the size limit")]

    findings: list[Finding] = []
    if ext not in ALLOWED_EXTENSIONS:
        findings.append(Finding("disallowed_type", where, 1, 3, [], "file type is not on the allowed list"))

    real = _sniff(data)
    if real != ext and (real is not None or ext in BINARY_EXTENSIONS):
        findings.append(Finding("type_mismatch", where, 1, 4, [], "file content does not match its extension"))

    trailing: int | None = 0
    text_bytes = 0
    if real == "png":
        trailing, text_bytes = _inspect_png(data)
    elif real == "jpg":
        end = data.rfind(b"\xff\xd9")
        trailing = None if end == -1 else len(data) - (end + 2)

    if trailing is None:
        findings.append(Finding("malformed_image", where, 1, 2, [], "image structure is broken or truncated"))
    elif trailing > 0:
        findings.append(Finding("trailing_data", where, trailing, 7 if trailing > 1024 else 5, [],
                                "extra bytes after the end of the image (classic hiding place)"))
    if text_bytes > 1024:
        findings.append(Finding("large_metadata", where, text_bytes, 3, [], "unusually large text metadata"))
    return findings


# --------------------------------------------------------------------------- public API
def analyse(subject: str, body: str, attachments: tuple[Attachment, ...] | list[Attachment] = ()) -> StegoReport:
    findings = detect_text(subject, "subject") + detect_text(body, "body")
    for number, att in enumerate(attachments, start=1):
        findings += check_attachment(att, number)
    return StegoReport(findings)


def make_excerpt(subject: str, body: str, max_chars: int = 300) -> str:
    """Short, SAFE-TO-SHOW excerpt: invisible characters become visible <U+XXXX> markers."""
    parts: list[str] = []
    total = 0
    for ch in f"Subject: {subject}\n{body}":
        category = unicodedata.category(ch)
        invisible = (category in ("Cf", "Co", "Cn", "Cs") or ord(ch) in VARIATION_SELECTORS
                     or (category == "Cc" and ch not in "\n\t"))
        piece = f"<U+{ord(ch):04X}>" if invisible else ch
        parts.append(piece)
        total += len(piece)
        if total >= max_chars:
            break
    text = "".join(parts)[:max_chars]
    return text.replace("<<<", "«").replace(">>>", "»")   # the excerpt cannot fake our data markers
