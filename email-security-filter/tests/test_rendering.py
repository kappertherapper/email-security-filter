"""<script> in an email is shown as text: script.js never turns data into HTML.

A static check of the front-end code: innerHTML may only be used to CLEAR an element,
and the other HTML-parsing APIs are not used at all.
"""

import re
from pathlib import Path

SCRIPT = (Path(__file__).parent.parent / "frontend" / "static" / "script.js").read_text(encoding="utf-8")
CODE = "\n".join(line.split("//")[0] for line in SCRIPT.splitlines())  # ignore comments


def test_innerhtml_is_only_used_to_clear_elements():
    uses = re.findall(r"\.innerHTML\s*=\s*([^;\n]*)", CODE)
    assert uses, "expected innerHTML = \"\" to clear elements"
    assert all(value.strip() == '""' for value in uses), uses


def test_no_other_html_parsing_apis():
    for api in ("insertAdjacentHTML", "outerHTML", "document.write", "eval(", "new Function"):
        assert api not in CODE, api


def test_innerhtml_is_never_read_or_appended_to():
    assert "innerHTML +=" not in CODE
    assert not re.search(r"=\s*[^=\n]*\.innerHTML", CODE)


def test_email_text_goes_through_textcontent():
    assert 'makeElement("p", "body-text", email.body)' in CODE
    assert ".textContent = email.subject" in CODE
