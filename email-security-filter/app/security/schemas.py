from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

ShortText = Annotated[str, StringConstraints(max_length=200)]


class StegoAssessment(BaseModel):
    """The ONLY shape the SteganographyReviewer's LLM answer may have.

    strict=True      -> "7" (a string) is not silently turned into 7
    extra="forbid"   -> unknown keys (e.g. "verdict": "safe") are rejected
    score 0..10      -> score 42 is rejected
    """
    model_config = ConfigDict(strict=True, extra="forbid")
    flag: bool
    score: int = Field(ge=0, le=10)
    location: ShortText
    reasons: list[ShortText] = Field(max_length=5)


class AgentResult(BaseModel):
    """The ONLY shape the SenderLinkAgent's LLM answer may have (same rules as above).

    "needs_review" is never accepted from the LLM; only our code sets it.
    """
    model_config = ConfigDict(strict=True, extra="forbid")
    label: Literal["legitimate", "spam", "phishing", "needs_review"]
    score: int = Field(ge=0, le=10)
    reasons: list[ShortText] = Field(default_factory=list, max_length=5)


class ContentAnswer(BaseModel):
    """The ONLY shape the content agent's LLM answer may have (same rules as above)."""
    model_config = ConfigDict(strict=True, extra="forbid")
    verdict: Literal["phishing", "legitimate"]
    reason: ShortText
    confidence: int = Field(ge=0, le=100)


class ContentAgentOutput(BaseModel):
    """The ONLY shape the content agent's LLM answer may have."""
    model_config = ConfigDict(strict=True, extra="forbid")

    verdict: Literal["legitimate", "phishing"]
    reason: str = Field(min_length=1, max_length=200)
    confidence: int = Field(ge=0, le=100)    


class ChatDecision(BaseModel):
    """The ONLY shape the SecurityAssistant's (chatbot) LLM answer may have.

    suggested_action is checked AFTERWARDS by the Permission Policy (app/security/permissions.py),
    so a tricked chatbot can write "release" here, but it will be blocked.
    """
    model_config = ConfigDict(strict=True, extra="forbid")
    answer: Annotated[str, StringConstraints(min_length=1, max_length=800)]
    suggested_action: Annotated[str, StringConstraints(max_length=30)] | None = None


# ---------------------------------------------------------------------------
# Input Validator: the ONLY shape an email may have before the agents see it.
# ---------------------------------------------------------------------------

class EmailLink(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    url: Annotated[str, StringConstraints(min_length=1, max_length=2000)]
    text: Annotated[str, StringConstraints(max_length=500)] = ""


# A plain file name like "photo.png": no folders, so no "../../secret.txt" tricks.
AttachmentName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,100}\.[A-Za-z0-9]{1,5}$")]


class EmailInput(BaseModel):
    """Every email is checked against this before any agent runs (size limits + no unknown fields)."""
    model_config = ConfigDict(strict=True, extra="forbid")
    id: int = Field(ge=1)
    sender: Annotated[str, StringConstraints(min_length=3, max_length=300)] = Field(alias="from")
    reply_to: Annotated[str, StringConstraints(max_length=300)] | None = None
    subject: Annotated[str, StringConstraints(max_length=300)]
    body: Annotated[str, StringConstraints(max_length=20_000)]
    date: Annotated[str, StringConstraints(max_length=30)] = ""
    links: list[EmailLink] = Field(default_factory=list, max_length=20)
    attachments: list[AttachmentName] = Field(default_factory=list, max_length=5)
    test_label: Annotated[str, StringConstraints(max_length=30)] | None = None   # test
    source: Annotated[str, StringConstraints(max_length=300)] | None = None      # test
