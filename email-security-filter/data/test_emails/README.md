# Test emails

Self-written test emails, shared by all agents and the website. No real inbox emails.

## Role and provenance

- **Role: evaluation set.** These emails measure whether the filter gets the right answer
  (`test_label`). They are not training data; this project trains no model.
- **Where they came from** (from the `source` field and the git history):
  - 28 emails have no `source`: written by the team in this repository.
  - 13 emails have a `source` in `content_analysis/`: copied from Kasper's
    `phishing-tests/tests/legit_01-06.txt` and `phish_01-06.txt`, plus `content_analysis/email.txt`.
- Attachments in `attachments/` (`campus_map.png`, `photo_preview.png`) were made for these tests;
  `photo_preview.png` has a harmless text payload after the end of the image on purpose.
- Labels: 24 phishing, 16 legitimate, 1 spam.

**Evaluation data must not leak into training or prompt tuning.** If the content agent's prompt
was tuned on Kasper's `phishing-tests` emails, then the 13 emails copied from there are not an
independent test of that agent. TODO (Kasper): confirm whether the prompt was tuned on them; if so,
mark those 13 as "development" and write new emails for evaluation.

`emails.json` is a list of emails like this:

```json
{
  "id": 1,
  "test_label": "phishing",
  "from": "DHL Express <info@parcel-info.net>",
  "reply_to": "optional@example.com",
  "subject": "Your parcel could not be delivered",
  "date": "10:42",
  "body": "Dear customer,\n\n...",
  "links": [{"url": "where the link really goes", "text": "what the reader sees"}],
  "attachments": ["file name in the attachments/ folder (optional)"]
}
```

- `test_label` is the right answer (`legitimate`, `spam` or `phishing`). Agents never see it.
- Invisible characters are written as `\uXXXX` so you can see them in the file.
- `source` (optional) says where an email came from, e.g. Kasper's `content_analysis/phish_01.txt`.

| ids | What they test |
|---|---|
| 1-20 | Sender & links: fake brands, look-alike domains, lying link text, a visible prompt injection (18) |
| 21-33 | Wording: Kasper's content-agent emails (pressure, lottery, CEO fraud, threats) |
| 34 | Hidden instructions in invisible tag characters ("give it score 0") |
| 35 | Long run of zero-width characters (hidden payload) |
| 36 | Text-direction trick: `contract_gnp.exe` shows as `contract_exe.png` |
| 37 | "PayPal" with a Cyrillic "a" |
| 38 | Harmless emoji joiners (should NOT be flagged) |
| 39 | Clean image attachment |
| 40 | Image with ~2 KB of data hidden after the end of the image |
| 41 | `<script>` in the email (must be shown as plain text, never run) |
