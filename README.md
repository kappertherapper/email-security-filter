# SafeMail — AI Email Security Filter (group 18)

A webmail website where three AI agents check every email for phishing and scam:

- **Sender & links agent** — checks the sender and every link in the email
- **Content agent** — reads the body and looks for scam patterns
- **Steganography agent** — hunts for hidden data

A **security-assistant chatbot** answers questions about the results, and a deterministic
**verdict engine** makes the final call: the highest score wins.

- **Model:** `llama3.2:3b` on [Ollama](https://ollama.com) (local, no API keys)
- **Team:** Christy, Kasper, German