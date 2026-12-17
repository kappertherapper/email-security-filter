# evaluate.py -- runs every test email through the agent and computes accuracy
import glob
import os
import sys

from test import ask_llm  # your agent, must sit in the same folder

FOLDER = input("Folder with test emails [tests]: ").strip() or "tests"

files = sorted(glob.glob(os.path.join(FOLDER, "*.txt")))
if not files:
    sys.exit(f"no .txt files found in {FOLDER}")

correct = 0
total = 0

for path in files:
    name = os.path.basename(path)
    expected = "phishing" if name.startswith("phish") else "legitimate"

    text = open(path, encoding="utf-8").read()
    if "\n" in text:
        subject, body = text.split("\n", 1)
    else:
        subject, body = "(no subject)", text

    try:
        result = ask_llm(f"Subject: {subject}\n\n{body}")
    except Exception as e:
        print(f"ERROR  {name}: {e}")
        continue

    got = result.get("verdict", "??")
    total += 1
    hit = got == expected
    correct += hit
    mark = "OK  " if hit else "MISS"
    print(f"{mark} expected={expected:<10} got={got:<10} {name}")

print()
print(f"Accuracy: {correct}/{total}")
