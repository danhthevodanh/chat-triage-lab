# Chat triage lab

A small group-chat API with four real security bugs, and an AI helper that triages reports about them.
The helper's output is scored against an answer key that is replayed on the running app.

**Main result:** asking a small local model "is this report valid?" got 3 of 11 held-back reports right.
Plain keyword rules got 8. Letting the model only collect facts, and letting code decide, also got 8: a large
improvement on the first prompt, but **a tie with the rules**. The two make different mistakes, so the helper
suggests and an engineer decides. Details and failures: [FINDINGS.md](FINDINGS.md).

## Run it

Python only, nothing to install for the lab. Tested on Python 3.15 on Windows.

```
python -m chatlab.exploits        # run every exploit against the vulnerable and the fixed app
python -m unittest                # all tests
```

The AI part needs [Ollama](https://ollama.com) running on the same machine:

```
ollama pull granite4.2:3b
python -m triage.harness data/example_report.json
python -m triage.evaluate --split holdout --method v2 --model granite4.2:3b
python -m triage.evaluate --table
```

## The four bugs

| Bug | Who can attack | What goes wrong | Fix |
|---|---|---|---|
| `message-read` (CWE-639) | Any logged-in user | Reads any private message by its number | Check group membership; answer 404 so ids cannot be probed |
| `member-removal` (CWE-862) | Ordinary group member | Removes anyone, even the admin | Check the role, not only membership |
| `logout` (CWE-613) | Someone holding a copied token | Token still works after logout | Delete the session on the server |
| `file-links` (CWE-340, CWE-862) | Anyone, no account | Opens private files by counting upwards | Random link **and** a membership check |

Each bug has its own switch. The tests prove that every exploit works, that each fix stops its own exploit
and no other, and that normal use still works with all fixes on.

## How the triage helper works

1. The model answers narrow questions: which account was used, what did the server answer, which action is
   this, which known issue does it match. It is never asked for a verdict.
2. Code checks that every quote really appears in the report. Invented quotes are ignored.
3. Code decides, using a permission table: `needs_info`, `not_a_bug`, `duplicate` or `valid`.

Everything runs locally, so no report text leaves the machine.

## Layout

- `chatlab/`: the API and the exploits
- `triage/`: the helper and the scorer
- `data/`: 24 reports, the answer key with a reason for each answer, known issues, permissions
- `results/`: every model answer from the final run of each method, plus the summary table

## Honest limits

- The app, the reports and the people in them are made up. No real system was tested.
- 24 reports is a small test (23 are scored, one can only be settled by replaying it), and the same author wrote the reports, the rules and the prompts.
- Known gaps left in the lab: no login rate limit, no session expiry, plain HTTP. It listens on 127.0.0.1 only.
- Built with help from Claude, including the code, the reports and the draft answer key.
  Every `valid`, `duplicate` and `not_a_bug` answer is replayed by a test.
  Human review of the answer key: **not done yet**.
