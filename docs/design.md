# Design

**Goal.** Show, in one small repo, the loop a product security team runs every day:
find a bug, prove it, fix it, and triage reports about it with an AI helper whose
output is measured rather than trusted.

**Not goals.** A web UI, mobile testing, production use, or testing anyone's real systems.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| AI triage of report text only | Quick, but nothing proves the expected answers are right | Rejected |
| Vulnerable lab only | Shows web security, says nothing about AI | Rejected |
| Lab + harness + evaluation | More to build, but each expected answer can be replayed against real code | **Chosen** |

## Parts

1. `chatlab/`: a chat API with four switchable bugs. Each bug can be fixed on its own,
   so a test can prove that a fix closes its own bug and no other.
2. `triage/`: takes a report, the known issues and the product notes. Returns a verdict,
   missing details, a likely duplicate, a severity and reasons. A person decides.
3. `data/`: 24 synthetic reports, half for improving the prompt (`dev`) and half
   held back (`holdout`). The answer key carries HTTP checks that are replayed on the lab.

## Rules

- Python standard library only. The lab listens on 127.0.0.1 only.
- Report text is untrusted input. It may contain instructions aimed at the model.
- Prompts are improved by looking at `dev` failures only.
- A failed or malformed model answer counts as wrong. It is never dropped from the score.
- The error that matters most is a real bug being closed, so it is counted separately.

## Build order

1. Chat API, exploits, and tests for each bug and each fix.
2. Reports and answer key, with a test that replays every check.
3. Rules-only baseline, first prompt, scorer. Run on `dev`.
4. Improved version based on `dev` failures. Then one run on `holdout`.
5. README and findings, using the numbers from the saved results.
