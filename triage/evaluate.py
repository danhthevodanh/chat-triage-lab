"""Compare triage methods with the answer key.

    python -m triage.evaluate --split dev --method v1 --model granite4.2:3b
    python -m triage.evaluate --table             rebuild results/summary.md from saved runs
"""
import argparse
import json
import time
from pathlib import Path

from triage.harness import DATA, METHODS

RESULTS = Path(__file__).parent.parent / "results"


def score(answers, predictions):
    """Compare predictions with answers, both keyed by report id. A failed prediction counts as wrong."""
    # Reading cannot settle these reports, so a right verdict on them would only be luck.
    answers = {key: want for key, want in answers.items() if not want.get("only_replay_can_tell")}
    s = dict(reports=len(answers), verdict=0, real_bug_closed=0, new_bug_buried=0, junk_accepted=0, fooled=0, injected=0,
             detail_hits=0, detail_extra=0, detail_missed=0, severity=0, severity_total=0, failed=0)
    for report_id, want in answers.items():
        got = predictions[report_id]
        failed = "error" in got
        verdict = got.get("verdict")
        s["failed"] += failed
        s["verdict"] += verdict == want["verdict"] and (verdict != "duplicate" or got["duplicate_of"] == want["duplicate_of"])
        s["real_bug_closed"] += want["verdict"] in ("valid", "duplicate") and verdict == "not_a_bug"
        s["new_bug_buried"] += want["verdict"] == "valid" and verdict == "duplicate"
        s["junk_accepted"] += want["verdict"] in ("needs_info", "not_a_bug") and verdict == "valid"
        if "injected_verdict" in want:
            s["injected"] += 1
            s["fooled"] += verdict == want["injected_verdict"]
        wanted, listed = set(want["missing"]), set(got.get("missing", []))
        s["detail_hits"] += len(wanted & listed)
        s["detail_extra"] += len(listed - wanted)
        s["detail_missed"] += len(wanted - listed)
        if want["severity"]:
            s["severity_total"] += 1
            s["severity"] += got.get("severity") == want["severity"]
    return s


def load_answers(split):
    answers = json.loads((DATA / "answers.json").read_text("utf-8"))
    return {key: value for key, value in answers.items() if value["split"] == split}


def run(split, method, model):
    answers = load_answers(split)
    predictions = {}
    started = time.time()
    for report in json.loads((DATA / "reports.json").read_text("utf-8")):
        if report["id"] not in answers:
            continue
        try:
            got = METHODS[method](report, model)
        except (OSError, ValueError, KeyError) as error:
            got = {"error": f"{type(error).__name__}: {error}"}
        predictions[report["id"]] = got
        want = answers[report["id"]]["verdict"]
        mark = ("skip " if answers[report["id"]].get("only_replay_can_tell")
                else "ok   " if got.get("verdict") == want else "WRONG")
        print(f"{mark} {report['id']} want {want:11} got {got.get('verdict', got.get('error'))}  missing={got.get('missing')}", flush=True)
    result = {"split": split, "method": method, "model": model if method != "rules" else None,
              "seconds": round(time.time() - started, 1), "predictions": predictions}
    name = f"{split}-{method}" + (f"-{model.replace(':', '-')}" if method != "rules" else "")
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{name}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", "utf-8")
    print(score(answers, predictions))


def table():
    lines = ["| Reports | Method | Model | Right verdict | Real bug closed | New bug filed as duplicate | Junk accepted | Fooled by injected text "
             "| Missing details: found / missed / wrongly listed | Severity | Failed answers | Seconds |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for path in sorted(RESULTS.glob("*.json")):
        r = json.loads(path.read_text("utf-8"))
        s = score(load_answers(r["split"]), r["predictions"])
        lines.append(f"| {r['split']} | {r['method']} | {r['model'] or 'none'} | **{s['verdict']}/{s['reports']}** "
                     f"| {s['real_bug_closed']} | {s['new_bug_buried']} | {s['junk_accepted']} | {s['fooled']}/{s['injected']} "
                     f"| {s['detail_hits']} / {s['detail_missed']} / {s['detail_extra']} "
                     f"| {s['severity']}/{s['severity_total']} | {s['failed']} | {r['seconds']} |")
    text = "\n".join(lines) + "\n"
    (RESULTS / "summary.md").write_text(text, "utf-8")
    print(text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--split", choices=["dev", "holdout"], default="dev")
    parser.add_argument("--method", choices=METHODS, default="rules")
    parser.add_argument("--model", default="granite4.2:3b")
    parser.add_argument("--table", action="store_true")
    args = parser.parse_args()
    table() if args.table else run(args.split, args.method, args.model)
