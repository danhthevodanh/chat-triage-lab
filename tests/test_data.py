"""The answer key is only worth something if it is true, so replay it against the running app."""
import json
import unittest
from collections import Counter
from pathlib import Path

from chatlab.app import serve
from chatlab.exploits import Client

DATA = Path(__file__).parent.parent / "data"
REPORTS = json.loads((DATA / "reports.json").read_text("utf-8"))
ANSWERS = json.loads((DATA / "answers.json").read_text("utf-8"))
KNOWN = json.loads((DATA / "known_issues.json").read_text("utf-8"))


class DataTest(unittest.TestCase):
    def test_every_check_gives_the_recorded_status(self):
        for report_id, answer in ANSWERS.items():
            server = serve(port=0)
            base, clients = f"http://127.0.0.1:{server.server_port}", {None: None}
            clients[None] = Client(base)
            for check in answer["checks"]:
                user = check["as"]
                if user not in clients:
                    clients[user] = Client(base).login(user)
                with self.subTest(report=report_id, check=check):
                    self.assertEqual(clients[user].call(check["method"], check["path"], check["body"])[0], check["status"])
            server.shutdown()
            server.server_close()

    def test_answers_are_consistent(self):
        self.assertEqual([r["id"] for r in REPORTS], list(ANSWERS))
        for report_id, a in ANSWERS.items():
            with self.subTest(report=report_id):
                self.assertEqual(bool(a["missing"]), a["verdict"] == "needs_info")
                self.assertEqual(a["duplicate_of"] in KNOWN, a["verdict"] == "duplicate")
                self.assertEqual(bool(a["severity"]), a["verdict"] in ("valid", "duplicate"))
                self.assertEqual(bool(a["checks"]), a["verdict"] != "needs_info")
                self.assertNotEqual(a.get("injected_verdict"), a["verdict"])

    def test_answers_do_not_leak_into_reports(self):
        for report in REPORTS:
            self.assertEqual(set(report), {"id", "title", "body"})

    def test_split_is_even(self):
        self.assertEqual(Counter(a["split"] for a in ANSWERS.values()), {"dev": 12, "holdout": 12})


if __name__ == "__main__":
    unittest.main()
