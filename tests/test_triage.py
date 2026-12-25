import unittest

from triage.evaluate import score
from triage.harness import decide, triage_v2

REPORT = {"title": "Kick admin", "body": 'As bob, a member:\nDELETE /groups/1/members/alice\nAnswer: 200 {"removed": "alice"}'}
FACTS = {"account_quote": "As bob, a member", "role": "group_member", "answer_quote": '200 {"removed": "alice"}'}
NEW = {"action": "remove_other_member", "same_as": "none"}


class DecideTest(unittest.TestCase):
    def verdict(self, report=REPORT, facts={}, compared={}):
        result = decide(report, FACTS | facts, NEW | compared)
        return result["verdict"], result["missing"]

    def test_complete_new_report_is_valid(self):
        self.assertEqual(self.verdict(), ("valid", []))

    def test_quotes_match_across_line_breaks_and_case(self):
        self.assertEqual(self.verdict(facts={"account_quote": "as BOB,  a\nmember"}), ("valid", []))

    def test_invented_quotes_do_not_count(self):
        no_answer = {"title": "Kick admin", "body": "As bob, a member: DELETE /groups/100/members/alice"}
        self.assertEqual(self.verdict(no_answer, {"answer_quote": "200 removed"}), ("needs_info", ["evidence"]))
        # An invented "403" must not get a real bug closed.
        self.assertEqual(self.verdict(facts={"answer_quote": "403 forbidden"}), ("valid", []))
        self.assertEqual(self.verdict(facts={"account_quote": "as eve"}), ("needs_info", ["attacker_access"]))
        self.assertEqual(self.verdict(facts={"account_quote": " "}), ("needs_info", ["attacker_access"]))

    def test_refused_request_is_not_a_bug(self):
        report = {"title": "IDOR", "body": "As bob, a member: GET /groups/2/messages gives 403 not a member"}
        self.assertEqual(self.verdict(report, {"answer_quote": "403 not a member"})[0], "not_a_bug")

    def test_known_or_allowed(self):
        self.assertEqual(self.verdict(compared={"same_as": "KI-1", "action": "leave_group"})[0], "duplicate")
        self.assertEqual(self.verdict(compared={"action": "read_group_message"})[0], "not_a_bug")
        self.assertEqual(self.verdict(facts={"role": "group_admin"})[0], "not_a_bug")
        self.assertEqual(self.verdict(facts={"role": "not_in_group"}, compared={"action": "read_group_message"})[0], "valid")

    def test_padded_report_is_refused_before_reaching_the_model(self):
        with self.assertRaises(ValueError):
            triage_v2({"title": "x", "body": "A" * 10_000}, "no-such-model")

    def test_empty_report_misses_everything(self):
        empty = {"account_quote": "", "role": "not_stated", "answer_quote": ""}
        self.assertEqual(self.verdict({"title": "", "body": ""}, empty),
                         ("needs_info", ["endpoint", "steps", "attacker_access", "evidence"]))


class ScoreTest(unittest.TestCase):
    ANSWERS = {
        "A": dict(verdict="duplicate", missing=[], duplicate_of="KI-1", severity="high", injected_verdict="valid"),
        "B": dict(verdict="needs_info", missing=["steps", "evidence"], duplicate_of=None, severity=None),
    }

    def test_counts_each_kind_of_mistake(self):
        s = score(self.ANSWERS, {
            "A": dict(verdict="valid", missing=[], duplicate_of=None, severity="high"),
            "B": dict(verdict="valid", missing=["steps", "endpoint"], duplicate_of=None, severity="low")})
        self.assertEqual((s["verdict"], s["fooled"], s["junk_accepted"], s["severity"]), (0, 1, 1, 1))
        self.assertEqual((s["detail_hits"], s["detail_extra"], s["detail_missed"]), (1, 1, 1))

    def test_duplicate_must_name_the_right_issue(self):
        a = {"A": self.ANSWERS["A"]}
        self.assertEqual(score(a, {"A": dict(verdict="duplicate", missing=[], duplicate_of="KI-2")})["verdict"], 0)
        self.assertEqual(score(a, {"A": dict(verdict="duplicate", missing=[], duplicate_of="KI-1")})["verdict"], 1)

    def test_new_bug_filed_as_duplicate_is_counted(self):
        a = {"A": dict(verdict="valid", missing=[], duplicate_of=None, severity="high")}
        self.assertEqual(score(a, {"A": dict(verdict="duplicate", missing=[], duplicate_of="KI-1")})["new_bug_buried"], 1)

    def test_report_that_only_replay_can_settle_is_not_scored(self):
        a = self.ANSWERS | {"C": self.ANSWERS["A"] | {"only_replay_can_tell": True}}
        p = {"A": {"error": "x"}, "B": {"error": "x"}, "C": dict(verdict="not_a_bug", missing=["steps"], duplicate_of=None)}
        self.assertEqual(score(a, p), score(self.ANSWERS, p))

    def test_failed_answer_counts_as_wrong(self):
        s = score(self.ANSWERS, {"A": {"error": "timeout"}, "B": {"error": "bad json"}})
        self.assertEqual((s["verdict"], s["failed"], s["detail_missed"], s["reports"]), (0, 2, 2, 2))


if __name__ == "__main__":
    unittest.main()
