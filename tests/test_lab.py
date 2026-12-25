"""Every bug must be exploitable when present, closed by its own fix, and closed by no other fix."""
import unittest

from chatlab.app import BUGS, serve
from chatlab.exploits import EXPLOITS, Client


class LabTest(unittest.TestCase):
    def start(self, fixed=()):
        server = serve(fixed=fixed, port=0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}"

    def test_each_exploit_works_on_the_vulnerable_app(self):
        for bug in BUGS:
            with self.subTest(bug=bug):
                worked, evidence = EXPLOITS[bug](self.start())
                self.assertTrue(worked, evidence)

    def test_each_fix_closes_its_own_bug_and_no_other(self):
        for fixed_bug in BUGS:
            for bug in BUGS:
                with self.subTest(fixed=fixed_bug, exploit=bug):
                    worked, evidence = EXPLOITS[bug](self.start(fixed=[fixed_bug]))
                    self.assertEqual(worked, bug != fixed_bug, evidence)

    def test_normal_use_still_works_with_every_fix_on(self):
        base = self.start(fixed=BUGS)
        alice, bob = Client(base).login("alice"), Client(base).login("bob")

        status, sent = alice.call("POST", "/groups/1/messages", {"text": "hi"})
        self.assertEqual(status, 201)
        self.assertEqual(bob.call("GET", f"/messages/{sent['id']}")[0], 200)

        status, file = alice.call("POST", "/groups/1/files", {"name": "a.txt", "content": "x"})
        self.assertEqual(status, 201)
        self.assertEqual(bob.call("GET", file["link"]), (200, {"name": "a.txt", "content": "x"}))

        self.assertEqual(alice.call("DELETE", "/groups/1/members/bob")[0], 200)
        self.assertEqual(bob.call("GET", "/groups/1/messages")[0], 403)

    def test_member_may_leave_a_group_without_being_admin(self):
        bob = Client(self.start(fixed=BUGS)).login("bob")
        self.assertEqual(bob.call("DELETE", "/groups/1/members/bob")[0], 200)

    def test_fixed_file_link_is_not_enough_without_membership(self):
        base = self.start(fixed=BUGS)
        _, file = Client(base).login("alice").call("POST", "/groups/1/files", {"name": "a", "content": "x"})
        self.assertEqual(Client(base).call("GET", file["link"])[0], 401)
        self.assertEqual(Client(base).login("eve").call("GET", file["link"])[0], 403)

    def test_hidden_and_missing_messages_look_the_same_when_fixed(self):
        eve = Client(self.start(fixed=BUGS)).login("eve")
        self.assertEqual(eve.call("GET", "/messages/1"), eve.call("GET", "/messages/9999"))

    def test_bad_input_gets_a_4xx_and_the_server_keeps_running(self):
        base = self.start()
        alice = Client(base).login("alice")
        self.assertEqual(alice.call("POST", "/groups/1/messages", raw=b"{not json")[0], 400)
        self.assertEqual(alice.call("POST", "/groups/1/messages", ["a list"])[0], 400)
        self.assertEqual(alice.call("POST", "/groups/1/messages", {"text": 5})[0], 400)
        self.assertEqual(alice.call("POST", "/groups/1/messages", raw=b"x" * 70_000)[0], 413)
        self.assertEqual(alice.call("GET", "/messages/99999999999999999999")[0], 404)
        self.assertEqual(Client(base).call("GET", "/groups/1/messages")[0], 401)
        self.assertEqual(Client(base).call("POST", "/login", {"user": "alice", "password": "wrong"})[0], 401)
        self.assertEqual(alice.call("GET", "/groups/1/messages")[0], 200)


if __name__ == "__main__":
    unittest.main()
