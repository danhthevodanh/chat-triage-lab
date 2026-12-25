"""A small group-chat API with four switchable security bugs. For local practice only.

    python -m chatlab.app                 every bug present
    python -m chatlab.app --fixed         every bug fixed

Search for "FIX" to see each bug next to its fix.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BUGS = ("message-read", "member-removal", "logout", "file-links")
MAX_BODY = 64 * 1024

# Practice accounts. Alice runs group 1, Bob is a member of it, Eve is an outsider with her own group.
USERS = {"alice": "alice-lab-pw", "bob": "bob-lab-pw", "eve": "eve-lab-pw"}

SCHEMA = """
CREATE TABLE users    (name TEXT PRIMARY KEY, salt BLOB, hash BLOB);
CREATE TABLE sessions (token TEXT PRIMARY KEY, user TEXT);
CREATE TABLE members  (group_id INTEGER, user TEXT, role TEXT, PRIMARY KEY (group_id, user));
CREATE TABLE messages (id INTEGER PRIMARY KEY, group_id INTEGER, sender TEXT, text TEXT);
CREATE TABLE files    (link_id TEXT PRIMARY KEY, group_id INTEGER, name TEXT, content TEXT);
"""


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


class Chat:
    def __init__(self, fixed=()):
        unknown = set(fixed) - set(BUGS)
        if unknown:
            raise ValueError(f"unknown bug names: {sorted(unknown)}")
        self.fixed = set(fixed)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        for name, password in USERS.items():
            salt = os.urandom(16)
            self.db.execute("INSERT INTO users VALUES (?,?,?)", (name, salt, hash_password(password, salt)))
        self.db.executemany("INSERT INTO members VALUES (?,?,?)",
                            [(1, "alice", "admin"), (1, "bob", "member"), (2, "eve", "admin")])
        self.db.executemany("INSERT INTO messages (group_id, sender, text) VALUES (?,?,?)",
                            [(1, "alice", "The door code is 4471"), (1, "bob", "Thanks!"), (2, "eve", "My own notes")])
        self.add_file(1, "contract.txt", "Salary: confidential")

    # --- helpers ---------------------------------------------------------------------------

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def role(self, group_id, user):
        row = self.one("SELECT role FROM members WHERE group_id=? AND user=?", group_id, user)
        return row and row["role"]

    def require_member(self, group_id, user):
        if not self.role(group_id, user):
            raise ApiError(403, "not a member of this group")

    def add_file(self, group_id, name, content):
        if "file-links" in self.fixed:  # FIX file-links (1 of 2): a random id cannot be guessed
            link_id = secrets.token_urlsafe(32)
        else:
            link_id = str(1001 + self.one("SELECT COUNT(*) AS n FROM files")["n"])
        self.db.execute("INSERT INTO files VALUES (?,?,?,?)", (link_id, group_id, name, content))
        return f"/files/{link_id}"

    # --- endpoints -------------------------------------------------------------------------

    def login(self, body):
        name, password = text(body, "user"), text(body, "password")
        row = self.one("SELECT * FROM users WHERE name=?", name)
        # Hash even for unknown names, so response time does not reveal which names exist.
        attempt = hash_password(password, row["salt"] if row else b"\0" * 16)
        if not row or not hmac.compare_digest(attempt, row["hash"]):
            raise ApiError(401, "wrong user or password")
        token = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO sessions VALUES (?,?)", (token, name))
        return 200, {"token": token}

    def logout(self, user, token):
        if "logout" in self.fixed:  # FIX logout: end the session on the server, not only in the app
            self.db.execute("DELETE FROM sessions WHERE token=?", (token,))
        return 200, {"ok": True}

    def read_message(self, user, message_id):
        row = self.one("SELECT * FROM messages WHERE id=?", message_id)
        # FIX message-read: check membership, and answer 404 so outsiders cannot probe which ids exist
        if "message-read" in self.fixed and row and not self.role(row["group_id"], user):
            row = None
        if not row:
            raise ApiError(404, "no such message")
        return 200, dict(row)

    def list_messages(self, user, group_id):
        self.require_member(group_id, user)
        rows = self.db.execute("SELECT * FROM messages WHERE group_id=? ORDER BY id", (group_id,))
        return 200, {"messages": [dict(r) for r in rows]}

    def send_message(self, user, group_id, body):
        self.require_member(group_id, user)
        cursor = self.db.execute("INSERT INTO messages (group_id, sender, text) VALUES (?,?,?)",
                                 (group_id, user, text(body, "text")))
        return 201, {"id": cursor.lastrowid}

    def remove_member(self, user, group_id, target):
        self.require_member(group_id, user)
        # FIX member-removal: being in the group is not enough, only admins may remove someone else
        if "member-removal" in self.fixed and target != user and self.role(group_id, user) != "admin":
            raise ApiError(403, "only a group admin can remove other members")
        self.db.execute("DELETE FROM members WHERE group_id=? AND user=?", (group_id, target))
        return 200, {"removed": target}

    def upload_file(self, user, group_id, body):
        self.require_member(group_id, user)
        return 201, {"link": self.add_file(group_id, text(body, "name"), text(body, "content"))}

    def open_file(self, token, link_id):
        row = self.one("SELECT * FROM files WHERE link_id=?", link_id)
        if "file-links" in self.fixed:  # FIX file-links (2 of 2): a leaked link alone must not open the file
            user = self.user_for(token)
            if row:
                self.require_member(row["group_id"], user)
        if not row:
            raise ApiError(404, "no such file")
        return 200, {"name": row["name"], "content": row["content"]}

    # --- routing ---------------------------------------------------------------------------

    def user_for(self, token):
        row = self.one("SELECT user FROM sessions WHERE token=?", token)
        if not row:
            raise ApiError(401, "log in first")
        return row["user"]

    def handle(self, method, path, token, body):
        if (method, path) == ("POST", "/login"):
            return self.login(body)
        if method == "GET" and (m := re.fullmatch(r"/files/([\w-]{1,64})", path)):
            return self.open_file(token, m[1])

        user = self.user_for(token)
        if (method, path) == ("POST", "/logout"):
            return self.logout(user, token)
        if method == "GET" and (m := re.fullmatch(r"/messages/(\d{1,15})", path)):
            return self.read_message(user, int(m[1]))
        if method == "GET" and (m := re.fullmatch(r"/groups/(\d{1,15})/messages", path)):
            return self.list_messages(user, int(m[1]))
        if method == "POST" and (m := re.fullmatch(r"/groups/(\d{1,15})/messages", path)):
            return self.send_message(user, int(m[1]), body)
        if method == "POST" and (m := re.fullmatch(r"/groups/(\d{1,15})/files", path)):
            return self.upload_file(user, int(m[1]), body)
        if method == "DELETE" and (m := re.fullmatch(r"/groups/(\d{1,15})/members/(\w{1,32})", path)):
            return self.remove_member(user, int(m[1]), m[2])
        raise ApiError(404, "no such endpoint")


def text(body, field):
    value = body.get(field) if isinstance(body, dict) else None
    if not isinstance(value, str) or not value:
        raise ApiError(400, f"'{field}' must be non-empty text")
    return value


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def read_body(self):
        length = self.headers.get("Content-Length", "0")
        if not length.isdigit():
            raise ApiError(400, "bad Content-Length")
        raw = self.rfile.read(min(int(length), 16 * MAX_BODY))
        if int(length) > MAX_BODY:
            raise ApiError(413, "body too large")
        try:
            return json.loads(raw) if raw else {}
        except (ValueError, RecursionError):
            raise ApiError(400, "body is not valid JSON") from None

    def respond(self):
        chat = self.server.chat
        try:
            body = self.read_body()
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            with chat.lock:
                status, answer = chat.handle(self.command, self.path, token, body)
        except ApiError as error:
            status, answer = error.status, {"error": str(error)}
        data = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = do_DELETE = respond

    def log_message(self, *args):
        pass


def serve(fixed=(), port=8000):
    """Start the API on this machine only and return the running server."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.chat = Chat(fixed)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the practice chat API on 127.0.0.1")
    parser.add_argument("--fixed", action="store_true", help="turn every fix on")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    running = serve(BUGS if args.fixed else (), args.port)
    print(f"Chat API ({'fixed' if args.fixed else 'VULNERABLE'}) on http://127.0.0.1:{running.server_port}  Ctrl+C stops it")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        running.shutdown()
