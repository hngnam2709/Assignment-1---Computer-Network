"""Static and integration tests for the B5 web UI."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from apps.peer import create_peer_app
from core import auth
from p2p.node import PeerNode

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("alice", "bob", "carol")
DEMO = {name: name + "-demo" for name in NAMES}
IDS = (
    "login-form", "peer-list", "channel-list", "message-list",
    "message-input", "send-btn", "net-status", "file-panel",
)


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_http(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("port {} did not open".format(port))


class PeerUITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        users_path = os.path.join(cls.tmp.name, "users.json")
        users = {
            name: {"password": auth.hash_password(DEMO[name])}
            for name in NAMES
        }
        with open(users_path, "w", encoding="utf-8") as handle:
            json.dump(users, handle)
        cls.tracker_port = _free_port()
        env = dict(os.environ)
        env["TRACKER_USERS"] = users_path
        cls.tracker = subprocess.Popen(
            [sys.executable, "-u", "start_tracker.py",
             "--server-ip", "127.0.0.1",
             "--server-port", str(cls.tracker_port)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        _wait_http(cls.tracker_port)
        cls.tracker_url = "http://127.0.0.1:{}".format(
            cls.tracker_port
        )
        cls.nodes = {}
        cls.http_ports = {}
        cls.cookies = {}
        for name in NAMES:
            http_port = _free_port()
            p2p_port = _free_port()
            node = PeerNode(
                "127.0.0.1", http_port, p2p_port,
                cls.tracker_url,
            )
            node.start_listener()
            app = create_peer_app(node)
            app.prepare_address("127.0.0.1", http_port)
            threading.Thread(
                target=app.run, daemon=True
            ).start()
            cls.nodes[name] = node
            cls.http_ports[name] = http_port
            _wait_http(http_port)
        for name in NAMES:
            status, headers, body = cls._request_port(
                cls.http_ports[name], "POST", "/login",
                {"username": name, "password": DEMO[name]},
            )
            if status != 200:
                raise RuntimeError(body)
            raw = headers.get("Set-Cookie", "")
            cls.cookies[name] = raw.split(";", 1)[0]

    @classmethod
    def tearDownClass(cls):
        for node in cls.nodes.values():
            node.stop()
        cls.tracker.terminate()
        try:
            cls.tracker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.tracker.kill()
            cls.tracker.wait()
        cls.tmp.cleanup()

    @classmethod
    def _request_port(cls, port, method, path, body=None,
                      cookie=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(
            "http://127.0.0.1:{}{}".format(port, path),
            data=data, method=method, headers=headers,
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def request(self, name, method, path, body=None, cookie=True):
        token = self.cookies[name] if cookie else None
        return self._request_port(
            self.http_ports[name], method, path, body, token
        )

    def inbox(self, name):
        status, _, body = self.request(
            name, "GET", "/inbox?since=0&wait=0"
        )
        self.assertEqual(status, 200)
        return json.loads(body)["messages"]

    def wait_for_text(self, name, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            hits = [m for m in self.inbox(name) if m["text"] == text]
            if hits:
                return hits
            time.sleep(0.02)
        self.fail("timeout waiting for text on " + name)

    def test_static_files(self):
        for path, mime in (
            ("/", "text/html"),
            ("/static/css/chat.css", "text/css"),
            ("/static/js/chat.js", "text/javascript"),
        ):
            status, headers, body = self.request(
                "alice", "GET", path, cookie=False
            )
            self.assertEqual(status, 200)
            got = headers.get("Content-Type", "").split(";")[0]
            self.assertIn(got, (mime, "application/javascript"))
            self.assertTrue(body)
        with open(os.path.join(ROOT, "www", "index.html"),
                  encoding="utf-8") as handle:
            html = handle.read()
        with open(os.path.join(ROOT, "static", "js", "chat.js"),
                  encoding="utf-8") as handle:
            script = handle.read()
        for marker in IDS:
            self.assertIn(marker, html)
        for text in (html, script):
            self.assertNotIn("http://", text)
            self.assertNotIn("https://", text)
            self.assertNotIn("innerHTML", text)

    def test_whoami(self):
        status, _, _ = self.request(
            "alice", "GET", "/whoami", cookie=False
        )
        self.assertEqual(status, 401)
        status, _, body = self.request("alice", "GET", "/whoami")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["username"], "alice")

    def test_peers_connected(self):
        self.nodes["alice"].disconnect("bob")
        _, _, body = self.request("alice", "GET", "/peers")
        peers = json.loads(body)["peers"]
        names = [p["username"] for p in peers]
        self.assertNotIn("alice", names)
        self.assertIn("bob", names)
        bob = [p for p in peers if p["username"] == "bob"][0]
        self.assertFalse(bob["connected"])
        status, _, _ = self.request(
            "alice", "POST", "/connect-peer", {"target": "bob"}
        )
        self.assertEqual(status, 200)
        _, _, body = self.request("alice", "GET", "/peers")
        bob = [
            p for p in json.loads(body)["peers"]
            if p["username"] == "bob"
        ][0]
        self.assertTrue(bob["connected"])

    def test_channels(self):
        name = "ui-lab-{}".format(time.time())
        status, _, _ = self.request(
            "alice", "POST", "/channels", {"name": name}
        )
        self.assertEqual(status, 200)
        _, _, body = self.request("alice", "GET", "/channels")
        names = [c["name"] for c in json.loads(body)["channels"]]
        self.assertIn(name, names)
        _, _, body = self.request("bob", "GET", "/channels")
        bob_names = [
            c["name"] for c in json.loads(body)["channels"]
        ]
        self.assertNotIn(name, bob_names)

    def test_msg_to(self):
        text = "ui-direct-{}".format(time.time())
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.assertEqual(status, 200)
        bob = self.wait_for_text("bob", text)
        self.assertEqual(bob[0]["to"], "bob")
        carol = [
            m for m in self.inbox("carol")
            if m["id"] == bob[0]["id"]
        ]
        self.assertEqual(carol, [])
        mine = [
            m for m in self.inbox("alice")
            if m["id"] == bob[0]["id"]
        ]
        self.assertEqual(mine[0]["to"], "bob")
        text2 = "ui-broadcast-{}".format(time.time())
        self.request(
            "alice", "POST", "/broadcast-peer", {"text": text2}
        )
        hits = self.wait_for_text("bob", text2)
        self.assertIsNone(hits[0]["to"])

    def test_long_poll_immediate(self):
        text = "ui-lp-now-{}".format(time.time())
        self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.wait_for_text("bob", text)
        started = time.time()
        status, _, body = self.request(
            "bob", "GET", "/inbox?since=0&wait=5"
        )
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertLess(elapsed, 0.5)
        self.assertTrue(
            any(m["text"] == text
                for m in json.loads(body)["messages"])
        )

    def test_long_poll_wait(self):
        _, _, body = self.request(
            "bob", "GET", "/inbox?since=0&wait=0"
        )
        last = json.loads(body)["last_seq"]
        text = "ui-lp-wait-{}".format(time.time())
        result = {}

        def poll():
            started = time.time()
            status, _, body = self.request(
                "bob", "GET",
                "/inbox?since={}&wait=3".format(last),
            )
            result["status"] = status
            result["elapsed"] = time.time() - started
            result["body"] = body

        thread = threading.Thread(target=poll)
        thread.start()
        time.sleep(0.5)
        self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["status"], 200)
        self.assertLess(result["elapsed"], 1.5)
        self.assertTrue(
            any(m["text"] == text
                for m in json.loads(result["body"])["messages"])
        )

    def test_long_poll_empty(self):
        _, _, body = self.request(
            "bob", "GET", "/inbox?since=0&wait=0"
        )
        last = json.loads(body)["last_seq"]
        started = time.time()
        status, _, body = self.request(
            "bob", "GET", "/inbox?since={}&wait=1".format(last)
        )
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertGreaterEqual(elapsed, 0.9)
        self.assertLess(elapsed, 2.5)
        self.assertEqual(json.loads(body)["messages"], [])

    def test_long_poll_invalid(self):
        for query in (
            "since=x&wait=1",
            "since=0&wait=99",
            "since=-1&wait=1",
            "since=0&wait=x",
        ):
            with self.subTest(query=query):
                status, _, _ = self.request(
                    "bob", "GET", "/inbox?" + query
                )
                self.assertEqual(status, 400)

    def test_xss_raw(self):
        text = "<script>alert(1)</script>"
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.assertEqual(status, 200)
        hits = self.wait_for_text("bob", text)
        self.assertEqual(hits[0]["text"], text)

    def test_no_cookie(self):
        for path, method in (
            ("/whoami", "GET"),
            ("/peers", "GET"),
            ("/channels", "GET"),
            ("/channels", "POST"),
            ("/inbox", "GET"),
            ("/logout", "POST"),
        ):
            with self.subTest(path=path):
                status, _, _ = self.request(
                    "alice", method, path, {}, cookie=False
                )
                self.assertEqual(status, 401)

    def test_z_logout(self):
        status, _, _ = self.request("alice", "POST", "/logout")
        self.assertEqual(status, 200)
        status, _, _ = self.request("alice", "GET", "/whoami")
        self.assertEqual(status, 401)

    def test_zz_stop_wakes(self):
        _, _, body = self.request(
            "carol", "GET", "/inbox?since=0&wait=0"
        )
        last = json.loads(body)["last_seq"]
        result = {}

        def poll():
            status, _, body = self.request(
                "carol", "GET",
                "/inbox?since={}&wait=20".format(last),
            )
            result["status"] = status
            result["body"] = body

        thread = threading.Thread(target=poll)
        thread.start()
        time.sleep(0.3)
        self.nodes["carol"].stop()
        thread.join(timeout=3)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
