"""Subprocess tests for SIGKILL recovery and SIGTERM shutdown."""

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from core import auth

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("alice", "bob", "carol")
DEMO = {name: name + "-demo" for name in NAMES}


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_http(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(
                ("127.0.0.1", port), 0.2
            ):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("port {} did not open".format(port))


def _request(port, method, path, body=None, cookie=None,
             timeout=10):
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
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


class ProcessResilienceTest(unittest.TestCase):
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
        cls.udp_port = _free_port()
        env = dict(os.environ)
        env["TRACKER_USERS"] = users_path
        cls.tracker = subprocess.Popen(
            [sys.executable, "-u", "start_tracker.py",
             "--server-ip", "127.0.0.1",
             "--server-port", str(cls.tracker_port),
             "--udp-port", str(cls.udp_port)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        _wait_http(cls.tracker_port)
        cls.tracker_url = "http://127.0.0.1:{}".format(
            cls.tracker_port
        )
        cls.alice_proc, cls.alice_http, _ = cls.start_peer("alice")
        cls.carol_proc, cls.carol_http, _ = cls.start_peer("carol")
        cls.alice_cookie = cls.login_peer(
            cls.alice_http, "alice"
        )
        cls.carol_cookie = cls.login_peer(
            cls.carol_http, "carol"
        )
        cls.tracker_cookie = cls.login_tracker("alice")
        cls.bob_http = _free_port()
        cls.bob_p2p = _free_port()
        cls.bob_proc = None
        cls.bob_cookie = None

    @classmethod
    def start_peer(cls, name, http_port=None, p2p_port=None):
        http_port = http_port or _free_port()
        p2p_port = p2p_port or _free_port()
        proc = subprocess.Popen(
            [sys.executable, "-u", "start_peer.py",
             "--ip", "127.0.0.1",
             "--http-port", str(http_port),
             "--p2p-port", str(p2p_port),
             "--tracker-url", cls.tracker_url],
            cwd=ROOT,
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        _wait_http(http_port)
        return proc, http_port, p2p_port

    @classmethod
    def login_peer(cls, port, name):
        status, headers, body = _request(
            port, "POST", "/login",
            {"username": name, "password": DEMO[name]},
        )
        if status != 200:
            raise RuntimeError(body)
        return headers.get("Set-Cookie", "").split(";", 1)[0]

    @classmethod
    def login_tracker(cls, name):
        status, headers, body = _request(
            cls.tracker_port, "POST", "/login",
            {"username": name, "password": DEMO[name]},
        )
        if status != 200:
            raise RuntimeError(body)
        return headers.get("Set-Cookie", "").split(";", 1)[0]

    def setUp(self):
        self.bob_proc, _, _ = self.start_peer(
            "bob", self.bob_http, self.bob_p2p
        )
        self.bob_cookie = self.login_peer(self.bob_http, "bob")

    def tearDown(self):
        if self.bob_proc is not None:
            if self.bob_proc.poll() is None:
                self.bob_proc.terminate()
            try:
                self.bob_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.bob_proc.kill()
                self.bob_proc.wait()
            self.bob_proc = None

    @classmethod
    def tearDownClass(cls):
        for proc in (cls.alice_proc, cls.carol_proc):
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        cls.tracker.terminate()
        try:
            cls.tracker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.tracker.kill()
            cls.tracker.wait()
        cls.tmp.cleanup()

    def send(self, port, cookie, target, text):
        return _request(
            port, "POST", "/send-peer",
            {"target": target, "text": text}, cookie,
        )

    def wait_text(self, port, cookie, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, _, body = _request(
                port, "GET", "/inbox", cookie=cookie
            )
            if status == 200:
                messages = json.loads(body)["messages"]
                if any(message["text"] == text
                       for message in messages):
                    return
            time.sleep(0.05)
        self.fail("timeout waiting for {}".format(text))

    def peers(self):
        status, _, body = _request(
            self.tracker_port, "GET", "/get-list",
            cookie=self.tracker_cookie,
        )
        self.assertEqual(status, 200, body)
        return json.loads(body)["peers"]

    def test_kill9_peer_then_recover(self):
        text = "before-kill-{}".format(time.time())
        status, _, body = self.send(
            self.alice_http, self.alice_cookie, "bob", text
        )
        self.assertEqual(status, 200, body)
        self.wait_text(self.bob_http, self.bob_cookie, text)
        self.bob_proc.kill()
        self.bob_proc.wait(timeout=5)
        started = time.time()
        status, _, _ = self.send(
            self.alice_http, self.alice_cookie, "bob", "gone"
        )
        self.assertLess(time.time() - started, 5.0)
        self.assertEqual(status, 200)
        status, _, body = self.send(
            self.alice_http, self.alice_cookie, "carol",
            "carol-alive",
        )
        self.assertEqual(status, 200, body)
        self.wait_text(
            self.carol_http, self.carol_cookie, "carol-alive"
        )
        time.sleep(16.5)
        self.assertNotIn(
            "bob", [peer["username"] for peer in self.peers()]
        )
        self.bob_proc, _, _ = self.start_peer(
            "bob", self.bob_http, self.bob_p2p
        )
        self.bob_cookie = self.login_peer(self.bob_http, "bob")
        text = "after-restart-{}".format(time.time())
        status, _, body = self.send(
            self.alice_http, self.alice_cookie, "bob", text
        )
        self.assertEqual(status, 200, body)
        self.wait_text(self.bob_http, self.bob_cookie, text)

    def test_sigterm_logs_out_and_exits(self):
        self.bob_proc.send_signal(signal.SIGTERM)
        try:
            self.bob_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.fail("peer did not exit after SIGTERM")
        expected = (0, 1) if os.name == "nt" else (0,)
        self.assertIn(self.bob_proc.returncode, expected)
        self.bob_proc = None
        deadline = time.time() + (20 if os.name == "nt" else 2)
        while time.time() < deadline:
            if "bob" not in [
                peer["username"] for peer in self.peers()
            ]:
                return
            time.sleep(0.05)
        self.fail("SIGTERM did not log out bob")


if __name__ == "__main__":
    unittest.main()
