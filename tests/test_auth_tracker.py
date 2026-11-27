"""Unit and HTTP tests for auth, sessions and the tracker."""

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from core import auth
from core.tracker_state import TrackerState

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "start_tracker.py"
USERS = ["alice", "bob", "carol"]
DEMO = {name: name + "-demo" for name in USERS}
THREAD_USERS = ["user{:02d}".format(i) for i in range(20)]


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_ready(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("tracker did not start")


def _write_users(path):
    users = {name: {"password": auth.hash_password(DEMO[name])}
             for name in USERS}
    for name in THREAD_USERS:
        users[name] = {"password": auth.hash_password("pw-" + name)}
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(users, handle)


class HashTest(unittest.TestCase):
    def test_verify_and_salt(self):
        first = auth.hash_password("secret")
        second = auth.hash_password("secret")
        self.assertNotEqual(first, second)
        self.assertTrue(auth.verify_password("secret", first))
        self.assertFalse(auth.verify_password("wrong", first))
        self.assertFalse(auth.verify_password("secret", "broken"))


class SessionTest(unittest.TestCase):
    def test_ttl_and_renewal(self):
        store = auth.SessionStore(ttl=10, cookie_name="c")
        token = store.create("alice", now=100)
        self.assertEqual(store.get(token, now=105), "alice")
        self.assertEqual(store.get(token, now=114), "alice")
        self.assertIsNone(store.get(token, now=125))

    def test_destroy(self):
        store = auth.SessionStore(ttl=10, cookie_name="c")
        token = store.create("alice", now=100)
        store.destroy(token)
        self.assertIsNone(store.get(token, now=100))


class CookieTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(auth.parse_cookies(""), {})
        self.assertEqual(
            auth.parse_cookies("a=1; b=2"), {"a": "1", "b": "2"}
        )
        self.assertEqual(
            auth.parse_cookies("a=1; zz=9")["zz"], "9"
        )

    def test_format(self):
        value = auth.format_cookie("c", "tok", 60)
        self.assertIn("HttpOnly", value)
        self.assertIn("Path=/", value)
        self.assertIn("SameSite=Lax", value)
        self.assertIn("Max-Age=60", value)

    def test_basic(self):
        self.assertIsNone(auth.parse_basic(""))
        self.assertIsNone(auth.parse_basic("Basic !!!"))
        raw = base64.b64encode(b"alice:pw").decode()
        self.assertEqual(
            auth.parse_basic("Basic " + raw), ("alice", "pw")
        )


class StateTest(unittest.TestCase):
    def test_peer_ttl_and_logout(self):
        state = TrackerState(peer_ttl=10)
        state.submit_info("alice", "1.2.3.4", 8000, 8001, now=100)
        self.assertEqual(len(state.get_peers(now=105)), 1)
        self.assertEqual(len(state.get_peers(now=111)), 0)
        state.heartbeat("alice", now=111)
        self.assertEqual(len(state.get_peers(now=111)), 1)
        state.logout("alice")
        self.assertEqual(state.get_peers(now=111), [])

    def test_channels_idempotent(self):
        state = TrackerState()
        self.assertEqual(state.add_channel("g", "alice"), ["alice"])
        self.assertEqual(state.add_channel("g", "alice"), ["alice"])
        self.assertEqual(
            state.add_channel("g", "bob"), ["alice", "bob"]
        )

    def test_relay_recipients(self):
        state = TrackerState()
        for name in USERS:
            state.submit_info(name, "127.0.0.1", 8000, 8001, now=10)
        direct = state.relay_message(
            "alice", "private", target="bob", now=10
        )
        self.assertEqual(direct["delivered"], ["bob"])
        self.assertEqual(
            state.relay_inbox("carol")["messages"], []
        )
        state.add_channel("team", "alice")
        state.add_channel("team", "bob")
        channel = state.relay_message(
            "alice", "channel", channel="team", now=10
        )
        self.assertEqual(channel["delivered"], ["bob"])
        broadcast = state.relay_message("alice", "all", now=10)
        self.assertEqual(broadcast["delivered"], ["bob", "carol"])
        bob = state.relay_inbox("bob")["messages"]
        self.assertEqual(len({item["id"] for item in bob}), len(bob))

    def test_tracker_import_does_not_require_netifaces(self):
        code = (
            "import builtins; original = builtins.__import__; "
            "builtins.__import__ = lambda name, *args, **kwargs: "
            "(_ for _ in ()).throw(ImportError('blocked')) "
            "if name == 'netifaces' else original(name, *args, **kwargs); "
            "import start_tracker"
        )
        result = subprocess.run(
            [sys.executable, "-c", code], cwd=str(ROOT),
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(
            result.returncode, 0, result.stdout + result.stderr
        )


class TrackerHttpTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.users_path = os.path.join(cls.tmp.name, "users.json")
        _write_users(cls.users_path)
        cls.port = _free_port()
        env = dict(os.environ)
        env["TRACKER_USERS"] = cls.users_path
        env["SESSION_TTL"] = "1800"
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", str(SERVER),
             "--server-ip", "127.0.0.1",
             "--server-port", str(cls.port)],
            cwd=str(ROOT), env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_ready(cls.port)
        cls.base = "http://127.0.0.1:{}".format(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait()
        cls.tmp.cleanup()

    def _request(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers=headers or {},
        )
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def _login(self, username, password):
        status, headers, _ = self._request(
            "POST", "/login",
            {"username": username, "password": password},
        )
        self.assertEqual(status, 200)
        raw = headers.get("Set-Cookie", "")
        return raw.split(";", 1)[0].split("=", 1)[1]

    def _cookie(self, token):
        return {"Cookie": "tracker_session=" + token}

    def test_login_sets_cookie(self):
        status, headers, body = self._request(
            "POST", "/login",
            {"username": "alice", "password": DEMO["alice"]},
        )
        self.assertEqual(status, 200)
        cookie = headers.get("Set-Cookie", "")
        for attr in ("HttpOnly", "Path=/", "SameSite=Lax", "Max-Age="):
            self.assertIn(attr, cookie)
        self.assertTrue(json.loads(body)["ok"])

    def test_login_failures_identical(self):
        status_pw, _, wrong_pw = self._request(
            "POST", "/login",
            {"username": "alice", "password": "nope"},
        )
        status_user, _, wrong_user = self._request(
            "POST", "/login",
            {"username": "nobody", "password": "nope"},
        )
        self.assertEqual(status_pw, 401)
        self.assertEqual(status_user, 401)
        self.assertEqual(json.loads(wrong_pw), json.loads(wrong_user))

    def test_protected_routes_401(self):
        cases = [
            ("GET", "/get-list", None),
            ("POST", "/submit-info", {}),
            ("POST", "/add-list", {}),
            ("POST", "/relay", {}),
            ("GET", "/relay-inbox", None),
            ("POST", "/heartbeat", {}),
            ("POST", "/logout", {}),
        ]
        for method, path, body in cases:
            with self.subTest(path=path):
                status, _, _ = self._request(method, path, body)
                self.assertEqual(status, 401)

    def test_fake_cookie_401(self):
        status, _, _ = self._request(
            "GET", "/get-list", headers=self._cookie("fake")
        )
        self.assertEqual(status, 401)

    def test_submit_info_and_get_list(self):
        token = self._login("alice", DEMO["alice"])
        status, _, body = self._request(
            "POST", "/submit-info",
            {"http_port": 8000, "p2p_port": 8001},
            self._cookie(token),
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["ip"], "127.0.0.1")
        _, _, listing = self._request(
            "GET", "/get-list", headers=self._cookie(token)
        )
        peers = json.loads(listing)["peers"]
        peer = [p for p in peers if p["username"] == "alice"][0]
        self.assertEqual(peer["username"], "alice")
        self.assertEqual(peer["http_port"], 8000)
        self.assertEqual(peer["p2p_port"], 8001)

    def test_submit_info_bad_ports(self):
        token = self._login("alice", DEMO["alice"])
        for ports in ({"http_port": 0, "p2p_port": 1},
                      {"http_port": 1, "p2p_port": 70000}):
            with self.subTest(ports=ports):
                status, _, _ = self._request(
                    "POST", "/submit-info", ports,
                    self._cookie(token),
                )
                self.assertEqual(status, 400)

    def test_logout_invalidates(self):
        token = self._login("carol", DEMO["carol"])
        self._request("POST", "/logout", {}, self._cookie(token))
        status, _, _ = self._request(
            "GET", "/get-list", headers=self._cookie(token)
        )
        self.assertEqual(status, 401)

    def test_whoami_basic(self):
        status, headers, _ = self._request("GET", "/whoami-basic")
        self.assertEqual(status, 401)
        self.assertIn("Basic", headers.get("WWW-Authenticate", ""))
        bad = base64.b64encode(b"alice:no").decode()
        status, _, _ = self._request(
            "GET", "/whoami-basic",
            headers={"Authorization": "Basic " + bad},
        )
        self.assertEqual(status, 401)
        good = base64.b64encode(
            ("alice:" + DEMO["alice"]).encode()
        ).decode()
        status, _, body = self._request(
            "GET", "/whoami-basic",
            headers={"Authorization": "Basic " + good},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["username"], "alice")

    def test_spoofed_ip_ignored(self):
        token = self._login("bob", DEMO["bob"])
        self._request(
            "POST", "/submit-info",
            {"http_port": 8100, "p2p_port": 8101},
            {**self._cookie(token), "x-client-ip": "1.2.3.4"},
        )
        _, _, listing = self._request(
            "GET", "/get-list", headers=self._cookie(token)
        )
        peers = json.loads(listing)["peers"]
        bob = [p for p in peers if p["username"] == "bob"][0]
        self.assertEqual(bob["ip"], "127.0.0.1")

    def test_bad_json_keeps_server_alive(self):
        token = self._login("alice", DEMO["alice"])
        req = urllib.request.Request(
            self.base + "/submit-info",
            data=b"not-json", method="POST",
            headers={**self._cookie(token),
                     "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        self.assertEqual(status, 400)
        status, _, _ = self._request(
            "GET", "/get-list", headers=self._cookie(token)
        )
        self.assertEqual(status, 200)

    def test_add_list_idempotent(self):
        token = self._login("alice", DEMO["alice"])
        for _ in range(2):
            status, _, body = self._request(
                "POST", "/add-list",
                {"type": "channel", "name": "general"},
                self._cookie(token),
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["members"], ["alice"])

    def test_twenty_threads(self):
        def worker(name):
            status, headers, _ = self._request(
                "POST", "/login",
                {"username": name, "password": "pw-" + name},
            )
            if status != 200:
                return False
            raw = headers.get("Set-Cookie", "")
            token = raw.split(";", 1)[0].split("=", 1)[1]
            status, _, _ = self._request(
                "POST", "/submit-info",
                {"http_port": 20000, "p2p_port": 20001},
                self._cookie(token),
            )
            if status != 200:
                return False
            status, _, _ = self._request(
                "GET", "/get-list", headers=self._cookie(token)
            )
            return status == 200

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(worker, THREAD_USERS))
        self.assertTrue(all(results))
        token = self._login("alice", DEMO["alice"])
        _, _, listing = self._request(
            "GET", "/get-list", headers=self._cookie(token)
        )
        names = {p["username"] for p in json.loads(listing)["peers"]}
        self.assertTrue(set(THREAD_USERS).issubset(names))


if __name__ == "__main__":
    unittest.main()
