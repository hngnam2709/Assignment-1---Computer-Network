"""Unit and integration tests for B4 peer chat."""

import json
import os
import socket
import struct
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from core import auth
from p2p import frame
from p2p.node import PeerNode, TrackerClient, select_recipients

from apps.peer import create_peer_app

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("alice", "bob", "carol")
DEMO = {name: name + "-demo" for name in NAMES}
tracker_module = None
_TMP = None


def setUpModule():
    """Create temp users before importing the tracker module."""
    global tracker_module, _TMP
    _TMP = tempfile.TemporaryDirectory()
    path = os.path.join(_TMP.name, "users.json")
    users = {
        name: {"password": auth.hash_password(DEMO[name])}
        for name in NAMES
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(users, handle)
    os.environ["TRACKER_USERS"] = path
    from apps import tracker as module

    tracker_module = module


def tearDownModule():
    """Remove the temporary user file."""
    if _TMP is not None:
        _TMP.cleanup()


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


class RecipientTest(unittest.TestCase):
    def test_all_peers(self):
        peers = [{"username": "alice"}, {"username": "bob"}]
        self.assertEqual(
            select_recipients(peers, [], "alice"), ["bob"]
        )

    def test_channel_members(self):
        channels = [
            {"name": "g", "members": ["alice", "bob", "carol"]}
        ]
        self.assertEqual(
            select_recipients([], channels, "alice", "g"),
            ["bob", "carol"],
        )
        self.assertEqual(
            select_recipients([], channels, "alice", "missing"), []
        )


class HistoryTest(unittest.TestCase):
    def test_ring_and_dedup(self):
        node = PeerNode(
            "127.0.0.1", 1, 2, "http://127.0.0.1:1"
        )
        for i in range(501):
            node._record(
                "id{}".format(i), "alice", None, "t", i, "in"
            )
        inbox = node.inbox()
        self.assertEqual(len(inbox["messages"]), 500)
        self.assertEqual(inbox["messages"][0]["seq"], 2)
        self.assertEqual(inbox["last_seq"], 501)
        payload = {
            "id": "dup", "sender": "alice", "text": "x", "ts": 1,
        }
        node._receive_message(payload)
        node._receive_message(payload)
        messages = node.inbox()["messages"]
        self.assertEqual(
            len([m for m in messages if m["id"] == "dup"]), 1
        )


class HelloTest(unittest.TestCase):
    def test_unknown_peer_rejected(self):
        class FakeTracker:
            def get_list(self):
                return [{"username": "alice"}]

        node = PeerNode(
            "127.0.0.1", 1, 2, "http://127.0.0.1:1"
        )
        node.tracker = FakeTracker()
        self.assertTrue(node._is_online("alice"))
        self.assertFalse(node._is_online("mallory"))


class PeerChatTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tracker_port = _free_port()
        tracker_module.STATE.clear()
        tracker_module.app.prepare_address(
            "127.0.0.1", cls.tracker_port
        )
        threading.Thread(
            target=tracker_module.app.run, daemon=True
        ).start()
        cls.tracker_url = "http://127.0.0.1:{}".format(
            cls.tracker_port
        )
        _wait_http(cls.tracker_port)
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
            threading.Thread(target=app.run, daemon=True).start()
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

    @classmethod
    def _request_port(cls, port, method, path, body=None, cookie=None):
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
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def request(self, name, method, path, body=None, cookie=True):
        token = self.cookies[name] if cookie else None
        return self._request_port(
            self.http_ports[name], method, path, body, token
        )

    def inbox(self, name):
        status, _, body = self.request(name, "GET", "/inbox")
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

    def wait_for_count(self, name, sender, prefix, expected,
                       timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            hits = [
                m for m in self.inbox(name)
                if m["sender"] == sender
                and m["text"].startswith(prefix)
            ]
            if len(hits) >= expected:
                return hits
            time.sleep(0.02)
        self.fail("timeout waiting for {} on {}".format(
            prefix, name))

    def tracker_client(self, name):
        client = TrackerClient(self.tracker_url)
        self.assertTrue(client.login(name, DEMO[name]))
        return client

    def test_login_and_registry(self):
        client = self.tracker_client("alice")
        peers = client.get_list()
        by_name = {p["username"]: p for p in peers}
        for name in NAMES:
            self.assertIn(name, by_name)
            self.assertEqual(
                by_name[name]["p2p_port"],
                self.nodes[name].p2p_port,
            )
            self.assertEqual(by_name[name]["ip"], "127.0.0.1")

    def test_unicast(self):
        text = "uniq-unicast-{}".format(time.time())
        status, _, body = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.assertEqual(status, 200)
        msg_id = json.loads(body)["msg_id"]
        bob = self.wait_for_text("bob", text)
        self.assertEqual(len(bob), 1)
        self.assertEqual(bob[0]["id"], msg_id)
        self.assertEqual(bob[0]["direction"], "in")
        self.assertEqual(bob[0]["sender"], "alice")
        carol = [m for m in self.inbox("carol") if m["id"] == msg_id]
        self.assertEqual(carol, [])
        mine = [m for m in self.inbox("alice") if m["id"] == msg_id]
        self.assertEqual(mine[0]["direction"], "out")

    def test_broadcast_all(self):
        text = "uniq-broadcast-{}".format(time.time())
        status, _, body = self.request(
            "alice", "POST", "/broadcast-peer", {"text": text}
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertIn("bob", result["delivered"])
        self.assertIn("carol", result["delivered"])
        for name in ("bob", "carol"):
            hits = self.wait_for_text(name, text)
            self.assertEqual(len(hits), 1)
        sender_hits = [
            message for message in self.inbox("alice")
            if message["id"] == result["msg_id"]
        ]
        self.assertEqual(len(sender_hits), 1)
        self.assertEqual(sender_hits[0]["direction"], "out")

    def test_channel_broadcast(self):
        channel = "b4-general-{}".format(time.time())
        for name in ("alice", "bob"):
            self.tracker_client(name).add_channel(channel)
        text = "uniq-channel-{}".format(time.time())
        status, _, body = self.request(
            "alice", "POST", "/broadcast-peer",
            {"text": text, "channel": channel},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["delivered"], ["bob"])
        bob_hits = self.wait_for_text("bob", text)
        carol_hits = [
            m for m in self.inbox("carol") if m["text"] == text
        ]
        self.assertEqual(len(bob_hits), 1)
        self.assertEqual(carol_hits, [])

    def test_no_tracker(self):
        original = self.nodes["alice"].tracker.base_url
        text = "uniq-offline-{}".format(time.time())
        try:
            self.nodes["alice"].tracker.base_url = (
                "http://127.0.0.1:1"
            )
            status, _, _ = self.request(
                "alice", "POST", "/send-peer",
                {"target": "bob", "text": text},
            )
        finally:
            self.nodes["alice"].tracker.base_url = original
        self.assertEqual(status, 502)
        self.assertEqual(
            [m for m in self.inbox("bob") if m["text"] == text], []
        )

    def test_tracker_uses_authenticated_sender(self):
        text = "auth-sender-{}".format(time.time())
        client = self.tracker_client("alice")
        status, body, _ = client._request(
            "POST", "/relay",
            {"target": "bob", "text": text, "sender": "carol"},
        )
        self.assertEqual(status, 200)
        hits = self.wait_for_text("bob", text)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["id"], body["msg_id"])
        self.assertEqual(hits[0]["sender"], "alice")

    def test_concurrent_load(self):
        def sender(name):
            others = [n for n in NAMES if n != name]
            for i in range(50):
                for target in others:
                    self.nodes[name].send_to(
                        target, "load-{}-{}".format(name, i)
                    )

        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(sender, NAMES))
        for receiver in NAMES:
            for sender_name in NAMES:
                if sender_name == receiver:
                    continue
                hits = self.wait_for_count(
                    receiver,
                    sender_name,
                    "load-{}-".format(sender_name),
                    50,
                )
                self.assertEqual(len(hits), 50)
                ids = [m["id"] for m in hits]
                self.assertEqual(len(set(ids)), 50)

    def test_garbage_p2p(self):
        port = self.nodes["alice"].p2p_port
        with socket.create_connection(("127.0.0.1", port), 2) as sock:
            sock.sendall(b"\x00\x01garbage")
        with socket.create_connection(("127.0.0.1", port), 2) as sock:
            sock.sendall(
                struct.pack("!I", frame.MAX_FRAME + 1) + b"x"
            )
        with socket.create_connection(("127.0.0.1", port), 2) as sock:
            frame.send_frame(
                sock, frame.MsgType.HELLO,
                frame.encode_json({"v": 1, "username": "mallory"}),
            )
            sock.recv(64)
        with socket.create_connection(("127.0.0.1", port), 2) as sock:
            frame.send_frame(
                sock, frame.MsgType.MSG,
                frame.encode_json({"id": "x", "sender": "bob",
                                   "text": "x", "ts": 1}),
            )
        text = "after-garbage-{}".format(time.time())
        self.nodes["bob"].send_to("alice", text)
        self.assertEqual(
            len(self.wait_for_text("alice", text)), 1
        )

    def test_auth_and_validation(self):
        for path, method in (
            ("/connect-peer", "POST"),
            ("/send-peer", "POST"),
            ("/broadcast-peer", "POST"),
            ("/inbox", "GET"),
        ):
            with self.subTest(path=path):
                status, _, _ = self.request(
                    "alice", method, path, cookie=False
                )
                self.assertEqual(status, 401)
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": ""},
        )
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": "x" * 4001},
        )
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "alice", "text": "hi"},
        )
        self.assertEqual(status, 400)
        status, _, _ = self.request(
            "alice", "POST", "/login",
            {"username": "bob", "password": DEMO["bob"]},
            cookie=False,
        )
        self.assertEqual(status, 409)

    def test_no_edit_routes(self):
        for method in ("PUT", "DELETE"):
            status, _, _ = self.request(
                "alice", method, "/inbox"
            )
            self.assertIn(status, (404, 405))

    def test_get_channels_only_member(self):
        own = "b4-own-{}".format(time.time())
        other = "b4-other-{}".format(time.time())
        self.tracker_client("alice").add_channel(own)
        self.tracker_client("carol").add_channel(other)
        channels = self.tracker_client("alice").get_channels()
        names = [c["name"] for c in channels]
        self.assertIn(own, names)
        self.assertNotIn(other, names)

    def test_z_down_peer(self):
        self.nodes["bob"].stop()
        self.nodes["alice"].disconnect("bob")
        status, _, _ = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": "after-down"},
        )
        self.assertEqual(status, 200)
        status, _, _ = self.request("alice", "GET", "/inbox")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
