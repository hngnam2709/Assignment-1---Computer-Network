"""B8 tests: UDP presence, encrypted reconnect and stale-key refresh."""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from core import auth
from core.file_transfer import sha256_bytes
from core.presence import (
    PresenceClient,
    PresenceServer,
    presence_mac,
)
from core.tracker_state import TrackerState
from p2p import frame, secure
from p2p.node import PeerConnection, PeerNode

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("alice", "bob")
DEMO = {name: name + "-demo" for name in NAMES}


def _free_udp_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _free_tcp_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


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


def _send(sock, port, message):
    data = json.dumps(message, separators=(",", ":")).encode()
    sock.sendto(data, ("127.0.0.1", port))


def _hb(key, username="alice", seq=1, ts=None, kind="hb"):
    ts = int(time.time()) if ts is None else ts
    return {
        "v": 1,
        "t": kind,
        "user": username,
        "seq": seq,
        "ts": ts,
        "mac": presence_mac(key, username, seq, ts, kind),
    }


class PresenceUnitTest(unittest.TestCase):
    def setUp(self):
        self.state = TrackerState(peer_ttl=15)
        self.key = self.state.submit_info(
            "alice", "127.0.0.1", 8000, 8001
        )
        self.server = PresenceServer(
            self.state, "127.0.0.1", 0,
            "http://127.0.0.1:9000",
        )
        self.server.start()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(1.0)

    def tearDown(self):
        self.server.stop()
        self.sock.close()

    def wait(self, predicate, timeout=1.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return False

    def test_discover_reply_has_no_key(self):
        _send(self.sock, self.server.port, {"v": 1, "t": "discover"})
        data, _ = self.sock.recvfrom(2048)
        reply = json.loads(data.decode())
        self.assertEqual(reply["t"], "discover_reply")
        self.assertEqual(reply["udp_port"], self.server.port)
        self.assertEqual(reply["http_url"], "http://127.0.0.1:9000")
        self.assertNotIn("hb_key", reply)

    def test_client_discover(self):
        reply = PresenceClient.discover(
            "127.0.0.1", self.server.port, timeout=1.0
        )
        self.assertIsNotNone(reply)
        self.assertEqual(reply["t"], "discover_reply")
        self.assertEqual(reply["udp_port"], self.server.port)

    def test_broadcast_discovery_best_effort(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.3)
        try:
            try:
                sock.sendto(
                    json.dumps({"v": 1, "t": "discover"}).encode(),
                    ("255.255.255.255", self.server.port),
                )
            except OSError as exc:
                self.skipTest("broadcast unavailable: {}".format(exc))
            try:
                data, _ = sock.recvfrom(2048)
            except socket.timeout:
                self.skipTest(
                    "broadcast reply not observable in this environment"
                )
            reply = json.loads(data.decode())
            self.assertEqual(reply["t"], "discover_reply")
        finally:
            sock.close()

    def test_valid_hb_and_bye(self):
        _send(self.sock, self.server.port, _hb(self.key, seq=1))
        self.assertTrue(self.wait(
            lambda: len(self.state.get_peers()) == 1
        ))
        self.assertNotIn("hb_key", self.state.get_peers()[0])
        _send(
            self.sock, self.server.port,
            _hb(self.key, seq=2, kind="bye"),
        )
        self.assertTrue(self.wait(
            lambda: len(self.state.get_peers()) == 0
        ))

    def test_bad_mac_stale_seq_and_old_ts_are_ignored(self):
        now = int(time.time())
        _send(self.sock, self.server.port, _hb(self.key, seq=1))
        self.assertTrue(self.wait(
            lambda: self.state._udp_seq.get("alice") == 1
        ))
        bad = _hb(self.key, seq=2)
        bad["mac"] = "00" * 32
        _send(self.sock, self.server.port, bad)
        _send(
            self.sock, self.server.port,
            _hb(self.key, seq=1),
        )
        _send(
            self.sock, self.server.port,
            _hb(self.key, seq=3, ts=now - 60),
        )
        time.sleep(0.1)
        self.assertEqual(self.state._udp_seq.get("alice"), 1)
        _send(self.sock, self.server.port, _hb(self.key, seq=2))
        self.assertTrue(self.wait(
            lambda: self.state._udp_seq.get("alice") == 2
        ))

    def test_wrong_ip_and_oversized_datagrams(self):
        self.state.submit_info("bob", "10.0.0.1", 8000, 8001)
        bob_key = self.state.hb_key_for("bob")
        self.state.logout("bob")
        _send(self.sock, self.server.port, _hb(bob_key, "bob", 1))
        time.sleep(0.1)
        self.assertFalse(any(
            peer["username"] == "bob"
            for peer in self.state.get_peers()
        ))
        self.sock.sendto(b"{" + b"x" * 600, ("127.0.0.1", self.server.port))
        _send(self.sock, self.server.port, _hb(self.key, seq=1))
        self.assertTrue(self.wait(
            lambda: len(self.state.get_peers()) == 1
        ))

    def test_ttl_marks_peer_offline(self):
        state = TrackerState(peer_ttl=15)
        state.submit_info("alice", "127.0.0.1", 8000, 8001, now=100)
        self.assertEqual(len(state.get_peers(now=110)), 1)
        self.assertEqual(len(state.get_peers(now=116)), 0)

    def test_presence_client_heartbeat_and_bye(self):
        self.state.logout("alice")
        client = PresenceClient(
            "127.0.0.1", self.server.port, "alice", self.key,
            interval=0.05,
        )
        client.start()
        try:
            self.assertTrue(self.wait(
                lambda: len(self.state.get_peers()) == 1
            ))
        finally:
            client.stop(send_bye=True)
        self.assertTrue(self.wait(
            lambda: len(self.state.get_peers()) == 0
        ), "bye did not mark peer offline")


class ResilienceIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.users_path = os.path.join(cls.tmp.name, "users.json")
        users = {
            name: {"password": auth.hash_password(DEMO[name])}
            for name in NAMES
        }
        with open(cls.users_path, "w", encoding="utf-8") as handle:
            json.dump(users, handle)
        cls.tracker_port = _free_tcp_port()
        cls.udp_port = _free_udp_port()
        cls.tracker = cls.start_tracker()
        tracker_url = "http://127.0.0.1:{}".format(
            cls.tracker_port
        )
        cls.nodes = {}
        for name in NAMES:
            node = PeerNode(
                "127.0.0.1",
                _free_tcp_port(),
                _free_tcp_port(),
                tracker_url,
                tracker_udp_port=cls.udp_port,
                ping_interval=0.1,
                ping_timeout=0.5,
            )
            node.start_listener()
            node.login(name, DEMO[name])
            cls.nodes[name] = node
        cls.alice = cls.nodes["alice"]
        cls.bob = cls.nodes["bob"]

    @classmethod
    def start_tracker(cls):
        env = dict(os.environ)
        env["TRACKER_USERS"] = cls.users_path
        proc = subprocess.Popen(
            [sys.executable, "-u", "start_tracker.py",
             "--server-ip", "127.0.0.1",
             "--server-port", str(cls.tracker_port),
             "--udp-port", str(cls.udp_port)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        _wait_http(cls.tracker_port)
        return proc

    @classmethod
    def tearDownClass(cls):
        for node in getattr(cls, "nodes", {}).values():
            node.stop()
        cls.tracker.terminate()
        try:
            cls.tracker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.tracker.kill()
            cls.tracker.wait()
        cls.tmp.cleanup()

    def wait_text(self, name, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for message in self.nodes[name].inbox()["messages"]:
                if message["text"] == text:
                    return
            time.sleep(0.02)
        self.fail("timeout waiting for {}".format(text))

    def test_login_uses_tracker_udp_port(self):
        self.assertEqual(
            self.alice.hb_key_udp_port, self.udp_port
        )
        self.assertIsNotNone(self.alice.presence)
        self.assertIsNone(self.alice._heartbeat_thread)

    def test_udp_failure_falls_back_to_http_heartbeat(self):
        node = PeerNode(
            "127.0.0.1", _free_tcp_port(), _free_tcp_port(),
            "http://127.0.0.1:{}".format(self.tracker_port),
            heartbeat_interval=10,
        )
        node.username = "alice"
        node.hb_key = "00" * 32
        node.hb_key_udp_port = 1
        with mock.patch(
            "p2p.node.PresenceClient",
            side_effect=OSError("no udp"),
        ):
            node._start_heartbeat()
        try:
            self.assertIsNone(node.presence)
            self.assertIsNotNone(node._heartbeat_thread)
            self.assertTrue(node._heartbeat_thread.is_alive())
        finally:
            node.stop()

    def test_connection_threads_join(self):
        before = len(threading.enumerate())
        self.alice.connect("bob")
        self.alice.disconnect("bob")
        deadline = time.time() + 2
        while (time.time() < deadline
               and len(threading.enumerate()) > before + 2):
            time.sleep(0.02)
        self.assertLessEqual(
            len(threading.enumerate()), before + 2
        )

    def test_ping_timeout_removes_outgoing(self):
        self.alice.disconnect("bob")
        left, right = socket.socketpair()
        prk = secure.derive_prk(
            b"k" * 32, b"a" * 16, b"b" * 16, "alice", "bob"
        )
        client = secure.SecureChannel.from_prk(prk, True)
        connection = PeerConnection(
            "bob", left, client,
            ping_interval=0.05, ping_timeout=0.1,
            on_dead=self.alice._connection_dead,
        )
        self.alice._outgoing["bob"] = connection
        connection.start()

        def drain():
            try:
                while right.recv(65536):
                    pass
            except OSError:
                pass

        threading.Thread(target=drain, daemon=True).start()
        deadline = time.time() + 2
        while time.time() < deadline and "bob" in self.alice._outgoing:
            time.sleep(0.01)
        try:
            self.assertNotIn("bob", self.alice._outgoing)
            self.assertFalse(connection.alive)
        finally:
            connection.close()
            right.close()

    def test_sender_marks_peer_lost(self):
        data = b"lost"
        transfer_id = "b8-peer-lost"
        item = self.alice._new_transfer(
            transfer_id, "lost.bin", len(data),
            sha256_bytes(data), "out",
            sender=self.alice.username, receiver="bob",
        )
        peer = {
            "username": "bob",
            "ip": "127.0.0.1",
            "p2p_port": _free_tcp_port(),
        }
        self.alice._send_file_thread(
            peer, "bob", transfer_id, "lost.bin",
            data, sha256_bytes(data),
        )
        self.assertEqual(item.state, "failed")
        self.assertEqual(item.error, "peer_lost")

    def test_ping_thread_uses_encrypted_connection(self):
        connection = self.alice.connect("bob")
        before = connection.last_pong
        time.sleep(0.4)
        self.assertTrue(connection.alive)
        self.assertGreater(connection.last_pong, before)

    def test_encrypted_connection_reconnects_after_kill(self):
        old = self.alice.connect("bob")
        old.sock.close()
        time.sleep(0.1)
        replacement = self.alice._ensure_connection("bob")
        self.assertIsNot(replacement, old)
        self.alice.send_to("bob", "after-kill")
        self.wait_text("bob", "after-kill")

    def test_interrupted_encrypted_file_cleans_part(self):
        transfer_id = "b8-interrupted-file"
        part = os.path.join(
            "db", "incoming", transfer_id + ".part"
        )
        sock = socket.create_connection(
            ("127.0.0.1", self.bob.p2p_port), 3
        )
        try:
            channel = self.alice._handshake(sock, "bob")
            channel.send(
                sock, frame.MsgType.FILE_META,
                frame.encode_json({
                    "transfer_id": transfer_id,
                    "filename": "interrupted.bin",
                    "size": 10,
                    "sha256": "",
                }),
            )
            channel.send(
                sock, frame.MsgType.FILE_CHUNK,
                struct.pack("!I", 0) + b"x" * 10,
            )
            deadline = time.time() + 2
            while time.time() < deadline and not os.path.exists(part):
                time.sleep(0.01)
            self.assertTrue(os.path.exists(part))
        finally:
            sock.close()
        deadline = time.time() + 2
        while time.time() < deadline and os.path.exists(part):
            time.sleep(0.01)
        self.assertFalse(os.path.exists(part))
        status = self.bob.file_status(transfer_id)
        self.assertIsNotNone(status)
        self.assertEqual(status["state"], "failed")

    def test_stale_part_is_removed_on_startup(self):
        name = "stale-b8.part"
        path = os.path.join("db", "incoming", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(b"partial")
        PeerNode(
            "127.0.0.1", _free_tcp_port(), _free_tcp_port(),
            "http://127.0.0.1:{}".format(self.tracker_port),
        )
        self.assertFalse(os.path.exists(path))

    def test_tracker_restart_refreshes_stale_session_key(self):
        self.alice.connect("bob")
        self.alice.send_to("bob", "before-restart")
        self.wait_text("bob", "before-restart")
        self.assertIn("bob", self.alice._session_keys)
        self.alice.disconnect("bob")
        self.alice.presence.stop(send_bye=False)
        self.bob.presence.stop(send_bye=False)
        self.tracker.kill()
        self.tracker.wait(timeout=5)
        type(self).tracker = type(self).start_tracker()
        for node in (self.alice, self.bob):
            name = node.username
            self.assertTrue(
                node.tracker.login(name, DEMO[name])
            )
            node.tracker.submit_info(
                node.http_port, node.p2p_port
            )
        self.alice.connect("bob")
        self.alice.send_to("bob", "after-restart")
        self.wait_text("bob", "after-restart")
