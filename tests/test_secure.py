"""Unit and integration tests for the B9 secure channel."""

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
import urllib.error
import urllib.request

from apps.peer import create_peer_app
from core import auth
from core.file_transfer import sha256_bytes
from core.tracker_state import TrackerState
from p2p import frame, secure
from p2p.node import PeerError, PeerNode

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


def make_channels(key=b"k" * 32, nonce_a=b"a" * 16,
                  nonce_b=b"b" * 16):
    prk = secure.derive_prk(
        key, nonce_a, nonce_b, "alice", "bob"
    )
    return (
        secure.SecureChannel.from_prk(prk, True),
        secure.SecureChannel.from_prk(prk, False),
        prk,
    )


class SecureUnitTest(unittest.TestCase):
    def test_round_trip_sizes(self):
        alice, bob, _ = make_channels()
        cases = [
            b"",
            b"x",
            b"y" * 65536,
            b"z" * secure.MAX_PLAINTEXT,
        ]
        for payload in cases:
            raw = alice.encrypt(frame.MsgType.MSG, payload)
            length = struct.unpack("!I", raw[:4])[0]
            self.assertEqual(
                length, 1 + len(payload) + secure.TAG_SIZE
            )
            out = bob.decrypt(frame.MsgType.MSG, raw[5:])
            self.assertEqual(out, payload)

    def test_round_trip_all_types(self):
        alice, bob, _ = make_channels()
        for msg_type in frame.MsgType:
            raw = alice.encrypt(msg_type, b"payload")
            self.assertEqual(
                bob.decrypt(msg_type, raw[5:]), b"payload"
            )

    def test_ciphertext_differs_and_counter(self):
        alice, bob, prk = make_channels()
        first = alice.encrypt(frame.MsgType.MSG, b"same")
        second = alice.encrypt(frame.MsgType.MSG, b"same")
        self.assertNotEqual(first, second)
        self.assertEqual(alice._send_counter, 2)
        salt = secure.derive_direction(prk, "ab")["salt"]
        nonces = {
            secure.nonce_for(salt, index)
            for index in range(10000)
        }
        self.assertEqual(len(nonces), 10000)

    def test_bit_flips_rejected(self):
        alice, _, _ = make_channels()
        raw = alice.encrypt(frame.MsgType.MSG, b"hello")
        for bit in range(len(raw) * 8):
            mutated = bytearray(raw)
            mutated[bit // 8] ^= 1 << (bit % 8)
            if bit < 32:
                self._length_bit_rejected(bytes(mutated))
                continue
            _, bob, _ = make_channels()
            with self.assertRaises(
                (secure.SecureError, ValueError)
            ):
                bob.decrypt(mutated[4], bytes(mutated[5:]))

    def _length_bit_rejected(self, raw):
        left, right = socket.socketpair()
        try:
            left.sendall(raw)
            left.close()
            try:
                incoming = frame.read_frame(right)
                _, bob, _ = make_channels()
                bob.decrypt(
                    incoming.msg_type, incoming.payload
                )
                self.fail("mutated length accepted")
            except (frame.FrameError, secure.SecureError):
                pass
        finally:
            right.close()

    def test_replay_missing_reorder(self):
        alice, bob, _ = make_channels()
        frames = [
            alice.encrypt(frame.MsgType.MSG, str(i).encode())
            for i in range(3)
        ]
        self.assertEqual(
            bob.decrypt(frame.MsgType.MSG, frames[0][5:]),
            b"0",
        )
        with self.assertRaises(secure.BadMac):
            bob.decrypt(frame.MsgType.MSG, frames[0][5:])

        alice, bob, _ = make_channels()
        frames = [
            alice.encrypt(frame.MsgType.MSG, str(i).encode())
            for i in range(3)
        ]
        bob.decrypt(frame.MsgType.MSG, frames[0][5:])
        with self.assertRaises(secure.BadMac):
            bob.decrypt(frame.MsgType.MSG, frames[2][5:])

        alice, bob, _ = make_channels()
        frames = [
            alice.encrypt(frame.MsgType.MSG, str(i).encode())
            for i in range(3)
        ]
        with self.assertRaises(secure.BadMac):
            bob.decrypt(frame.MsgType.MSG, frames[1][5:])

    def test_wrong_and_reverse_keys(self):
        alice, bob, _ = make_channels()
        raw = alice.encrypt(frame.MsgType.MSG, b"secret")
        _, other, _ = make_channels(key=b"z" * 32)
        with self.assertRaises(secure.BadMac):
            other.decrypt(frame.MsgType.MSG, raw[5:])
        with self.assertRaises(secure.BadMac):
            alice.decrypt(frame.MsgType.MSG, raw[5:])

    def test_key_derivation(self):
        key = b"k" * 32
        one = secure.derive_prk(
            key, b"a" * 16, b"b" * 16, "alice", "bob"
        )
        two = secure.derive_prk(
            key, b"a" * 16, b"b" * 16, "alice", "bob"
        )
        self.assertEqual(one, two)
        other = secure.derive_prk(
            key, b"a" * 16, b"c" * 16, "alice", "bob"
        )
        self.assertNotEqual(one, other)
        state = TrackerState()
        self.assertEqual(
            state.session_key("alice", "bob"),
            state.session_key("bob", "alice"),
        )
        self.assertNotEqual(
            state.session_key("alice", "bob"),
            state.session_key("alice", "carol"),
        )

    def test_max_plaintext_guard(self):
        alice, _, _ = make_channels()
        with self.assertRaises(frame.FrameTooLarge):
            alice.encrypt(
                frame.MsgType.MSG,
                b"x" * (secure.MAX_PLAINTEXT + 1),
            )


class Relay:
    """TCP relay that records bytes and can tamper or replay."""

    def __init__(self, host, port):
        self.target = (host, port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(50)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._lock = threading.Lock()
        self.captured = bytearray()
        self.tamper_client = False
        self.tamper_server = False
        self.tamper_server_all = False
        self.replay_client = False
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, daemon=True
        )
        self._thread.start()

    def reset(self):
        with self._lock:
            self.captured.clear()
        self.tamper_client = False
        self.tamper_server = False
        self.tamper_server_all = False
        self.replay_client = False

    def snapshot(self):
        with self._lock:
            return bytes(self.captured)

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1)

    def _loop(self):
        while not self._stop.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle, args=(client,), daemon=True
            ).start()

    def _handle(self, client):
        try:
            upstream = socket.create_connection(self.target, 3)
        except OSError:
            client.close()
            return
        up = threading.Thread(
            target=self._pipe,
            args=(client, upstream, True),
            daemon=True,
        )
        down = threading.Thread(
            target=self._pipe,
            args=(upstream, client, False),
            daemon=True,
        )
        up.start()
        down.start()
        up.join()
        down.join()
        for sock in (client, upstream):
            try:
                sock.close()
            except OSError:
                pass

    @staticmethod
    def _flip(data):
        buf = bytearray(data)
        buf[-1] ^= 1
        return bytes(buf)

    def _pipe(self, src, dst, client_to_server):
        try:
            while not self._stop.is_set():
                data = src.recv(65536)
                if not data:
                    break
                if client_to_server:
                    with self._lock:
                        self.captured.extend(data)
                    if self.tamper_client:
                        self.tamper_client = False
                        data = self._flip(data)
                elif self.tamper_server or self.tamper_server_all:
                    if not self.tamper_server_all:
                        self.tamper_server = False
                    data = self._flip(data)
                dst.sendall(data)
                if client_to_server and self.replay_client:
                    self.replay_client = False
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass


class SecureIntegrationTest(unittest.TestCase):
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
        tracker_url = "http://127.0.0.1:{}".format(
            cls.tracker_port
        )
        cls.nodes = {}
        cls.http_ports = {}
        cls.cookies = {}
        for name in NAMES:
            http_port = _free_port()
            p2p_port = _free_port()
            node = PeerNode(
                "127.0.0.1", http_port, p2p_port, tracker_url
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
            node = cls.nodes[name]
            node.login(name, DEMO[name])
            token = node.sessions.create(name)
            cls.cookies[name] = "{}={}".format(
                node.cookie_name, token
            )
        cls.relay = Relay(
            "127.0.0.1", cls.nodes["bob"].p2p_port
        )
        cls.nodes["bob"].tracker.submit_info(
            cls.nodes["bob"].http_port, cls.relay.port
        )

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "relay", None) is not None:
            cls.relay.stop()
        for node in getattr(cls, "nodes", {}).values():
            node.stop()
        cls.tracker.terminate()
        try:
            cls.tracker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.tracker.kill()
            cls.tracker.wait()
        cls.tmp.cleanup()

    @staticmethod
    def _request_port(port, method, path, body=None, cookie=None):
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

    def request(self, name, method, path, body=None):
        return self._request_port(
            self.http_ports[name], method, path, body,
            self.cookies[name],
        )

    def tracker_login(self, name):
        status, headers, body = self._request_port(
            self.tracker_port, "POST", "/login",
            {"username": name, "password": DEMO[name]},
        )
        self.assertEqual(status, 200, body)
        raw = headers.get("Set-Cookie", "")
        return raw.split(";", 1)[0]

    def tracker_key(self, cookie, peer, caller=None):
        payload = {"peer": peer}
        if caller is not None:
            payload["caller"] = caller
        status, _, body = self._request_port(
            self.tracker_port, "POST", "/session-key",
            payload, cookie,
        )
        return status, body

    def wait_text(self, name, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            messages = self.nodes[name].inbox()["messages"]
            hits = [
                message for message in messages
                if message["text"] == text
            ]
            if hits:
                return hits
            time.sleep(0.02)
        self.fail("timeout waiting for {} at {}".format(text, name))

    def wait_until(self, predicate, timeout=3.0,
                   message="condition"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("timeout waiting for " + message)

    def wait_status(self, name, transfer_id, timeout=60):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = self.nodes[name].file_status(transfer_id)
            if last and last["state"] in ("done", "failed"):
                return last
            time.sleep(0.02)
        self.fail("timeout waiting for {}: {}".format(
            transfer_id, last))

    def count(self, name, prefix):
        messages = self.nodes[name].inbox()["messages"]
        return len([
            message for message in messages
            if message["text"].startswith(prefix)
        ])

    def test_a_mitm_plaintext_hidden(self):
        alice = self.nodes["alice"]
        alice.connect("bob")
        self.relay.reset()
        text = "BI-MAT-12345"
        alice.send_to("bob", text)
        self.wait_text("bob", text)
        captured = self.relay.snapshot()
        self.assertGreater(len(captured), 0)
        self.assertNotIn(text.encode("ascii"), captured)

    def test_b_tamper_closes_and_recovers(self):
        alice = self.nodes["alice"]
        bob = self.nodes["bob"]
        carol = self.nodes["carol"]
        alice.connect("bob")
        self.relay.reset()
        bob.bad_mac = 0
        bob.bad_frame = 0
        self.relay.tamper_client = True
        try:
            alice.send_to("bob", "tamper-message")
        except PeerError:
            pass
        self.wait_until(
            lambda: bob.bad_mac + bob.bad_frame > 0,
            message="tamper stats",
        )
        carol.send_to("alice", "carol-still-ok")
        self.wait_text("alice", "carol-still-ok")
        alice.disconnect("bob")
        alice.send_to("bob", "after-tamper")
        self.wait_text("bob", "after-tamper")

    def test_c_replay_rejected(self):
        alice = self.nodes["alice"]
        bob = self.nodes["bob"]
        alice.connect("bob")
        self.relay.reset()
        bob.bad_mac = 0
        bob.bad_frame = 0
        self.relay.replay_client = True
        try:
            alice.send_to("bob", "replay-message")
        except PeerError:
            pass
        self.wait_until(
            lambda: bob.bad_mac + bob.bad_frame > 0,
            message="replay stats",
        )
        alice.disconnect("bob")
        alice.send_to("bob", "after-replay")
        self.wait_text("bob", "after-replay")

    def test_d_bad_proof_returns_502(self):
        alice = self.nodes["alice"]
        alice.disconnect("bob")
        self.relay.reset()
        self.relay.tamper_server_all = True
        status, _, body = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": "bad-proof"},
        )
        self.assertEqual(status, 502, body)
        self.relay.tamper_server_all = False
        alice.disconnect("bob")
        alice.send_to("bob", "after-proof")
        self.wait_text("bob", "after-proof")

    def test_e_forged_and_plaintext_rejected(self):
        bob = self.nodes["bob"]
        with socket.create_connection(
            ("127.0.0.1", bob.p2p_port), 3
        ) as sock:
            frame.send_frame(
                sock, frame.MsgType.HELLO,
                frame.encode_json({"v": 1, "username": "alice"}),
            )
            reply = frame.read_frame(sock)
            self.assertEqual(reply.msg_type, frame.MsgType.ERROR)

        nonce = b"n" * 16
        fake_prk = secure.derive_prk(
            b"z" * 32, nonce, b"m" * 16, "alice", "bob"
        )
        fake = secure.SecureChannel.from_prk(fake_prk, True)
        with socket.create_connection(
            ("127.0.0.1", bob.p2p_port), 3
        ) as sock:
            frame.send_frame(
                sock, frame.MsgType.HELLO,
                frame.encode_json({
                    "v": 2,
                    "username": "alice",
                    "nonce": nonce.hex(),
                }),
            )
            ack = frame.read_frame(sock)
            self.assertEqual(ack.msg_type, frame.MsgType.HELLO_ACK)
            sock.sendall(fake.encrypt(
                frame.MsgType.MSG,
                frame.encode_json({"text": "fake"}),
            ))
            self.assertEqual(sock.recv(1), b"")

        with socket.create_connection(
            ("127.0.0.1", bob.p2p_port), 3
        ) as sock:
            frame.send_frame(
                sock, frame.MsgType.HELLO,
                frame.encode_json({
                    "v": 2,
                    "username": "alice",
                    "nonce": (b"p" * 16).hex(),
                }),
            )
            frame.read_frame(sock)
            frame.send_frame(
                sock, frame.MsgType.MSG,
                frame.encode_json({"text": "plain"}),
            )
            self.assertEqual(sock.recv(1), b"")

        self.assertGreaterEqual(bob.bad_mac, 1)
        self.assertGreaterEqual(bob.bad_frame, 1)
        alice = self.nodes["alice"]
        alice.disconnect("bob")
        alice.send_to("bob", "valid-after-forged")
        self.wait_text("bob", "valid-after-forged")

    def test_f_concurrent_and_ping(self):
        alice = self.nodes["alice"]
        bob = self.nodes["bob"]
        carol = self.nodes["carol"]
        for sender, target in (
            ("alice", "bob"),
            ("bob", "alice"),
            ("carol", "bob"),
        ):
            self.nodes[sender].connect(target)
        alice.bad_mac = 0
        alice.bad_frame = 0
        bob.bad_mac = 0
        bob.bad_frame = 0
        errors = []

        def worker(sender, target, prefix):
            node = self.nodes[sender]
            try:
                for index in range(50):
                    node.send_to(
                        target,
                        "{}-{}".format(prefix, index),
                    )
                    if index % 10 == 0:
                        connection = node._ensure_connection(
                            target
                        )
                        connection.send(
                            frame.MsgType.PING, b""
                        )
            except Exception as exc:
                errors.append((sender, repr(exc)))

        threads = [
            threading.Thread(
                target=worker,
                args=(sender, target, prefix),
                daemon=True,
            )
            for sender, target, prefix in (
                ("alice", "bob", "a2b"),
                ("bob", "alice", "b2a"),
                ("carol", "bob", "c2b"),
            )
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(errors, [])
        self.wait_until(
            lambda: self.count("bob", "a2b-") == 50
            and self.count("bob", "c2b-") == 50
            and self.count("alice", "b2a-") == 50,
            timeout=10,
            message="concurrent messages",
        )
        self.assertEqual(bob.bad_mac, 0)
        self.assertEqual(bob.bad_frame, 0)
        self.assertEqual(self.count("bob", "a2b-"), 50)
        self.assertEqual(self.count("bob", "c2b-"), 50)
        self.assertEqual(self.count("alice", "b2a-"), 50)

    def test_g_file_5mb_encrypted(self):
        alice = self.nodes["alice"]
        bob = self.nodes["bob"]
        data = b"f" * (5 * 1024 * 1024)
        started = time.time()
        transfer_id = alice.send_file(
            "bob", "secure5.bin", data
        )
        info = self.wait_status("alice", transfer_id)
        self.assertEqual(info["state"], "done")
        path, _ = bob.download_path(transfer_id)
        try:
            with open(path, "rb") as handle:
                received = handle.read()
            self.assertEqual(
                sha256_bytes(received), sha256_bytes(data)
            )
        finally:
            if path and os.path.exists(path):
                os.unlink(path)


    def test_h_session_key_identity(self):
        status, _, _ = self._request_port(
            self.tracker_port, "POST", "/session-key",
            {"peer": "bob"},
        )
        self.assertEqual(status, 401)
        alice_cookie = self.tracker_login("alice")
        bob_cookie = self.tracker_login("bob")
        status, _ = self.tracker_key(alice_cookie, "nobody")
        self.assertEqual(status, 404)
        status, body = self.tracker_key(alice_cookie, "bob")
        self.assertEqual(status, 200)
        ab = json.loads(body)["key"]
        status, body = self.tracker_key(bob_cookie, "alice")
        self.assertEqual(status, 200)
        ba = json.loads(body)["key"]
        self.assertEqual(ab, ba)
        status, body = self.tracker_key(alice_cookie, "carol")
        ac = json.loads(body)["key"]
        self.assertNotEqual(ab, ac)
        status, body = self.tracker_key(bob_cookie, "carol")
        bc = json.loads(body)["key"]
        self.assertNotEqual(ac, bc)
        status, body = self.tracker_key(
            alice_cookie, "carol", caller="bob"
        )
        self.assertEqual(json.loads(body)["key"], ac)

    def test_i_http_send_reconnects_after_dead_connection(self):
        alice = self.nodes["alice"]
        old = alice.connect("bob")
        old.sock.close()
        time.sleep(0.1)
        text = "http-after-dead-{}".format(time.time())
        status, _, body = self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.assertEqual(status, 200, body)
        self.wait_text("bob", text)
        self.assertIsNot(alice._outgoing.get("bob"), old)

    def test_j_broadcast_continues_after_one_peer_fails(self):
        alice = self.nodes["alice"]
        original = alice._send_payload

        def send_or_fail(target, msg_type, payload):
            if target == "bob":
                raise PeerError("down", status=502)
            return original(target, msg_type, payload)

        text = "broadcast-partial-{}".format(time.time())
        with mock.patch.object(
            alice, "_send_payload", side_effect=send_or_fail
        ):
            status, _, body = self.request(
                "alice", "POST", "/broadcast-peer",
                {"text": text},
            )
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertIn("bob", [item["peer"]
                              for item in result["failed"]])
        self.assertIn("carol", result["delivered"])
        self.wait_text("carol", text)

    def test_z_logout_clears_key_cache(self):
        alice = self.nodes["alice"]
        alice.connect("bob")
        self.assertIn("bob", alice._session_keys)
        alice.logout()
        self.assertEqual(alice._session_keys, {})


if __name__ == "__main__":
    unittest.main()
