"""Unit and integration tests for B7 file transfer."""

import base64
import builtins
import errno
import hashlib
import json
import os
import random
import socket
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
from core.file_transfer import (
    MAX_FILE,
    MAX_NAME,
    FileTransfer,
    safe_name,
    send_batches,
    sha256_bytes,
    sha256_file,
    split_chunks,
)
from p2p.node import PeerNode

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
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("port {} did not open".format(port))


class FileCoreTest(unittest.TestCase):
    def test_chunks_hash(self):
        data = b"abcdefghij"
        chunks = split_chunks(data, chunk_size=4)
        self.assertEqual([len(c) for c in chunks], [4, 4, 2])
        self.assertEqual(b"".join(chunks), data)
        self.assertEqual(
            sha256_bytes(data), hashlib.sha256(data).hexdigest()
        )

    def test_file_hash(self):
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.write(b"hello")
        handle.close()
        try:
            self.assertEqual(
                sha256_file(handle.name), sha256_bytes(b"hello")
            )
        finally:
            os.unlink(handle.name)

    def test_window(self):
        log = []

        def send_chunk(index):
            log.append(("s", index))

        def read_ack(acked):
            log.append(("a", acked))
            return acked + 1

        send_batches(send_chunk, read_ack, 20, window=8)
        first_ack = next(
            i for i, item in enumerate(log) if item[0] == "a"
        )
        self.assertEqual(first_ack, 8)
        self.assertEqual(
            len([item for item in log if item[0] == "s"]), 20
        )

    def test_progress(self):
        item = FileTransfer("t", "x.bin", 100, "h", "out")
        item.transferred = 50
        self.assertEqual(item.progress()["progress_pct"], 50.0)

    def test_safe_name_never_path(self):
        cases = {
            "../../x": "x",
            "a/b": "b",
            "C:\\x": "x",
            "": "file.bin",
            ".": "file.bin",
            "..": "file.bin",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                name = safe_name(raw)
                self.assertEqual(name, expected)
                self.assertEqual(os.path.basename(name), name)
                self.assertNotIn("/", name)
                self.assertNotIn("\\", name)
        long_name = safe_name("a" * 300)
        self.assertLessEqual(len(long_name), MAX_NAME)
        item = FileTransfer(
            "tid", "../../x", 1, "h", "in", "alice", "bob"
        )
        self.assertEqual(item.filename, "x")


class FileTransferTest(unittest.TestCase):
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

    def upload(self, sender, target, filename, data,
               sha256=None):
        payload = {
            "target": target,
            "filename": filename,
            "size": len(data),
            "data_b64": base64.b64encode(data).decode("ascii"),
        }
        if sha256 is not None:
            payload["sha256"] = sha256
        return self.request(sender, "POST", "/upload", payload)

    def status(self, name, transfer_id):
        status, _, body = self.request(
            name, "GET", "/file-status?id=" + transfer_id
        )
        if status != 200:
            return None
        return json.loads(body)

    def wait_status(self, name, transfer_id, timeout=20):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = self.status(name, transfer_id)
            if last and last["state"] in ("done", "failed"):
                return last
            time.sleep(0.05)
        self.fail("timeout waiting for {}: {}".format(
            transfer_id, last))

    def wait_text(self, name, text, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, _, body = self.request(name, "GET", "/inbox")
            if status == 200:
                hits = [
                    m for m in json.loads(body)["messages"]
                    if m["text"] == text
                ]
                if hits:
                    return hits
            time.sleep(0.02)
        self.fail("timeout waiting for text on " + name)

    def test_upload_download(self):
        data = b"x" * (2 * 1024 * 1024 + 123)
        status, _, body = self.upload(
            "alice", "bob", "test.bin", data
        )
        self.assertEqual(status, 200)
        transfer_id = json.loads(body)["transfer_id"]
        info = self.wait_status("alice", transfer_id)
        self.assertEqual(info["state"], "done")
        self.assertEqual(info["progress_pct"], 100.0)
        hits = self.wait_text("bob", "[file] test.bin")
        self.assertEqual(hits[0]["id"], transfer_id)
        sender_hits = self.wait_text("alice", "[file] test.bin")
        self.assertEqual(sender_hits[0]["id"], transfer_id)
        status, headers, payload = self.request(
            "bob", "GET", "/download?id=" + transfer_id
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, data)
        self.assertIn(
            "attachment", headers.get("Content-Disposition", "")
        )
        self.assertEqual(
            sha256_bytes(payload), sha256_bytes(data)
        )

    def test_sender_progress_advances_on_chunk_ack(self):
        data = b"p" * (2 * 1024 * 1024 + 17)
        ack_seen = threading.Event()
        release = threading.Event()

        def observed_batches(send_chunk, read_ack, total, window=8):
            def observed_ack(acked):
                next_chunk = read_ack(acked)
                if acked == 0:
                    ack_seen.set()
                    release.wait(5)
                return next_chunk

            return send_batches(
                send_chunk, observed_ack, total, window=window
            )

        try:
            with mock.patch(
                "p2p.node.send_batches", side_effect=observed_batches
            ):
                status, _, body = self.upload(
                    "alice", "bob", "progress.bin", data
                )
                self.assertEqual(status, 200)
                transfer_id = json.loads(body)["transfer_id"]
                self.assertTrue(ack_seen.wait(5))
                info = self.status("alice", transfer_id)
                self.assertEqual(info["state"], "sending")
                self.assertGreater(info["progress_pct"], 0.0)
                self.assertLess(info["progress_pct"], 100.0)
                release.set()
                final = self.wait_status("alice", transfer_id)
                self.assertEqual(final["state"], "done")
                self.assertEqual(final["progress_pct"], 100.0)
        finally:
            release.set()

    def test_no_hol(self):
        data = b"y" * (8 * 1024 * 1024)
        status, _, body = self.upload(
            "alice", "bob", "hol.bin", data
        )
        self.assertEqual(status, 200)
        transfer_id = json.loads(body)["transfer_id"]
        text = "hol-chat-{}".format(time.time())
        started = time.time()
        self.request(
            "alice", "POST", "/send-peer",
            {"target": "bob", "text": text},
        )
        self.wait_text("bob", text, timeout=2)
        self.assertLess(time.time() - started, 1.5)
        self.wait_status("alice", transfer_id)

    def test_too_large(self):
        status, _, _ = self.request(
            "alice", "POST", "/upload",
            {
                "target": "bob",
                "filename": "big.bin",
                "size": MAX_FILE + 1,
                "data_b64": "",
            },
        )
        self.assertEqual(status, 413)

    def test_boundary_uploads(self):
        cases = (
            ("one.bin", b"a"),
            ("chunk.bin", b"b" * 65536),
            ("chunk1.bin", b"c" * 65537),
            ("odd.bin", b"d" * (2 * 65536 + 123)),
        )
        for filename, data in cases:
            with self.subTest(filename=filename):
                status, _, body = self.upload(
                    "alice", "bob", filename, data
                )
                self.assertEqual(status, 200)
                transfer_id = json.loads(body)["transfer_id"]
                info = self.wait_status("alice", transfer_id)
                self.assertEqual(info["state"], "done")
                status, _, payload = self.request(
                    "bob", "GET", "/download?id=" + transfer_id
                )
                self.assertEqual(status, 200)
                self.assertEqual(sha256_bytes(payload),
                                 sha256_bytes(data))

    def test_five_megabyte_seeded_binary(self):
        data = random.Random(1234).randbytes(5 * 1024 * 1024)
        status, _, body = self.upload(
            "alice", "bob", "seed5m.bin", data
        )
        self.assertEqual(status, 200)
        transfer_id = json.loads(body)["transfer_id"]
        info = self.wait_status("alice", transfer_id)
        self.assertEqual(info["state"], "done")
        status, _, payload = self.request(
            "bob", "GET", "/download?id=" + transfer_id
        )
        self.assertEqual(status, 200)
        self.assertEqual(sha256_bytes(payload), sha256_bytes(data))

    def test_empty_upload_rejected(self):
        status, _, _ = self.upload("alice", "bob", "empty.bin", b"")
        self.assertEqual(status, 400)

    def test_file_access_only_sender_and_receiver(self):
        data = b"private"
        status, _, body = self.upload(
            "alice", "bob", "private.bin", data
        )
        self.assertEqual(status, 200)
        transfer_id = json.loads(body)["transfer_id"]
        self.assertEqual(
            self.wait_status("alice", transfer_id)["state"], "done"
        )
        status, _, _ = self.request(
            "carol", "GET", "/file-status?id=" + transfer_id
        )
        self.assertEqual(status, 404)
        status, _, _ = self.request(
            "carol", "GET", "/download?id=" + transfer_id
        )
        self.assertEqual(status, 404)
        status, _, payload = self.request(
            "bob", "GET", "/download?id=" + transfer_id
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload, data)

    def test_disk_full_fails_both_and_cleans_part(self):
        data = b"d" * 100000
        real_open = builtins.open

        def fake_open(path, mode="r", *args, **kwargs):
            if "a" in mode:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, mode, *args, **kwargs)

        with mock.patch("p2p.node.open", side_effect=fake_open):
            status, _, body = self.upload(
                "alice", "bob", "diskfull.bin", data
            )
            self.assertEqual(status, 200, body)
            transfer_id = json.loads(body)["transfer_id"]
            sender = self.wait_status("alice", transfer_id)
            self.assertEqual(sender["state"], "failed")
            receiver = self.nodes["bob"].file_status(transfer_id)
            self.assertIsNotNone(receiver)
            self.assertEqual(receiver["state"], "failed")
        part = os.path.join(
            "db", "incoming", transfer_id + ".part"
        )
        self.assertFalse(os.path.exists(part))
        self.assertIsNotNone(self.nodes["bob"]._listener)

    def test_bad_sha(self):
        data = b"z" * 100000
        status, _, body = self.upload(
            "alice", "bob", "bad.bin", data, sha256="0" * 64
        )
        self.assertEqual(status, 200)
        transfer_id = json.loads(body)["transfer_id"]
        info = self.wait_status("alice", transfer_id)
        self.assertEqual(info["state"], "failed")

    def test_bad_request(self):
        for payload in (
            {"filename": "x", "size": 1, "data_b64": ""},
            {"target": "bob", "filename": "x", "size": 0,
             "data_b64": ""},
        ):
            with self.subTest(payload=payload):
                status, _, _ = self.request(
                    "alice", "POST", "/upload", payload
                )
                self.assertEqual(status, 400)

    def test_no_cookie(self):
        for path, method in (
            ("/upload", "POST"),
            ("/file-status?id=x", "GET"),
            ("/download?id=x", "GET"),
        ):
            with self.subTest(path=path):
                status, _, _ = self.request(
                    "alice", method, path, {}, cookie=False
                )
                self.assertEqual(status, 401)

    def test_ui_static(self):
        with open(os.path.join(ROOT, "www", "index.html"),
                  encoding="utf-8") as handle:
            html = handle.read()
        with open(os.path.join(ROOT, "static", "js", "chat.js"),
                  encoding="utf-8") as handle:
            script = handle.read()
        for marker in (
            "file-input", "file-upload", "file-progress",
            "file-status",
        ):
            self.assertIn(marker, html)
        self.assertNotIn("innerHTML", script)
        self.assertNotIn("innerHTML", html)


if __name__ == "__main__":
    unittest.main()
