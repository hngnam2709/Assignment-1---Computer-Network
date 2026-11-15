"""HTTP handshake tests for the sample app."""

import json
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from daemon.httpadapter import HttpAdapter

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "start_sampleapp.py"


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
    raise RuntimeError("server did not start")


class HttpPingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.proc = subprocess.Popen(
            [
                sys.executable,
                "-u",
                str(SERVER),
                "--server-ip",
                "127.0.0.1",
                "--server-port",
                str(cls.port),
            ],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        _wait_ready(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait()
        if cls.proc.stdout is not None:
            cls.proc.stdout.close()

    def _get(self, path):
        url = "http://127.0.0.1:{}{}".format(self.port, path)
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def test_ping(self):
        status, headers, body = self._get("/ping")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("Content-Type"), "application/json")
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertEqual(data["msg"], "pong")
        self.assertEqual(headers.get("Content-Length"), str(len(body)))

    def test_not_found(self):
        status, _, _ = self._get("/khong-ton-tai")
        self.assertEqual(status, 404)

    def test_garbage_then_ping(self):
        with socket.create_connection(("127.0.0.1", self.port), 2) as sock:
            sock.sendall(b"NOT HTTP\r\n\r\n")
            sock.recv(100)
        status, _, body = self._get("/ping")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["msg"], "pong")


class HttpAdapterLimitsTest(unittest.TestCase):
    def test_partial_request_times_out(self):
        server, client = socket.socketpair()
        adapter = HttpAdapter(
            "127.0.0.1", 0, server, ("127.0.0.1", 0), {}
        )
        adapter.REQUEST_TIMEOUT = 0.2
        thread = threading.Thread(
            target=adapter.handle_client,
            args=(server, ("127.0.0.1", 0), {}),
            daemon=True,
        )
        thread.start()
        thread.join(1.0)
        try:
            self.assertFalse(thread.is_alive())
        finally:
            client.close()

    def test_broken_pipe_is_logged_not_raised(self):
        server, client = socket.socketpair()
        client.sendall(b"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
        client.close()
        adapter = HttpAdapter(
            "127.0.0.1", 0, server, ("127.0.0.1", 0), {}
        )
        adapter.REQUEST_TIMEOUT = 0.5
        adapter.handle_client(
            server, ("127.0.0.1", 0), {}
        )


if __name__ == "__main__":
    unittest.main()
