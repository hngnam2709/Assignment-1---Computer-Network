"""Integration tests for the Host-based proxy."""

import http.client
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Backend:
    """Minimal HTTP backend that reports its port and echoes input."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._message = threading.Event()
        self._text = ""
        self._thread = threading.Thread(
            target=self._loop, daemon=True
        )
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle, args=(conn, addr), daemon=True
            ).start()

    def push(self, text):
        """Make a long-poll message available."""
        self._text = text
        self._message.set()

    def clear(self):
        """Reset long-poll state."""
        self._text = ""
        self._message.clear()

    def _handle(self, conn, addr):
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = conn.recv(65536)
            if not chunk:
                break
            raw += chunk
        head, _, body = raw.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
                break
        while len(body) < length:
            body += conn.recv(65536)
        host = b""
        client_ip = b""
        cookie = b""
        path = "/"
        for line in head.split(b"\r\n"):
            lower = line.lower()
            if lower.startswith(b"host:"):
                host = line.split(b":", 1)[1].strip()
            elif lower.startswith(b"x-client-ip:"):
                client_ip = line.split(b":", 1)[1].strip()
            elif lower.startswith(b"cookie:"):
                cookie = line.split(b":", 1)[1].strip()
        first = head.split(b"\r\n", 1)[0].split()
        if len(first) >= 2:
            path = first[1].decode("latin-1")
        path_only, _, query = path.partition("?")
        if path_only == "/inbox":
            wait = 0.0
            for pair in query.split("&"):
                key, _, value = pair.partition("=")
                if key == "wait":
                    try:
                        wait = float(value)
                    except ValueError:
                        wait = 0.0
            if self._message.wait(wait):
                payload = ("msg=" + self._text).encode("utf-8")
            else:
                payload = b"empty"
        elif path_only == "/login":
            payload = b'{"ok":true}'
        elif path_only == "/whoami":
            payload = (
                "ip={} header={} cookie={}".format(
                    addr[0],
                    client_ip.decode("latin-1"),
                    cookie.decode("latin-1"),
                )
            ).encode("utf-8")
        else:
            payload = (
                "backend={} host={} body={}".format(
                    self.port,
                    host.decode("latin-1"),
                    body.decode("latin-1"),
                )
            ).encode("utf-8")
        headers = [
            b"HTTP/1.1 200 OK",
            b"Content-Type: text/plain; charset=utf-8",
            b"X-Backend: " + str(self.port).encode(),
        ]
        if path_only == "/login":
            headers.append(
                b"Set-Cookie: sid=" + str(self.port).encode()
                + b"; HttpOnly; Path=/"
            )
        headers.append(
            b"Content-Length: " + str(len(payload)).encode()
        )
        headers.append(b"Connection: close")
        try:
            conn.sendall(
                b"\r\n".join(headers) + b"\r\n\r\n" + payload
            )
        except OSError:
            pass
        conn.close()

    def stop(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1)


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_port(port, timeout=5.0):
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


class ProxyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backend1 = Backend()
        cls.backend2 = Backend()
        cls.backend3 = Backend()
        cls.proxy_port = _free_port()
        cls.config = tempfile.NamedTemporaryFile(
            mode="w", suffix=".conf", delete=False
        )
        cls.config.write(
            'host "app1.local" {{\n'
            "    proxy_pass http://127.0.0.1:{};\n"
            "}}\n"
            'host "app2.local" {{\n'
            "    proxy_pass http://127.0.0.1:{};\n"
            "    proxy_pass http://127.0.0.1:{};\n"
            "    dist_policy round-robin\n"
            "}}\n".format(
                cls.backend1.port,
                cls.backend2.port,
                cls.backend3.port,
            )
        )
        cls.config.close()
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", "start_proxy.py",
             "--server-ip", "127.0.0.1",
             "--server-port", str(cls.proxy_port),
             "--config", cls.config.name],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        _wait_port(cls.proxy_port)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait()
        for backend in (
            cls.backend1, cls.backend2, cls.backend3
        ):
            backend.stop()
        os.unlink(cls.config.name)

    def request_headers(self, host, path="/", body=None,
                        headers=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.proxy_port, timeout=10
        )
        all_headers = {"Host": host, "Connection": "close"}
        if headers:
            all_headers.update(headers)
        method = "POST" if body is not None else "GET"
        conn.request(method, path, body=body, headers=all_headers)
        response = conn.getresponse()
        pairs = response.getheaders()
        data = response.read()
        status = response.status
        conn.close()
        return status, pairs, data

    def request(self, host, path="/", body=None, headers=None):
        status, pairs, data = self.request_headers(
            host, path, body, headers
        )
        return status, dict(pairs), data

    def test_host_routing(self):
        status, headers, body = self.request("app1.local")
        self.assertEqual(status, 200)
        self.assertEqual(
            headers["X-Backend"], str(self.backend1.port)
        )
        self.assertIn(b"host=app1.local", body)
        status, _, _ = self.request("app2.local")
        self.assertEqual(status, 200)

    def test_round_robin(self):
        values = []
        for _ in range(4):
            _, headers, _ = self.request("app2.local")
            values.append(headers["X-Backend"])
        self.assertEqual(
            set(values),
            {str(self.backend2.port), str(self.backend3.port)},
        )
        for first, second in zip(values, values[1:]):
            self.assertNotEqual(first, second)

    def test_post_body(self):
        status, headers, body = self.request(
            "app2.local",
            "/echo",
            body=b'{"x":1}',
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        self.assertIn(b"host=app2.local", body)
        self.assertIn(b'body={"x":1}', body)

    def test_longpoll_through_proxy(self):
        self.backend1.clear()
        timer = threading.Timer(
            0.5, self.backend1.push, args=("hello",)
        )
        timer.start()
        started = time.time()
        status, _, body = self.request(
            "app1.local", "/inbox?since=0&wait=3"
        )
        elapsed = time.time() - started
        timer.cancel()
        self.assertEqual(status, 200)
        self.assertIn(b"msg=hello", body)
        self.assertLess(elapsed, 2.0)

        self.backend1.clear()
        started = time.time()
        status, _, body = self.request(
            "app1.local", "/inbox?since=0&wait=3"
        )
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertIn(b"empty", body)
        self.assertGreaterEqual(elapsed, 2.5)
        self.assertLess(elapsed, 5.0)

    def test_cookie_per_host_through_proxy(self):
        status, pairs, _ = self.request_headers(
            "app1.local", "/login", body=b'{"username":"alice"}'
        )
        self.assertEqual(status, 200)
        first = [
            value for key, value in pairs
            if key.lower() == "set-cookie"
        ]
        self.assertEqual(len(first), 1)
        self.assertIn("HttpOnly", first[0])
        self.assertIn("Path=/", first[0])

        status, pairs, _ = self.request_headers(
            "app2.local", "/login", body=b'{"username":"bob"}'
        )
        self.assertEqual(status, 200)
        second = [
            value for key, value in pairs
            if key.lower() == "set-cookie"
        ]
        self.assertEqual(len(second), 1)
        self.assertNotEqual(first[0], second[0])

        _, _, body1 = self.request(
            "app1.local", "/whoami",
            headers={"Cookie": "sid=one"},
        )
        _, _, body2 = self.request("app2.local", "/whoami")
        self.assertIn(b"cookie=sid=one", body1)
        self.assertIn(b"cookie=", body2)
        self.assertNotIn(b"sid=one", body2)

    def test_spoofed_client_ip_through_proxy(self):
        _, _, body = self.request(
            "app1.local", "/whoami",
            headers={"x-client-ip": "1.2.3.4"},
        )
        self.assertIn(b"ip=127.0.0.1", body)
        self.assertIn(b"header=1.2.3.4", body)
        self.assertNotIn(b"ip=1.2.3.4", body)

    def test_unknown_host(self):
        status, _, _ = self.request("nope.local")
        self.assertEqual(status, 404)

    def test_missing_host(self):
        with socket.create_connection(
            ("127.0.0.1", self.proxy_port), 2
        ) as sock:
            sock.sendall(
                b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n"
            )
            data = sock.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 400"))

    def test_garbage_then_valid(self):
        with socket.create_connection(
            ("127.0.0.1", self.proxy_port), 2
        ) as sock:
            sock.sendall(b"NOT HTTP\r\n\r\n")
            data = sock.recv(4096)
        self.assertTrue(data.startswith(b"HTTP/1.1 400"))
        status, _, _ = self.request("app1.local")
        self.assertEqual(status, 200)

    def test_z_backend_down(self):
        self.backend1.stop()
        status, _, _ = self.request("app1.local")
        self.assertEqual(status, 502)
        status, _, _ = self.request("app2.local")
        self.assertEqual(status, 200)


if __name__ == "__main__":
    unittest.main()
