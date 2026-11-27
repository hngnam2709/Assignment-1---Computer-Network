#!/usr/bin/env python3
"""Run a multi-process local-network simulation for CO3094."""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import auth

PEER_TTL = 15.0
LOGIN_TIMEOUT = 20.0


class PortAllocator:
    """Allocate free localhost TCP or UDP ports from a base."""

    def __init__(self, base, kind):
        self.next = max(1024, int(base))
        self.kind = kind
        self.used = set()
        self.lock = threading.Lock()

    def get(self):
        """Return one unused port."""
        with self.lock:
            for port in range(self.next, self.next + 3000):
                if port > 65535:
                    break
                if port in self.used:
                    continue
                sock = socket.socket(socket.AF_INET, self.kind)
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    continue
                finally:
                    sock.close()
                self.used.add(port)
                self.next = port + 1
                return port
        raise RuntimeError("no free port from {}".format(self.next))


def _request(port, method, path, payload=None, cookie=None,
             timeout=10):
    """Send one JSON HTTP request and return (status, headers, body)."""
    data = None if payload is None else json.dumps(payload).encode()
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
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def wait_ping(port, timeout=LOGIN_TIMEOUT):
    """Wait until the peer or tracker /ping endpoint answers 200."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            status, _, body = _request(port, "GET", "/ping", timeout=1)
            if status == 200:
                return
            last = "status {}".format(status)
        except (OSError, urllib.error.URLError) as exc:
            last = str(exc)
        time.sleep(0.05)
    raise RuntimeError("port {} not ready: {}".format(port, last))


def wait_until(predicate, timeout, label):
    """Poll a predicate until it returns a truthy value."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(0.1)
    raise RuntimeError("timeout waiting for {}: {}".format(label, last))


def login(port, username, password):
    """Log in to a peer or tracker and return its cookie."""
    status, headers, body = _request(
        port, "POST", "/login",
        {"username": username, "password": password},
    )
    if status != 200:
        raise RuntimeError("login {} failed: {} {}".format(
            username, status, body
        ))
    return headers.get("Set-Cookie", "").split(";", 1)[0]


def start_tracker(port, udp_port, users_path, log_path):
    """Start one tracker subprocess and wait for /ping."""
    env = dict(os.environ)
    env["TRACKER_USERS"] = users_path
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-u", str(ROOT / "start_tracker.py"),
         "--server-ip", "127.0.0.1",
         "--server-port", str(port),
         "--udp-port", str(udp_port)],
        cwd=str(ROOT), env=env,
        stdout=log, stderr=subprocess.STDOUT,
    )
    try:
        wait_ping(port)
    except Exception:
        proc.terminate()
        proc.wait(timeout=5)
        log.close()
        raise
    return proc, log


def start_peer(name, http_port, p2p_port, tracker_url, workdir):
    """Start one peer subprocess and wait for /ping."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    proc = subprocess.Popen(
        [sys.executable, "-u", str(ROOT / "start_peer.py"),
         "--ip", "127.0.0.1",
         "--http-port", str(http_port),
         "--p2p-port", str(p2p_port),
         "--tracker-url", tracker_url],
        cwd=workdir, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )
    try:
        wait_ping(http_port)
    except Exception:
        proc.terminate()
        proc.wait(timeout=5)
        raise
    return proc


def inbox(port, cookie):
    """Return the peer inbox message list."""
    status, _, body = _request(port, "GET", "/inbox", cookie=cookie)
    if status != 200:
        raise RuntimeError("inbox {}: {}".format(status, body))
    return json.loads(body)["messages"]


def wait_messages(port, cookie, marker, expected, timeout=20):
    """Wait for exactly the expected incoming marker messages."""
    def check():
        messages = inbox(port, cookie)
        found = [
            message for message in messages
            if message["direction"] == "in"
            and message["text"].startswith(marker)
        ]
        return found if len(found) == expected else None

    return wait_until(check, timeout, "messages on " + marker)


def wait_file(port, cookie, transfer_id, timeout=30):
    """Wait for one transfer to finish and return its status."""
    def check():
        status, _, body = _request(
            port, "GET", "/file-status?id=" + transfer_id,
            cookie=cookie,
        )
        if status != 200:
            return None
        info = json.loads(body)
        return info if info["state"] in ("done", "failed") else None

    return wait_until(check, timeout, "file " + transfer_id)


def _seed_users(path, count):
    """Create temporary demo users without touching db/users.json."""
    users = {}
    for index in range(count):
        username = "user{:02d}".format(index)
        users[username] = {
            "password": auth.hash_password("pass{}".format(index))
        }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(users, handle)
    return [
        ("user{:02d}".format(index), "pass{}".format(index))
        for index in range(count)
    ]


def _stop(proc):
    """Terminate a process and wait for it."""
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _port_closed(port):
    """Return True when no TCP listener accepts on a port."""
    try:
        with socket.create_connection(
            ("127.0.0.1", port), timeout=0.3
        ):
            return False
    except OSError:
        return True


def _run(n, port_base):
    """Run the full simulation and return timing rows."""
    if n < 3:
        raise ValueError("--peers must be >= 3")
    tcp = PortAllocator(port_base, socket.SOCK_STREAM)
    udp = PortAllocator(port_base + 6000, socket.SOCK_DGRAM)
    tracker_port = tcp.get()
    udp_port = udp.get()
    timings = []
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="co3094-sim-") as tmp:
        users_path = os.path.join(tmp, "users.json")
        credentials = _seed_users(users_path, n)
        tracker_url = "http://127.0.0.1:{}".format(tracker_port)
        tracker_log = os.path.join(tmp, "tracker.log")
        tracker, log_handle = start_tracker(
            tracker_port, udp_port, users_path, tracker_log
        )
        peers = []
        try:
            for index in range(n):
                workdir = os.path.join(tmp, "peer{:02d}".format(index))
                os.makedirs(workdir)
                http_port = tcp.get()
                p2p_port = tcp.get()
                proc = start_peer(
                    credentials[index][0], http_port, p2p_port,
                    tracker_url, workdir,
                )
                peers.append({
                    "name": credentials[index][0],
                    "password": credentials[index][1],
                    "http": http_port,
                    "p2p": p2p_port,
                    "proc": proc,
                    "cookie": None,
                })
            timings.append(("startup", time.monotonic() - started))

            step = time.monotonic()
            with ThreadPoolExecutor(max_workers=n) as pool:
                cookies = list(pool.map(
                    lambda peer: login(
                        peer["http"], peer["name"], peer["password"]
                    ),
                    peers,
                ))
            for peer, cookie in zip(peers, cookies):
                peer["cookie"] = cookie
            tracker_cookie = login(
                tracker_port, "user00", "pass0"
            )
            wait_until(
                lambda: set(
                    item["username"] for item in json.loads(
                        _request(
                            tracker_port, "GET", "/get-list",
                            cookie=tracker_cookie,
                        )[2]
                    )["peers"]
                ) == set(peer["name"] for peer in peers),
                LOGIN_TIMEOUT, "peer registry",
            )
            timings.append(("login+submit", time.monotonic() - step))

            step = time.monotonic()
            run_id = str(os.getpid())
            broadcast = {}
            for index, peer in enumerate(peers):
                marker = "sim-b-{}-{:02d}".format(run_id, index)
                broadcast[peer["name"]] = marker
            with ThreadPoolExecutor(max_workers=n) as pool:
                results = list(pool.map(
                    lambda item: _request(
                        item[1]["http"], "POST", "/broadcast-peer",
                        {"text": broadcast[item[1]["name"]]},
                        item[1]["cookie"],
                    )[0],
                    enumerate(peers),
                ))
            if any(status != 200 for status in results):
                raise RuntimeError("broadcast failed: {}".format(results))
            for peer in peers:
                marker = "sim-b-{}-".format(run_id)
                messages = wait_messages(
                    peer["http"], peer["cookie"], marker, n - 1
                )
                texts = [message["text"] for message in messages]
                if len(set(texts)) != len(texts):
                    raise RuntimeError("duplicate broadcast message")
            timings.append(("broadcast", time.monotonic() - step))

            step = time.monotonic()
            unicast = {}
            for index, peer in enumerate(peers):
                target = peers[(index + 1) % n]
                marker = "sim-u-{}-{:02d}".format(run_id, index)
                unicast[marker] = target
                status, _, body = _request(
                    peer["http"], "POST", "/send-peer",
                    {"target": target["name"], "text": marker},
                    peer["cookie"],
                )
                if status != 200:
                    raise RuntimeError("unicast failed: {}".format(body))
            for marker, target in unicast.items():
                wait_until(
                    lambda marker=marker, target=target: any(
                        message["direction"] == "in"
                        and message["text"] == marker
                        for message in inbox(
                            target["http"], target["cookie"]
                        )
                    ),
                    10, "unicast to " + target["name"],
                )
                for peer in peers:
                    found = [
                        message for message in inbox(
                            peer["http"], peer["cookie"]
                        )
                        if message["direction"] == "in"
                        and message["text"] == marker
                    ]
                    expected = 1 if peer["name"] == target["name"] else 0
                    if len(found) != expected:
                        raise RuntimeError(
                            "unicast {} on {}: {}".format(
                                marker, peer["name"], len(found)
                            )
                        )
            timings.append(("unicast", time.monotonic() - step))

            step = time.monotonic()
            data = b"x" * (2 * 1024 * 1024)
            payload = {
                "target": peers[1]["name"],
                "filename": "simulation.bin",
                "size": len(data),
                "data_b64": base64.b64encode(data).decode("ascii"),
            }
            status, _, body = _request(
                peers[0]["http"], "POST", "/upload", payload,
                peers[0]["cookie"],
            )
            if status != 200:
                raise RuntimeError("upload failed: {}".format(body))
            transfer_id = json.loads(body)["transfer_id"]
            info = wait_file(
                peers[0]["http"], peers[0]["cookie"], transfer_id
            )
            if info["state"] != "done":
                raise RuntimeError("file status: {}".format(info))
            status, _, downloaded = _request(
                peers[1]["http"], "GET",
                "/download?id=" + transfer_id, cookie=peers[1]["cookie"],
            )
            if status != 200:
                raise RuntimeError("download: {}".format(status))
            if hashlib.sha256(downloaded).digest() != hashlib.sha256(
                data
            ).digest():
                raise RuntimeError("file sha256 mismatch")
            timings.append(("file 2MB", time.monotonic() - step))

            step = time.monotonic()
            log_handle.flush()
            with open(tracker_log, encoding="utf-8") as handle:
                tracker_text = handle.read()
            for marker in list(broadcast.values()) + list(unicast):
                if marker in tracker_text:
                    raise RuntimeError(
                        "tracker logged chat content " + marker
                    )
            timings.append((
                "relay recipients + redacted log",
                time.monotonic() - step,
            ))

            step = time.monotonic()
            victim = peers[-1]
            victim["proc"].kill()
            victim["proc"].wait(timeout=5)
            wait_until(
                lambda: victim["name"] not in {
                    item["username"] for item in json.loads(
                        _request(
                            tracker_port, "GET", "/get-list",
                            cookie=tracker_cookie,
                        )[2]
                    )["peers"]
                },
                PEER_TTL + 5, "peer offline after kill",
            )
            wait_until(
                lambda: peers[1]["name"] in {
                    item["username"] for item in json.loads(
                        _request(
                            tracker_port, "GET", "/get-list",
                            cookie=tracker_cookie,
                        )[2]
                    )["peers"]
                },
                7, "surviving peer heartbeat",
            )
            status, _, body = _request(
                peers[0]["http"], "POST", "/send-peer",
                {"target": peers[1]["name"], "text": "alive-check"},
                peers[0]["cookie"],
            )
            if status != 200:
                raise RuntimeError(
                    "surviving peer failed: {} {}".format(status, body)
                )
            timings.append(("kill+offline", time.monotonic() - step))

            step = time.monotonic()
            for peer in peers:
                _stop(peer["proc"])
            _stop(tracker)
            log_handle.close()
            for peer in peers:
                if not _port_closed(peer["http"]):
                    raise RuntimeError(
                        "peer port still open: {}".format(peer["http"])
                    )
            if not _port_closed(tracker_port):
                raise RuntimeError("tracker port still open")
            timings.append(("cleanup", time.monotonic() - step))
            return timings, time.monotonic() - started
        finally:
            for peer in peers:
                _stop(peer["proc"])
            _stop(tracker)
            log_handle.close()


def main():
    """Parse arguments, run the simulation and print timings."""
    parser = argparse.ArgumentParser(prog="simulate")
    parser.add_argument("--peers", type=int, default=10)
    parser.add_argument("--port-base", type=int, default=19000)
    args = parser.parse_args()
    try:
        timings, total = _run(args.peers, args.port_base)
    except Exception as exc:
        print("simulate: FAIL | {}".format(exc))
        return 1
    for name, elapsed in timings:
        print("PASS {} {:.3f}s".format(name, elapsed))
    print("simulate: PASS | N={} | total={:.3f}s".format(
        args.peers, total
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
