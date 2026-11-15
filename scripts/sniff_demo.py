#!/usr/bin/env python3
"""DEMO ONLY: show P2P frames as ciphertext through a TCP relay."""

import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from apps.peer import create_peer_app
from core import auth
from p2p.node import PeerNode

NAMES = ("alice", "bob")
DEMO = {name: name + "-demo" for name in NAMES}
MARKER = "BI-MAT-12345"


def free_port():
    """Return one currently free localhost TCP port."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_http(port, timeout=5.0):
    """Wait until a localhost TCP port accepts a connection."""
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


class Relay:
    """Record client-to-server bytes while forwarding both ways."""

    def __init__(self, target):
        self.target = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(10)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.lock = threading.Lock()
        self.captured = bytearray()
        self.stop_event = threading.Event()
        self.thread = threading.Thread(
            target=self._loop, daemon=True
        )
        self.thread.start()

    def stop(self):
        """Stop the relay thread and close its listener socket."""
        self.stop_event.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=1)

    def snapshot(self):
        """Return a immutable copy of captured client-to-server bytes."""
        with self.lock:
            return bytes(self.captured)

    def _loop(self):
        while not self.stop_event.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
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

    def _pipe(self, src, dst, client_to_server):
        try:
            while not self.stop_event.is_set():
                data = src.recv(65536)
                if not data:
                    break
                if client_to_server:
                    with self.lock:
                        self.captured.extend(data)
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass


def frames_from(raw):
    """Split captured bytes into complete ``(type, payload)`` frames."""
    frames = []
    offset = 0
    while offset + 5 <= len(raw):
        length = struct.unpack("!I", raw[offset:offset + 4])[0]
        end = offset + 4 + length
        if length < 1 or end > len(raw):
            break
        frames.append((raw[offset + 4], raw[offset + 5:end]))
        offset = end
    return frames


def main():
    """Run the two-peer relay demo and print frame observations."""
    print("[sniff] DEMO ONLY: educational AEAD, not production crypto.")
    print("[sniff] Key material is never printed.")
    tmp = tempfile.TemporaryDirectory()
    nodes = {}
    relay = None
    tracker = None
    try:
        users_path = os.path.join(tmp.name, "users.json")
        users = {
            name: {"password": auth.hash_password(DEMO[name])}
            for name in NAMES
        }
        with open(users_path, "w", encoding="utf-8") as handle:
            json.dump(users, handle)
        tracker_port = free_port()
        env = dict(os.environ)
        env["TRACKER_USERS"] = users_path
        tracker = subprocess.Popen(
            [sys.executable, "-u", "start_tracker.py",
             "--server-ip", "127.0.0.1",
             "--server-port", str(tracker_port)],
            cwd=ROOT, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
        )
        wait_http(tracker_port)
        tracker_url = "http://127.0.0.1:{}".format(tracker_port)
        for name in NAMES:
            http_port = free_port()
            p2p_port = free_port()
            node = PeerNode(
                "127.0.0.1", http_port, p2p_port, tracker_url
            )
            node.start_listener()
            app = create_peer_app(node)
            app.prepare_address("127.0.0.1", http_port)
            threading.Thread(
                target=app.run, daemon=True
            ).start()
            nodes[name] = node
            wait_http(http_port)
        for name in NAMES:
            nodes[name].login(name, DEMO[name])
        relay = Relay(
            ("127.0.0.1", nodes["bob"].p2p_port)
        )
        nodes["bob"].tracker.submit_info(
            nodes["bob"].http_port, relay.port
        )
        nodes["alice"].connect("bob")
        nodes["alice"].send_to("bob", MARKER)
        deadline = time.time() + 5
        while time.time() < deadline:
            messages = nodes["bob"].inbox()["messages"]
            if any(
                message["text"] == MARKER
                for message in messages
            ):
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("bob did not receive the message")
        raw = relay.snapshot()
        frames = frames_from(raw)
        encrypted = [
            (msg_type, body)
            for msg_type, body in frames
            if msg_type != 0x01 and msg_type != 0x02
        ]
        print("[sniff] captured bytes: {}".format(len(raw)))
        print("[sniff] frames: {}".format(
            ", ".join(
                "0x{:02x}/{}B".format(msg_type, len(body))
                for msg_type, body in frames
            )
        ))
        if encrypted:
            msg_type, body = encrypted[0]
            print("[sniff] first encrypted frame type=0x{:02x}, "
                  "body={}B".format(msg_type, len(body)))
            print("[sniff] hex: {}".format(body.hex(" ")))
        print("[sniff] marker visible in captured bytes: {}".format(
            MARKER.encode("ascii") in raw
        ))
        print("[sniff] see docs/PROTOCOL.md 9.2 for a fixed example.")
    finally:
        if relay is not None:
            relay.stop()
        for node in nodes.values():
            node.stop()
        if tracker is not None:
            tracker.terminate()
            try:
                tracker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                tracker.kill()
                tracker.wait()
        tmp.cleanup()


if __name__ == "__main__":
    main()
