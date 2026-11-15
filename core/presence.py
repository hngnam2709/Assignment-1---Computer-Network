"""UDP presence: tracker listener and peer heartbeat client."""

import hashlib
import hmac
import json
import secrets
import socket
import threading
import time

DEFAULT_UDP_PORT = 9001
MAX_DATAGRAM = 512
HB_INTERVAL = 5.0
PRESENCE_SKEW = 30
DISCOVER_TIMEOUT = 1.0


def new_hb_key():
    """Return a fresh 32-byte heartbeat key as hex."""
    return secrets.token_hex(32)


def presence_mac(key_hex, username, seq, ts, kind):
    """Return the hex HMAC for one presence datagram."""
    key = bytes.fromhex(key_hex)
    message = "{}|{}|{}|{}".format(
        username, seq, ts, kind
    ).encode("utf-8")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_presence_mac(key_hex, username, seq, ts, kind, value):
    """Compare a supplied MAC in constant time."""
    if not isinstance(value, str):
        return False
    try:
        expected = presence_mac(key_hex, username, seq, ts, kind)
    except ValueError:
        return False
    return hmac.compare_digest(expected, value)


def encode_datagram(message):
    """Encode one presence datagram, rejecting oversized payloads."""
    data = json.dumps(
        message, separators=(",", ":")
    ).encode("utf-8")
    if len(data) > MAX_DATAGRAM:
        raise ValueError("presence datagram too large")
    return data


def decode_datagram(data):
    """Decode one datagram and validate the common envelope."""
    if len(data) > MAX_DATAGRAM:
        raise ValueError("presence datagram too large")
    try:
        message = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ValueError("invalid presence datagram")
    if not isinstance(message, dict):
        raise ValueError("invalid presence datagram")
    if message.get("v") != 1:
        raise ValueError("bad presence version")
    return message


class PresenceServer:
    """Single-thread UDP listener owned by the tracker."""

    def __init__(self, state, ip="0.0.0.0", port=DEFAULT_UDP_PORT,
                 http_url=None):
        self.state = state
        self.ip = ip
        self.http_url = http_url
        self._stop = threading.Event()
        self._thread = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ip, int(port)))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]

    def start(self):
        """Start the listener thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop, daemon=True
        )
        self._thread.start()

    def stop(self):
        """Stop the listener and close its socket."""
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle(data, addr)
            except (ValueError, TypeError, OSError):
                continue

    def handle(self, data, addr):
        """Process one datagram; invalid datagrams are dropped."""
        try:
            message = decode_datagram(data)
        except ValueError:
            return
        kind = message.get("t")
        if kind == "discover":
            self._reply_discover(addr)
            return
        if kind not in ("hb", "bye"):
            return
        username = message.get("user")
        seq = message.get("seq")
        ts = message.get("ts")
        mac = message.get("mac")
        if not isinstance(username, str) or not username:
            return
        if type(seq) is not int or type(ts) is not int:
            return
        key = self.state.hb_key_for(username)
        if key is None:
            return
        if not verify_presence_mac(
                key, username, seq, ts, kind, mac):
            return
        self.state.accept_presence(
            username, addr[0], seq, ts, kind
        )

    def _reply_discover(self, addr):
        reply = {
            "v": 1,
            "t": "discover_reply",
            "http_url": self.http_url,
            "udp_port": self.port,
        }
        try:
            self.sock.sendto(encode_datagram(reply), addr)
        except OSError:
            pass


class PresenceClient:
    """Peer-side UDP heartbeat sender."""

    def __init__(self, host, port, username, hb_key,
                 interval=HB_INTERVAL):
        self.host = host
        self.port = int(port)
        self.username = username
        self.hb_key = hb_key
        self.interval = interval
        self.seq = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None
        self._stopped = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("", 0))
        self.sock.settimeout(1.0)

    def start(self):
        """Start sending heartbeats every ``interval`` seconds."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._loop, daemon=True
        )
        self._thread.start()

    def _loop(self):
        while not self._stop.wait(self.interval):
            self.send_heartbeat()

    def _send(self, kind):
        with self._lock:
            self.seq += 1
            seq = self.seq
        ts = int(time.time())
        message = {
            "v": 1,
            "t": kind,
            "user": self.username,
            "seq": seq,
            "ts": ts,
            "mac": presence_mac(
                self.hb_key, self.username, seq, ts, kind
            ),
        }
        try:
            self.sock.sendto(
                encode_datagram(message), (self.host, self.port)
            )
        except OSError:
            return False
        return True

    def send_heartbeat(self):
        """Send one authenticated heartbeat."""
        return self._send("hb")

    def send_bye(self):
        """Send one authenticated goodbye."""
        return self._send("bye")

    def stop(self, send_bye=True):
        """Stop the thread and optionally announce going offline."""
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        if send_bye:
            self.send_bye()
        self._stop.set()
        if (self._thread is not None
                and self._thread.is_alive()
                and self._thread is not threading.current_thread()):
            self._thread.join(timeout=2)
        try:
            self.sock.close()
        except OSError:
            pass

    @staticmethod
    def discover(host, port=DEFAULT_UDP_PORT, timeout=DISCOVER_TIMEOUT):
        """Broadcast a discovery probe and return the tracker reply."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.2)
        targets = [(host, int(port)), ("255.255.255.255", int(port))]
        try:
            for target in targets:
                try:
                    sock.sendto(
                        encode_datagram({"v": 1, "t": "discover"}),
                        target,
                    )
                except OSError:
                    continue
            deadline = time.time() + max(0.0, timeout)
            while time.time() < deadline:
                try:
                    data, _ = sock.recvfrom(2048)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    reply = decode_datagram(data)
                except ValueError:
                    continue
                if reply.get("t") == "discover_reply":
                    return reply
        finally:
            sock.close()
        return None
