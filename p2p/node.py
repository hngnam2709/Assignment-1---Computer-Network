"""Peer node: history, P2P listener and tracker client."""

import json
import logging
import os
import socket
import struct
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from core.auth import SessionStore
from core.presence import (
    DEFAULT_UDP_PORT,
    HB_INTERVAL,
    PresenceClient,
)
from core.file_transfer import (
    CHUNK_SIZE,
    MAX_FILE,
    FileTransfer,
    safe_name,
    send_batches,
    sha256_bytes,
    sha256_file,
    split_chunks,
)
from p2p import frame
from p2p import secure

logger = logging.getLogger(__name__)

MAX_TEXT = 4000
HISTORY = 500
HELLO_TIMEOUT = 3.0
HEARTBEAT_INTERVAL = 20.0
PING_INTERVAL = 20.0
PING_TIMEOUT = 30.0
TRANSFER_TIMEOUT = 60.0
SESSION_TTL = 1800


class PeerError(Exception):
    """A peer operation failed; ``status`` maps to an HTTP code."""

    def __init__(self, message, status=502):
        super().__init__(message)
        self.status = status


@dataclass
class Message:
    """One immutable message kept in the in-memory history."""

    seq: int
    id: str
    sender: str
    channel: object
    text: str
    ts: int
    direction: str
    to: object

    def as_dict(self):
        """Return the message as a JSON-ready dict."""
        return asdict(self)


def select_recipients(peers, channels, username, channel=None):
    """Choose broadcast recipients without touching the network."""
    if channel is not None:
        for item in channels:
            if item.get("name") == channel:
                return [
                    member
                    for member in item.get("members", [])
                    if member != username
                ]
        return []
    return [
        peer.get("username")
        for peer in peers
        if peer.get("username") != username
    ]


class TrackerClient:
    """Minimal HTTP client for the tracker REST API."""

    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self.cookie = None

    def _request(self, method, path, payload=None, timeout=5):
        data = None
        headers = {}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.cookie:
            headers["Cookie"] = self.cookie
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:
                raw = resp.read()
                body = json.loads(raw.decode("utf-8")) if raw else {}
                return resp.status, body, resp.headers
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                body = {}
            return exc.code, body, exc.headers
        except (urllib.error.URLError, OSError):
            raise PeerError("tracker unreachable", status=502)

    def login(self, username, password):
        """Log in to the tracker and remember its cookie."""
        status, _, headers = self._request(
            "POST",
            "/login",
            {"username": username, "password": password},
        )
        if status != 200:
            return False
        raw = headers.get("Set-Cookie", "")
        self.cookie = raw.split(";", 1)[0]
        return True

    def submit_info(self, http_port, p2p_port):
        """Publish this peer's ports and return the tracker info."""
        status, body, _ = self._request(
            "POST",
            "/submit-info",
            {"http_port": http_port, "p2p_port": p2p_port},
        )
        if status != 200:
            raise PeerError("submit-info failed", status=502)
        return body if isinstance(body, dict) else {}

    def get_list(self):
        """Return the tracker's online peers."""
        status, body, _ = self._request("GET", "/get-list")
        if status != 200:
            raise PeerError("get-list failed", status=502)
        return body.get("peers", [])

    def session_key(self, peer):
        """Fetch and decode the pairwise key for ``peer``."""
        status, body, _ = self._request(
            "POST", "/session-key", {"peer": peer}
        )
        if status != 200:
            raise PeerError("session-key failed", status=status)
        value = body.get("key")
        try:
            key = bytes.fromhex(value)
        except (TypeError, ValueError):
            raise PeerError("invalid session key", status=502)
        if len(key) != 32:
            raise PeerError("invalid session key", status=502)
        return key

    def get_channels(self):
        """Return channels the tracker thinks we belong to."""
        status, body, _ = self._request("GET", "/get-channels")
        if status != 200:
            raise PeerError("get-channels failed", status=502)
        return body.get("channels", [])

    def add_channel(self, name):
        """Create a channel and join it as the current user."""
        status, body, _ = self._request(
            "POST",
            "/add-list",
            {"type": "channel", "name": name},
        )
        if status != 200:
            raise PeerError("add-list failed", status=502)
        return body

    def relay(self, text, target=None, channel=None):
        """Ask the tracker to route one chat message."""
        payload = {"text": text}
        if target is not None:
            payload["target"] = target
        if channel is not None:
            payload["channel"] = channel
        status, body, _ = self._request("POST", "/relay", payload)
        if status != 200:
            message = body.get("error", "relay failed")
            raise PeerError(message, status=status)
        return body

    def relay_inbox(self, since=0, wait=2):
        """Long-poll the authenticated user's tracker relay queue."""
        path = "/relay-inbox?since={}&wait={}".format(since, wait)
        status, body, _ = self._request(
            "GET", path, timeout=max(5, wait + 2)
        )
        if status != 200:
            raise PeerError("relay inbox failed", status=status)
        return body

    def heartbeat(self):
        """Refresh this peer's last_seen on the tracker."""
        status, _, _ = self._request("POST", "/heartbeat", {})
        if status != 200:
            raise PeerError("heartbeat failed", status=502)

    def logout(self):
        """Log out on the tracker and forget its cookie."""
        status, _, _ = self._request("POST", "/logout", {})
        self.cookie = None
        if status != 200:
            raise PeerError("logout failed", status=502)


class PeerConnection:
    """One outgoing TCP connection with send lock and keepalive."""

    def __init__(self, username, sock, channel=None,
                 ping_interval=PING_INTERVAL,
                 ping_timeout=PING_TIMEOUT, on_dead=None):
        self.username = username
        self.sock = sock
        self.channel = channel
        self.lock = threading.Lock()
        self.ping_interval = ping_interval
        self.ping_timeout = ping_timeout
        self.on_dead = on_dead
        self.last_pong = time.monotonic()
        self._stop = threading.Event()
        self._pong = threading.Event()
        self._reader = None
        self._pinger = None

    @property
    def alive(self):
        """Return True until a reader, pinger or owner closes it."""
        return not self._stop.is_set() and self.sock.fileno() != -1

    def start(self):
        """Start the PONG reader and encrypted PING loop."""
        if self.channel is None:
            return
        self._reader = threading.Thread(
            target=self._read_loop, daemon=True
        )
        self._pinger = threading.Thread(
            target=self._ping_loop, daemon=True
        )
        self._reader.start()
        self._pinger.start()

    def send(self, msg_type, payload):
        """Send one encrypted frame under the connection send lock."""
        with self.lock:
            if self.channel is None:
                frame.send_frame(self.sock, msg_type, payload)
            else:
                self.channel.send(self.sock, msg_type, payload)

    def _read_loop(self):
        try:
            while not self._stop.is_set():
                incoming = frame.read_frame(self.sock)
                if incoming.msg_type in (
                    frame.MsgType.HELLO,
                    frame.MsgType.HELLO_ACK,
                ):
                    break
                self.channel.decrypt(
                    incoming.msg_type, incoming.payload
                )
                if incoming.msg_type == frame.MsgType.PONG:
                    self.last_pong = time.monotonic()
                    self._pong.set()
                elif incoming.msg_type == frame.MsgType.BYE:
                    break
                elif incoming.msg_type == frame.MsgType.ERROR:
                    logger.warning(
                        "peer %s sent ERROR", self.username
                    )
        except (OSError, frame.FrameError, ValueError,
                secure.SecureError):
            pass
        finally:
            self._dead()

    def _ping_loop(self):
        while not self._stop.wait(self.ping_interval):
            self._pong.clear()
            try:
                self.send(frame.MsgType.PING, b"")
            except (OSError, frame.FrameError, secure.SecureError):
                self._dead()
                return
            if not self._pong.wait(self.ping_timeout):
                logger.warning(
                    "peer %s missed PONG", self.username
                )
                self._dead()
                return

    def _dead(self):
        if self._stop.is_set():
            return
        self._stop.set()
        self._pong.set()
        try:
            self.sock.close()
        except OSError:
            pass
        if self.on_dead is not None:
            self.on_dead(self)

    def send_bye(self):
        """Send an encrypted BYE before closing."""
        if not self.alive:
            return
        try:
            self.send(frame.MsgType.BYE, b"")
        except (OSError, frame.FrameError, secure.SecureError):
            pass

    def join(self, timeout=2.0):
        """Join the reader and pinger threads if they are running."""
        current = threading.current_thread()
        for thread in (self._reader, self._pinger):
            if (thread is not None and thread is not current
                    and thread.is_alive()):
                thread.join(timeout)

    def close(self):
        """Stop keepalive and close the underlying socket once."""
        self._stop.set()
        self._pong.set()
        try:
            self.sock.close()
        except OSError:
            pass


class PeerNode:
    """A single peer: history, outgoing table and TCP listener."""

    def __init__(self, ip, http_port, p2p_port, tracker_url,
                 heartbeat_interval=HEARTBEAT_INTERVAL,
                 tracker_udp_host=None, tracker_udp_port=None,
                 ping_interval=PING_INTERVAL,
                 ping_timeout=PING_TIMEOUT):
        self.ip = ip
        self.http_port = http_port
        self.p2p_port = p2p_port
        self.tracker = TrackerClient(tracker_url)
        self.heartbeat_interval = heartbeat_interval
        parsed = urlsplit(tracker_url)
        self.tracker_udp_host = (
            tracker_udp_host or parsed.hostname or "127.0.0.1"
        )
        self._udp_port_override = tracker_udp_port
        self.tracker_udp_port = int(
            tracker_udp_port or DEFAULT_UDP_PORT
        )
        self.ping_interval = ping_interval
        self.ping_timeout = ping_timeout
        self.hb_key = None
        self.hb_key_udp_port = None
        self.presence = None
        self.username = None
        self.sessions = None
        self.cookie_name = None
        self._lock = threading.RLock()
        self._outgoing = {}
        self._incoming = set()
        self._messages = deque(maxlen=HISTORY)
        self._seen = set()
        self._seq = 0
        self._stop = threading.Event()
        self._cond = threading.Condition(self._lock)
        self._heartbeat_stop = threading.Event()
        self._relay_stop = threading.Event()
        self._relay_thread = None
        self._relay_since = 0
        self._transfers = {}
        self._transfer_lock = threading.Lock()
        self._session_keys = {}
        self._key_lock = threading.Lock()
        self.auth_fail = 0
        self.bad_mac = 0
        self.bad_frame = 0
        self.incoming_dir = os.path.join("db", "incoming")
        self.files_dir = os.path.join("db", "files")
        os.makedirs(self.incoming_dir, exist_ok=True)
        os.makedirs(self.files_dir, exist_ok=True)
        self._cleanup_parts()
        self._listener = None
        self._listener_thread = None
        self._heartbeat_thread = None

    def _cleanup_parts(self):
        """Remove stale partial files left by a previous process."""
        try:
            names = os.listdir(self.incoming_dir)
        except OSError:
            return
        for name in names:
            if not name.endswith(".part"):
                continue
            try:
                os.unlink(os.path.join(self.incoming_dir, name))
            except OSError:
                pass

    def login(self, username, password):
        """Log in to the tracker, publish ports, start heartbeat."""
        if self.username is not None and self.username != username:
            raise PeerError("already logged in", status=409)
        try:
            ok = self.tracker.login(username, password)
        except PeerError as exc:
            raise PeerError(str(exc), status=exc.status)
        if not ok:
            raise PeerError("invalid credentials", status=401)
        self.username = username
        self.cookie_name = "session_" + username
        with self._key_lock:
            self._session_keys.clear()
        self.sessions = SessionStore(
            ttl=SESSION_TTL, cookie_name=self.cookie_name
        )
        info = self.tracker.submit_info(
            self.http_port, self.p2p_port
        )
        self._relay_since = 0
        self.hb_key = info.get("hb_key")
        if self._udp_port_override is not None:
            self.hb_key_udp_port = int(self._udp_port_override)
        else:
            self.hb_key_udp_port = info.get("udp_port")
        self._start_relay()
        self._start_heartbeat()

    def logout(self):
        """Log out, stop heartbeat and close outgoing links."""
        self._stop_relay()
        if self.presence is not None:
            self.presence.stop(send_bye=True)
            self.presence = None
        try:
            self.tracker.logout()
        except PeerError as exc:
            logger.warning("tracker logout failed: %s", exc)
        self._heartbeat_stop.set()
        self.hb_key = None
        self.hb_key_udp_port = None
        with self._lock:
            outgoing = list(self._outgoing.values())
            self._outgoing.clear()
        for connection in outgoing:
            connection.send_bye()
            connection.close()
        for connection in outgoing:
            connection.join()
        if (self._heartbeat_thread is not None
                and self._heartbeat_thread.is_alive()):
            self._heartbeat_thread.join(timeout=2)
        with self._key_lock:
            self._session_keys.clear()
        self.sessions = None
        self.username = None
        self.cookie_name = None

    def start_listener(self):
        """Bind the P2P TCP port and start accepting in a thread."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.ip, self.p2p_port))
        server.listen(50)
        server.settimeout(0.5)
        self._listener = server
        self._listener_thread = threading.Thread(
            target=self._accept_loop, daemon=True
        )
        self._listener_thread.start()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                conn, addr = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_incoming,
                args=(conn, addr),
                daemon=True,
            ).start()

    @staticmethod
    def _looks_plaintext(incoming):
        """Detect an unencrypted JSON frame after the handshake."""
        if incoming.msg_type not in (
            frame.MsgType.MSG,
            frame.MsgType.FILE_META,
            frame.MsgType.FILE_DONE,
        ):
            return False
        try:
            data = json.loads(incoming.payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        return isinstance(data, dict)

    def _handle_incoming(self, conn, addr):
        peer = None
        channel = None
        file_state = None
        try:
            first = frame.read_frame(conn)
            if first.msg_type != frame.MsgType.HELLO:
                raise PeerError("expected HELLO")
            data = json.loads(first.payload.decode("utf-8"))
            if data.get("v") != 2:
                frame.send_frame(
                    conn,
                    frame.MsgType.ERROR,
                    frame.encode_json({"code": "bad_version"}),
                )
                raise PeerError("bad version")
            peer = data.get("username")
            nonce_a = secure.parse_nonce(data.get("nonce"))
            if not isinstance(peer, str) or not self._is_online(peer):
                frame.send_frame(
                    conn,
                    frame.MsgType.ERROR,
                    frame.encode_json({"code": "unknown_peer"}),
                )
                return
            key = self._session_key(peer)
            nonce_b = secure.new_nonce()
            prk = secure.derive_prk(
                key, nonce_a, nonce_b, peer, self.username
            )
            frame.send_frame(
                conn,
                frame.MsgType.HELLO_ACK,
                frame.encode_json({
                    "v": 2,
                    "username": self.username,
                    "nonce": nonce_b.hex(),
                    "proof": secure.prove(prk).hex(),
                }),
            )
            channel = secure.SecureChannel.from_prk(prk, False)
            conn.settimeout(TRANSFER_TIMEOUT)
            with self._lock:
                self._incoming.add(conn)
            logger.info("[P2P] %s->%s HELLO", peer, self.username)
            file_state = None
            while not self._stop.is_set():
                incoming = frame.read_frame(conn)
                if incoming.msg_type in (
                    frame.MsgType.HELLO,
                    frame.MsgType.HELLO_ACK,
                ):
                    self.bad_frame += 1
                    logger.warning(
                        "[SEC] bad_frame from %s", peer
                    )
                    break
                try:
                    payload = channel.decrypt(
                        incoming.msg_type, incoming.payload
                    )
                except secure.BadMac:
                    if self._looks_plaintext(incoming):
                        self.bad_frame += 1
                        logger.warning(
                            "[SEC] bad_frame from %s", peer
                        )
                    else:
                        self.bad_mac += 1
                        logger.warning(
                            "[SEC] bad_mac from %s", peer
                        )
                    break
                except secure.SecureError:
                    self.bad_frame += 1
                    logger.warning(
                        "[SEC] bad_frame from %s", peer
                    )
                    break
                if incoming.msg_type == frame.MsgType.BYE:
                    break
                if incoming.msg_type == frame.MsgType.PING:
                    channel.send(
                        conn, frame.MsgType.PONG, payload
                    )
                    continue
                if incoming.msg_type == frame.MsgType.PONG:
                    continue
                if incoming.msg_type in (
                    frame.MsgType.FILE_META,
                    frame.MsgType.FILE_CHUNK,
                    frame.MsgType.FILE_DONE,
                ):
                    try:
                        file_state = self._handle_file_frame(
                            frame.Frame(
                                incoming.msg_type, payload
                            ),
                            file_state,
                            peer,
                            lambda mtype, body: channel.send(
                                conn, mtype, body
                            ),
                        )
                    except (ValueError, KeyError, OSError) as exc:
                        logger.warning(
                            "file frame error: %s", exc
                        )
                        channel.send(
                            conn, frame.MsgType.ERROR,
                            frame.encode_json(
                                {"code": "file_error"}
                            ),
                        )
                        break
                    continue
                if incoming.msg_type != frame.MsgType.MSG:
                    continue
                try:
                    message = json.loads(payload.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                self._receive_message(message)
        except PeerError as exc:
            logger.warning("incoming rejected: %s", exc)
        except frame.FrameError as exc:
            self.bad_frame += 1
            logger.warning("incoming frame error: %s", exc)
        except secure.SecureError as exc:
            self.bad_frame += 1
            logger.warning("incoming secure error: %s", exc)
        except (OSError, ValueError) as exc:
            logger.warning("incoming error: %s", exc)
        finally:
            if file_state is not None:
                item = file_state.get("item")
                if item is not None and item.state not in (
                        "done", "failed"):
                    item.state = "failed"
                    item.error = "connection closed"
                    if item.path:
                        try:
                            os.unlink(item.path)
                        except OSError:
                            pass
            with self._lock:
                self._incoming.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_file_frame(self, incoming, state, peer, send):
        if incoming.msg_type == frame.MsgType.FILE_META:
            if state is not None:
                return state
            data = json.loads(incoming.payload.decode("utf-8"))
            transfer_id = str(data["transfer_id"])
            filename = data.get("filename", "file.bin")
            size = int(data.get("size", 0))
            digest = data.get("sha256", "")
            if size > MAX_FILE:
                send(
                    frame.MsgType.ERROR,
                    frame.encode_json({"code": "too_large"}),
                )
                return None
            item = self._new_transfer(
                transfer_id, filename, size, digest, "in",
                sender=peer, receiver=self.username,
            )
            item.state = "receiving"
            item.path = os.path.join(
                self.incoming_dir, transfer_id + ".part"
            )
            with open(item.path, "wb"):
                pass
            return {"item": item, "expected": 0}

        if state is None:
            send(
                frame.MsgType.ERROR,
                frame.encode_json({"code": "no_meta"}),
            )
            return None

        item = state["item"]
        if incoming.msg_type == frame.MsgType.FILE_CHUNK:
            if len(incoming.payload) < 4:
                raise ValueError("short chunk")
            index = struct.unpack("!I", incoming.payload[:4])[0]
            chunk = incoming.payload[4:]
            if index != state["expected"]:
                send(
                    frame.MsgType.FILE_ACK,
                    frame.encode_json({
                        "transfer_id": item.transfer_id,
                        "next_chunk": state["expected"],
                        "ok": False,
                    }),
                )
                return state
            with open(item.path, "ab") as handle:
                handle.write(chunk)
            item.transferred += len(chunk)
            state["expected"] += 1
            send(
                frame.MsgType.FILE_ACK,
                frame.encode_json({
                    "transfer_id": item.transfer_id,
                    "next_chunk": state["expected"],
                    "ok": True,
                }),
            )
            return state

        if incoming.msg_type == frame.MsgType.FILE_DONE:
            digest = sha256_file(item.path)
            if digest == item.sha256:
                final_path = os.path.join(
                    self.files_dir,
                    item.transfer_id + "_" + item.filename,
                )
                os.replace(item.path, final_path)
                item.path = final_path
                item.state = "done"
                item.transferred = item.size
                send(
                    frame.MsgType.FILE_ACK,
                    frame.encode_json({
                        "transfer_id": item.transfer_id,
                        "ok": True,
                        "verified": True,
                        "sha256": digest,
                    }),
                )
                self._record(
                    item.transfer_id, peer, None,
                    "[file] " + item.filename,
                    int(time.time()), "in", to=self.username,
                )
                logger.info(
                    "[FILE] %s->%s %s done",
                    peer, self.username, item.transfer_id,
                )
            else:
                item.state = "failed"
                item.error = "sha256 mismatch"
                try:
                    os.unlink(item.path)
                except OSError:
                    pass
                send(
                    frame.MsgType.ERROR,
                    frame.encode_json({"code": "checksum"}),
                )
            return None
        return state

    def _is_online(self, username):
        for _ in range(2):
            try:
                peers = self.tracker.get_list()
            except PeerError:
                return False
            if any(p.get("username") == username for p in peers):
                return True
        return False

    def _receive_message(self, data):
        msg_id = data.get("id")
        sender = data.get("sender")
        text = data.get("text")
        if not isinstance(msg_id, str):
            return
        if not isinstance(sender, str) or not isinstance(text, str):
            return
        if len(text) > MAX_TEXT:
            return
        with self._lock:
            if msg_id in self._seen:
                return
            self._seen.add(msg_id)
        try:
            ts = int(data.get("ts", time.time()))
        except (TypeError, ValueError):
            ts = int(time.time())
        to = data.get("to")
        if to is not None and to != self.username:
            return
        self._record(
            msg_id, sender, data.get("channel"), text, ts,
            "in", to=to,
        )
        logger.info(
            "[RELAY] %s->%s MSG %s", sender, self.username, msg_id
        )

    def _record(self, msg_id, sender, channel, text, ts, direction,
                to=None):
        with self._cond:
            self._seq += 1
            message = Message(
                self._seq, msg_id, sender, channel, text, ts,
                direction, to,
            )
            self._messages.append(message)
            self._seen.add(msg_id)
            self._cond.notify_all()
            return message

    def _validate_text(self, text):
        if not isinstance(text, str) or text == "":
            raise PeerError("text is empty", status=400)
        if len(text) > MAX_TEXT:
            raise PeerError("text too long", status=400)

    def _find_peer(self, target):
        try:
            peers = self.tracker.get_list()
        except PeerError as exc:
            raise PeerError(str(exc), status=exc.status)
        for peer in peers:
            if peer.get("username") == target:
                return peer
        raise PeerError("target not online", status=404)

    def peers(self):
        """Return other online peers with a connected flag."""
        try:
            peers = self.tracker.get_list()
        except PeerError as exc:
            raise PeerError(str(exc), status=exc.status)
        with self._lock:
            connected = set(self._outgoing)
        return [
            {
                "username": peer.get("username"),
                "ip": peer.get("ip"),
                "http_port": peer.get("http_port"),
                "p2p_port": peer.get("p2p_port"),
                "connected": peer.get("username") in connected,
            }
            for peer in peers
            if peer.get("username") != self.username
        ]

    def channels(self):
        """Return channels the tracker says we belong to."""
        return self.tracker.get_channels()

    def create_channel(self, name):
        """Create or join a channel on the tracker."""
        return self.tracker.add_channel(name)

    def _session_key(self, peer):
        """Return the cached pairwise key, fetching it once."""
        with self._key_lock:
            key = self._session_keys.get(peer)
        if key is not None:
            return key
        key = self.tracker.session_key(peer)
        with self._key_lock:
            self._session_keys[peer] = key
        return key

    def _handshake(self, sock, target):
        """Run the v2 HELLO/HELLO_ACK exchange and build keys."""
        key = self._session_key(target)
        nonce_a = secure.new_nonce()
        frame.send_frame(
            sock,
            frame.MsgType.HELLO,
            frame.encode_json({
                "v": 2,
                "username": self.username,
                "nonce": nonce_a.hex(),
            }),
        )
        reply = frame.read_frame(sock)
        if reply.msg_type == frame.MsgType.ERROR:
            raise PeerError("peer rejected", status=502)
        if reply.msg_type != frame.MsgType.HELLO_ACK:
            raise PeerError("bad handshake", status=502)
        try:
            data = frame.decode_json(reply.payload)
            if data.get("v") != 2:
                raise ValueError("bad version")
            if data.get("username") != target:
                raise ValueError("bad username")
            nonce_b = secure.parse_nonce(data.get("nonce"))
            prk = secure.derive_prk(
                key, nonce_a, nonce_b, self.username, target
            )
            if not secure.verify_proof(prk, data.get("proof")):
                raise ValueError("bad proof")
        except (ValueError, frame.FrameError,
                secure.SecureError) as exc:
            with self._key_lock:
                self._session_keys.pop(target, None)
            self.auth_fail += 1
            logger.warning(
                "[SEC] %s->%s auth_fail: %s",
                self.username, target, exc,
            )
            raise PeerError("auth failed", status=502)
        logger.info(
            "[SEC] %s<->%s handshake ok", self.username, target
        )
        return secure.SecureChannel.from_prk(prk, True)

    def connect(self, target):
        """Open a fresh encrypted connection, retrying once."""
        if target == self.username:
            raise PeerError("cannot connect to self", status=400)
        with self._lock:
            existing = self._outgoing.get(target)
            if existing is not None and existing.alive:
                return existing
        if existing is not None:
            self._drop_connection(target)
        last_error = None
        for attempt in range(2):
            sock = None
            try:
                peer = self._find_peer(target)
                sock = socket.create_connection(
                    (peer["ip"], int(peer["p2p_port"])),
                    timeout=HELLO_TIMEOUT,
                )
                sock.settimeout(HELLO_TIMEOUT)
                channel = self._handshake(sock, target)
                sock.settimeout(None)
                connection = PeerConnection(
                    target, sock, channel,
                    ping_interval=self.ping_interval,
                    ping_timeout=self.ping_timeout,
                    on_dead=self._connection_dead,
                )
                with self._lock:
                    self._outgoing[target] = connection
                connection.start()
                logger.info(
                    "[P2P] %s->%s HELLO/HELLO_ACK",
                    self.username, target,
                )
                return connection
            except PeerError as exc:
                if sock is not None:
                    sock.close()
                last_error = exc
                with self._key_lock:
                    self._session_keys.pop(target, None)
                if attempt == 0 and exc.status != 404:
                    continue
                raise
            except (OSError, frame.FrameError, ValueError,
                    secure.SecureError) as exc:
                if sock is not None:
                    sock.close()
                last_error = PeerError(
                    "connect failed: {}".format(exc), status=502
                )
                if attempt == 0:
                    continue
                raise last_error
        raise last_error or PeerError("connect failed", status=502)

    def _connection_dead(self, connection):
        """Forget a connection whose reader or pinger failed."""
        with self._lock:
            if self._outgoing.get(connection.username) is connection:
                self._outgoing.pop(connection.username, None)
        logger.info(
            "[P2P] %s->%s connection closed",
            self.username, connection.username,
        )

    def _ensure_connection(self, target):
        with self._lock:
            connection = self._outgoing.get(target)
            if connection is not None and connection.alive:
                return connection
        if connection is not None:
            self._drop_connection(target)
        return self.connect(target)

    def _drop_connection(self, target):
        with self._lock:
            connection = self._outgoing.pop(target, None)
        if connection is not None:
            connection.close()
            connection.join()

    def disconnect(self, target):
        """Close an outgoing connection if present."""
        self._drop_connection(target)

    def _new_transfer(self, transfer_id, filename, size, sha256,
                      direction, sender=None, receiver=None):
        item = FileTransfer(
            transfer_id, filename, size, sha256, direction,
            sender=sender, receiver=receiver,
        )
        with self._transfer_lock:
            self._transfers[transfer_id] = item
        return item

    @staticmethod
    def _transfer_owner(item, user):
        """Return True when ``user`` may read the transfer."""
        return user is None or user in (item.sender, item.receiver)

    def file_status(self, transfer_id, user=None):
        """Return progress for a transfer, or None."""
        with self._transfer_lock:
            item = self._transfers.get(transfer_id)
        if item is None or not self._transfer_owner(item, user):
            return None
        return item.progress()

    def download_path(self, transfer_id, user=None):
        """Return (path, filename) for a completed incoming file."""
        with self._transfer_lock:
            item = self._transfers.get(transfer_id)
        if item is None or item.direction != "in":
            return None
        if not self._transfer_owner(item, user):
            return None
        if item.state != "done" or not item.path:
            return None
        return item.path, item.filename

    def send_file(self, target, filename, data, sha256=None):
        """Start a background file transfer and return its id."""
        if target == self.username:
            raise PeerError("cannot send to self", status=400)
        if not isinstance(data, (bytes, bytearray)):
            raise PeerError("invalid data", status=400)
        data = bytes(data)
        if not data:
            raise PeerError("empty file", status=400)
        if len(data) > MAX_FILE:
            raise PeerError("file too large", status=413)
        peer = self._find_peer(target)
        name = safe_name(filename)
        if isinstance(sha256, str) and len(sha256) == 64:
            digest = sha256.lower()
        else:
            digest = sha256_bytes(data)
        transfer_id = uuid.uuid4().hex
        item = self._new_transfer(
            transfer_id, name, len(data), digest, "out",
            sender=self.username, receiver=target,
        )
        item.state = "sending"
        threading.Thread(
            target=self._send_file_thread,
            args=(peer, target, transfer_id, name, data, digest),
            daemon=True,
        ).start()
        return transfer_id

    def _open_file_connection(self, peer):
        target = peer["username"]
        last_error = None
        for attempt in range(2):
            sock = None
            try:
                sock = socket.create_connection(
                    (peer["ip"], int(peer["p2p_port"])),
                    timeout=HELLO_TIMEOUT,
                )
                sock.settimeout(HELLO_TIMEOUT)
                channel = self._handshake(sock, target)
                sock.settimeout(TRANSFER_TIMEOUT)
                return sock, channel
            except PeerError as exc:
                if sock is not None:
                    sock.close()
                last_error = exc
                with self._key_lock:
                    self._session_keys.pop(target, None)
                if attempt == 0:
                    continue
                raise
            except (OSError, frame.FrameError, ValueError,
                    secure.SecureError) as exc:
                if sock is not None:
                    sock.close()
                last_error = PeerError(
                    "file connect failed: {}".format(exc), status=502
                )
                if attempt == 0:
                    continue
                raise last_error
        raise last_error or PeerError(
            "file connect failed", status=502
        )

    def _send_file_thread(self, peer, target, transfer_id,
                          filename, data, sha256):
        item = self._transfers.get(transfer_id)
        sock = None
        channel = None
        try:
            sock, channel = self._open_file_connection(peer)
            chunks = split_chunks(data)
            channel.send(
                sock, frame.MsgType.FILE_META,
                frame.encode_json({
                    "transfer_id": transfer_id,
                    "filename": filename,
                    "size": len(data),
                    "sha256": sha256,
                    "chunk_size": CHUNK_SIZE,
                    "chunks": len(chunks),
                }),
            )

            def send_chunk(index):
                channel.send(
                    sock, frame.MsgType.FILE_CHUNK,
                    struct.pack("!I", index) + chunks[index],
                )

            def read_ack(acked):
                reply = frame.read_frame(sock)
                payload = channel.decrypt(
                    reply.msg_type, reply.payload
                )
                if reply.msg_type == frame.MsgType.ERROR:
                    raise PeerError("receiver rejected")
                if reply.msg_type != frame.MsgType.FILE_ACK:
                    raise PeerError("bad file ack")
                info = json.loads(payload.decode("utf-8"))
                if not info.get("ok", False):
                    raise PeerError("receiver nack")
                if info.get("transfer_id") != transfer_id:
                    raise PeerError("bad file ack")
                next_chunk = int(info.get("next_chunk", -1))
                if next_chunk != acked + 1:
                    raise PeerError("bad file ack")
                item.transferred = min(
                    len(data), next_chunk * CHUNK_SIZE
                )
                return next_chunk

            send_batches(send_chunk, read_ack, len(chunks))
            channel.send(
                sock, frame.MsgType.FILE_DONE,
                frame.encode_json({"transfer_id": transfer_id}),
            )
            final = frame.read_frame(sock)
            payload = channel.decrypt(
                final.msg_type, final.payload
            )
            if final.msg_type == frame.MsgType.ERROR:
                raise PeerError("verify failed")
            if final.msg_type != frame.MsgType.FILE_ACK:
                raise PeerError("no final ack")
            info = json.loads(payload.decode("utf-8"))
            if (
                not info.get("ok", False)
                or info.get("transfer_id") != transfer_id
                or info.get("verified") is not True
                or info.get("sha256") != sha256
            ):
                raise PeerError("verify failed")
            item.transferred = len(data)
            item.state = "done"
            self._record(
                transfer_id, self.username, None,
                "[file] " + item.filename,
                int(time.time()), "out", to=target,
            )
            logger.info(
                "[FILE] %s->%s %s done",
                self.username, target, transfer_id,
            )
        except (OSError, frame.FrameError, ValueError,
                PeerError, secure.SecureError) as exc:
            item.state = "failed"
            item.error = self._file_failure(exc)
            logger.warning(
                "[FILE] %s->%s failed: %s",
                self.username, target, item.error,
            )
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    @staticmethod
    def _file_failure(exc):
        """Map a sender-side exception to the transfer error code."""
        text = str(exc)
        if text in (
            "verify failed", "receiver rejected",
            "receiver nack", "bad file ack", "no final ack",
        ):
            return text
        return "peer_lost"

    def _send_payload(self, target, msg_type, payload):
        """Send a frame, reconnecting once with a fresh handshake."""
        last_error = None
        for attempt in range(2):
            try:
                connection = self._ensure_connection(target)
                connection.send(msg_type, payload)
                return
            except PeerError as exc:
                last_error = exc
                self._drop_connection(target)
                if attempt == 0 and exc.status != 404:
                    continue
                raise
            except (OSError, frame.FrameError,
                    secure.SecureError) as exc:
                last_error = PeerError(
                    "send failed: {}".format(exc), status=502
                )
                self._drop_connection(target)
                if attempt == 0:
                    continue
                raise last_error
        raise last_error or PeerError("send failed", status=502)

    def send_to(self, target, text, channel=None, record=True):
        """Send one private chat through the authenticated tracker."""
        self._validate_text(text)
        if target == self.username:
            raise PeerError("cannot send to self", status=400)
        result = self.tracker.relay(
            text, target=target, channel=channel
        )
        msg_id = result["msg_id"]
        ts = result["ts"]
        if record:
            self._record(
                msg_id, self.username, channel, text, ts,
                "out", to=target,
            )
        logger.info(
            "[RELAY] %s->%s MSG %s", self.username, target, msg_id
        )
        return msg_id, ts

    def broadcast(self, text, channel=None):
        """Send one network or channel broadcast through the tracker."""
        self._validate_text(text)
        result = self.tracker.relay(text, channel=channel)
        msg_id = result["msg_id"]
        ts = result["ts"]
        self._record(
            msg_id, self.username, channel, text, ts, "out"
        )
        logger.info(
            "[RELAY] %s broadcast MSG %s to %s recipients",
            self.username, msg_id, len(result.get("delivered", [])),
        )
        return result

    def _snapshot_locked(self, last_seq):
        messages = [
            message.as_dict()
            for message in self._messages
            if message.seq > last_seq
        ]
        return {"messages": messages, "last_seq": self._seq}

    def inbox(self, last_seq=0):
        """Return messages with seq greater than ``last_seq``."""
        with self._cond:
            return self._snapshot_locked(last_seq)

    def wait_for_messages(self, last_seq=0, wait=0.0):
        """Wait up to ``wait`` seconds for messages after ``last_seq``."""
        deadline = time.time() + wait
        with self._cond:
            while self._seq <= last_seq and not self._stop.is_set():
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                self._cond.wait(remaining)
            return self._snapshot_locked(last_seq)

    def _start_heartbeat(self):
        if self.presence is not None:
            self.presence.stop(send_bye=False)
            self.presence = None
        if self.hb_key and self.hb_key_udp_port:
            try:
                self.presence = PresenceClient(
                    self.tracker_udp_host,
                    int(self.hb_key_udp_port),
                    self.username,
                    self.hb_key,
                    interval=min(self.heartbeat_interval, HB_INTERVAL),
                )
            except OSError as exc:
                logger.warning(
                    "UDP presence unavailable, using HTTP: %s", exc
                )
                self.presence = None
            else:
                self.presence.start()
                return
        if (self._heartbeat_thread is not None
                and self._heartbeat_thread.is_alive()):
            return
        self._heartbeat_stop.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop, daemon=True
        )
        self._heartbeat_thread.start()

    def _start_relay(self):
        """Start the tracker long-poll consumer for incoming chat."""
        if self._relay_thread is not None and self._relay_thread.is_alive():
            return
        self._relay_stop.clear()
        self._relay_thread = threading.Thread(
            target=self._relay_loop, daemon=True
        )
        self._relay_thread.start()

    def _stop_relay(self):
        self._relay_stop.set()
        thread = self._relay_thread
        if (thread is not None and thread.is_alive()
                and thread is not threading.current_thread()):
            thread.join(timeout=3)

    def _relay_loop(self):
        while not self._relay_stop.is_set() and not self._stop.is_set():
            try:
                result = self.tracker.relay_inbox(
                    self._relay_since, wait=2
                )
                last_seq = int(
                    result.get("last_seq", self._relay_since)
                )
                if last_seq < self._relay_since:
                    self._relay_since = 0
                    continue
                for message in result.get("messages", []):
                    self._receive_message(message)
                self._relay_since = last_seq
            except (PeerError, TypeError, ValueError):
                self._relay_stop.wait(0.25)

    def _heartbeat_loop(self):
        interval = min(self.heartbeat_interval, HB_INTERVAL)
        while not self._heartbeat_stop.wait(interval):
            try:
                self.tracker.heartbeat()
            except PeerError as exc:
                logger.warning("heartbeat failed: %s", exc)

    def stop(self):
        """Stop the listener and close every tracked socket."""
        if self.presence is not None:
            self.presence.stop(send_bye=True)
            self.presence = None
        self._stop.set()
        self._heartbeat_stop.set()
        self._stop_relay()
        with self._cond:
            self._cond.notify_all()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        with self._lock:
            outgoing = list(self._outgoing.values())
            self._outgoing.clear()
            incoming = list(self._incoming)
            self._incoming.clear()
        for connection in outgoing:
            connection.send_bye()
            connection.close()
        for connection in outgoing:
            connection.join()
        for sock in incoming:
            try:
                sock.close()
            except OSError:
                pass
        if (self._listener_thread is not None
                and self._listener_thread.is_alive()
                and self._listener_thread is not threading.current_thread()):
            self._listener_thread.join(timeout=2)
        if (self._heartbeat_thread is not None
                and self._heartbeat_thread.is_alive()
                and self._heartbeat_thread is not threading.current_thread()):
            self._heartbeat_thread.join(timeout=2)
