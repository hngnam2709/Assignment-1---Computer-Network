"""In-memory tracker state for peers and channel membership."""

import hashlib
import hmac
import secrets
import threading
import time
import uuid
from collections import deque

PEER_TTL = 15
PRESENCE_SKEW = 30
RELAY_HISTORY = 1000


class TrackerState:
    """Thread-safe peer table and channel member sets."""

    def __init__(self, peer_ttl=PEER_TTL):
        self.peer_ttl = peer_ttl
        self._lock = threading.Lock()
        self._peers = {}
        self._channels = {}
        self._hb_keys = {}
        self._udp_seq = {}
        self._relay_queues = {}
        self._relay_seq = {}
        self._relay_cond = threading.Condition(self._lock)
        self.master_secret = secrets.token_bytes(32)

    def submit_info(self, username, ip, http_port, p2p_port, now=None):
        """Create or update a peer record and return its hb_key."""
        now = time.time() if now is None else now
        record = {
            "username": username,
            "ip": ip,
            "http_port": int(http_port),
            "p2p_port": int(p2p_port),
            "last_seen": now,
            "status": "online",
        }
        with self._lock:
            self._peers[username] = record
            self._udp_seq[username] = 0
            key = self._hb_keys.get(username)
            if key is None:
                key = secrets.token_hex(32)
                self._hb_keys[username] = key
            return key

    def hb_key_for(self, username):
        """Return the heartbeat key for a registered peer."""
        with self._lock:
            return self._hb_keys.get(username)

    def accept_presence(self, username, ip, seq, ts, kind,
                        now=None):
        """Validate and apply one authenticated presence datagram."""
        now = time.time() if now is None else now
        if abs(now - ts) > PRESENCE_SKEW:
            return False
        with self._lock:
            peer = self._peers.get(username)
            if peer is None or peer.get("ip") != ip:
                return False
            last_seq = self._udp_seq.get(username, 0)
            if seq <= last_seq:
                return False
            if kind not in ("hb", "bye"):
                return False
            self._udp_seq[username] = seq
            if kind == "hb":
                peer["last_seen"] = now
                peer["status"] = "online"
            else:
                peer["status"] = "offline"
            return True

    def heartbeat(self, username, now=None):
        """Refresh a peer's last_seen; return False if unknown."""
        now = time.time() if now is None else now
        with self._lock:
            peer = self._peers.get(username)
            if peer is None:
                return False
            peer["last_seen"] = now
            peer["status"] = "online"
            return True

    def logout(self, username):
        """Mark a peer offline immediately."""
        with self._lock:
            peer = self._peers.get(username)
            if peer is not None:
                peer["status"] = "offline"

    def get_peers(self, now=None):
        """Return online peers whose last_seen is within the TTL."""
        now = time.time() if now is None else now
        with self._lock:
            return [
                dict(peer)
                for peer in self._peers.values()
                if peer["status"] == "online"
                and now - peer["last_seen"] <= self.peer_ttl
            ]

    def has_peer(self, username):
        """Return True if the username was ever registered."""
        with self._lock:
            return username in self._peers

    def session_key(self, caller, peer):
        """Return the deterministic pairwise key for two peers."""
        first, second = sorted((caller, peer))
        message = (
            b"STRP-K|" + first.encode("utf-8") + b"|" +
            second.encode("utf-8")
        )
        return hmac.new(
            self.master_secret, message, hashlib.sha256
        ).hexdigest()

    def add_channel(self, name, username):
        """Add a member to a channel and return sorted members."""
        with self._lock:
            members = self._channels.setdefault(name, set())
            members.add(username)
            return sorted(members)

    def get_channel(self, name):
        """Return sorted members of a channel."""
        with self._lock:
            return sorted(self._channels.get(name, set()))

    def get_channels_for(self, username):
        """Return channels where ``username`` is a member."""
        with self._lock:
            return [
                {"name": name, "members": sorted(members)}
                for name, members in self._channels.items()
                if username in members
            ]

    def relay_message(self, sender, text, target=None, channel=None,
                      now=None):
        """Queue one authenticated chat message for its recipients."""
        now = time.time() if now is None else now
        with self._relay_cond:
            if target is not None:
                recipients = [target] if self._online_locked(
                    target, now
                ) else []
                error = None if recipients else "target_offline"
            elif channel is not None:
                members = self._channels.get(channel)
                if members is None or sender not in members:
                    return {"error": "not_channel_member"}
                recipients = [
                    member for member in sorted(members)
                    if member != sender
                    and self._online_locked(member, now)
                ]
                error = None
            else:
                recipients = [
                    username for username in sorted(self._peers)
                    if username != sender
                    and self._online_locked(username, now)
                ]
                error = None
            if error is not None:
                return {"error": error}
            msg_id = uuid.uuid4().hex
            timestamp = int(now)
            message = {
                "id": msg_id,
                "sender": sender,
                "to": target,
                "channel": channel,
                "text": text,
                "ts": timestamp,
            }
            for recipient in recipients:
                seq = self._relay_seq.get(recipient, 0) + 1
                self._relay_seq[recipient] = seq
                queued = dict(message)
                queued["relay_seq"] = seq
                queue = self._relay_queues.setdefault(
                    recipient, deque(maxlen=RELAY_HISTORY)
                )
                queue.append(queued)
            if recipients:
                self._relay_cond.notify_all()
            return {
                "ok": True,
                "msg_id": msg_id,
                "ts": timestamp,
                "delivered": recipients,
                "failed": [],
            }

    def relay_inbox(self, username, since=0, wait=0.0):
        """Long-poll queued relay messages for one authenticated user."""
        deadline = time.monotonic() + wait
        with self._relay_cond:
            while self._relay_seq.get(username, 0) <= since:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._relay_cond.wait(remaining)
            messages = [
                dict(message)
                for message in self._relay_queues.get(username, ())
                if message["relay_seq"] > since
            ]
            return {
                "messages": messages,
                "last_seq": self._relay_seq.get(username, 0),
            }

    def _online_locked(self, username, now):
        peer = self._peers.get(username)
        return bool(
            peer is not None
            and peer["status"] == "online"
            and now - peer["last_seen"] <= self.peer_ttl
        )

    def clear(self):
        """Drop all state (used by tests)."""
        with self._lock:
            self._peers.clear()
            self._channels.clear()
            self._hb_keys.clear()
            self._udp_seq.clear()
            self._relay_queues.clear()
            self._relay_seq.clear()
