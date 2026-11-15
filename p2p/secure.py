"""Educational AEAD for P2P frames using only the standard library."""

import hashlib
import hmac
import secrets
import struct
import threading

from p2p import frame

TAG_SIZE = 16
SALT_SIZE = 4
COUNTER_SIZE = 8
KEY_SIZE = 32
NONCE_SIZE = 16
MAX_PLAINTEXT = frame.MAX_FRAME - frame.TYPE_SIZE - TAG_SIZE

_HEADER = struct.Struct("!I")


class SecureError(Exception):
    """Base class for secure channel failures."""


class BadMac(SecureError):
    """The authentication tag did not verify."""


class BadFrame(SecureError):
    """A secure frame is malformed."""


def new_nonce():
    """Return a fresh 16-byte handshake nonce."""
    return secrets.token_bytes(NONCE_SIZE)


def parse_nonce(text):
    """Decode a 32-character hex nonce."""
    if not isinstance(text, str):
        raise BadFrame("nonce must be hex")
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raise BadFrame("nonce is not hex")
    if len(raw) != NONCE_SIZE:
        raise BadFrame("nonce must be 16 bytes")
    return raw


def _mac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def derive_prk(key, nonce_a, nonce_b, a, b):
    """Derive the handshake PRK shared by A and B."""
    if len(key) != KEY_SIZE:
        raise BadFrame("key must be 32 bytes")
    msg = (
        b"STRP-S|" + nonce_a + nonce_b + b"|" +
        a.encode("utf-8") + b"|" + b.encode("utf-8")
    )
    return _mac(key, msg)


def prove(prk):
    """Return the responder proof for HELLO_ACK."""
    return _mac(prk, b"proof-B")


def verify_proof(prk, proof_hex):
    """Compare a hex proof in constant time."""
    if not isinstance(proof_hex, str):
        return False
    try:
        proof = bytes.fromhex(proof_hex)
    except ValueError:
        return False
    return hmac.compare_digest(proof, prove(prk))


def derive_direction(prk, direction):
    """Return enc/mac/salt keys for ``ab`` or ``ba``."""
    if direction not in ("ab", "ba"):
        raise BadFrame("direction must be ab or ba")
    tag = direction.encode("ascii")
    return {
        "enc": _mac(prk, b"enc|" + tag),
        "mac": _mac(prk, b"mac|" + tag),
        "salt": _mac(prk, b"salt|" + tag)[:SALT_SIZE],
    }


def nonce_for(salt, counter):
    """Build salt||counter with an 8-byte big-endian counter."""
    if counter < 0 or counter >= 1 << 64:
        raise BadFrame("counter out of range")
    return salt + counter.to_bytes(COUNTER_SIZE, "big")


def _xor(data, stream):
    if not data:
        return b""
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")
    ).to_bytes(len(data), "big")


def _keystream(key, nonce, size):
    return hashlib.shake_256(key + nonce).digest(size)


class SecureChannel:
    """Per-direction AEAD state for one TCP connection."""

    def __init__(self, send_keys, recv_keys):
        self._send_enc = send_keys["enc"]
        self._send_mac = send_keys["mac"]
        self._send_salt = send_keys["salt"]
        self._recv_enc = recv_keys["enc"]
        self._recv_mac = recv_keys["mac"]
        self._recv_salt = recv_keys["salt"]
        self._send_counter = 0
        self._recv_counter = 0
        self._send_lock = threading.Lock()

    @classmethod
    def from_prk(cls, prk, initiator):
        """Build both directions from a handshake PRK."""
        if initiator:
            send = derive_direction(prk, "ab")
            recv = derive_direction(prk, "ba")
        else:
            send = derive_direction(prk, "ba")
            recv = derive_direction(prk, "ab")
        return cls(send, recv)

    def encrypt(self, msg_type, payload):
        """Return one authenticated encrypted frame."""
        try:
            mtype = int(frame.MsgType(int(msg_type)))
        except (TypeError, ValueError):
            raise BadFrame("unknown message type")
        if not isinstance(payload, (bytes, bytearray)):
            raise BadFrame("payload must be bytes")
        payload = bytes(payload)
        if len(payload) > MAX_PLAINTEXT:
            raise frame.FrameTooLarge("plaintext too large")
        length = 1 + len(payload) + TAG_SIZE
        header = _HEADER.pack(length) + bytes([mtype])
        nonce = nonce_for(self._send_salt, self._send_counter)
        stream = _keystream(self._send_enc, nonce, len(payload))
        ciphertext = _xor(payload, stream)
        tag = _mac(
            self._send_mac, header + nonce + ciphertext
        )[:TAG_SIZE]
        self._send_counter += 1
        return header + ciphertext + tag

    def send(self, sock, msg_type, payload):
        """Encrypt and send under the connection send-lock."""
        with self._send_lock:
            data = self.encrypt(msg_type, payload)
            sock.sendall(data)

    def decrypt(self, msg_type, body):
        """Verify one frame, then decrypt it."""
        if not isinstance(body, (bytes, bytearray)):
            raise BadFrame("body must be bytes")
        body = bytes(body)
        if len(body) < TAG_SIZE:
            raise BadFrame("body shorter than tag")
        ciphertext = body[:-TAG_SIZE]
        tag = body[-TAG_SIZE:]
        if len(ciphertext) > MAX_PLAINTEXT:
            raise BadFrame("ciphertext too large")
        try:
            mtype = int(frame.MsgType(int(msg_type)))
        except (TypeError, ValueError):
            raise BadFrame("unknown message type")
        length = 1 + len(body)
        header = _HEADER.pack(length) + bytes([mtype])
        nonce = nonce_for(self._recv_salt, self._recv_counter)
        expected = _mac(
            self._recv_mac, header + nonce + ciphertext
        )[:TAG_SIZE]
        if not hmac.compare_digest(tag, expected):
            raise BadMac("tag mismatch")
        self._recv_counter += 1
        stream = _keystream(
            self._recv_enc, nonce, len(ciphertext)
        )
        return _xor(ciphertext, stream)
