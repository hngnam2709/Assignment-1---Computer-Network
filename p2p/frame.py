"""Length-prefixed framing for the P2P TCP channel.

Wire format: ``[4B length big-endian][1B type][payload]`` where
``length = 1 + len(payload)``.  See ``docs/PROTOCOL.md``.
"""

import enum
import json
import logging
import struct
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: Maximum accepted frame length (type byte included).
MAX_FRAME = 4 * 1024 * 1024

LENGTH_SIZE = 4
TYPE_SIZE = 1
HEADER_SIZE = LENGTH_SIZE + TYPE_SIZE

_LENGTH = struct.Struct("!I")


class FrameError(Exception):
    """Base class for all framing errors."""


class FrameTooLarge(FrameError):
    """Raised when a frame exceeds the configured maximum."""


class InvalidFrame(FrameError):
    """Raised when a frame is malformed."""


class ConnectionClosed(FrameError):
    """Raised when the peer closes mid-frame."""


class MsgType(enum.IntEnum):
    """Message types defined in ``docs/PROTOCOL.md``."""

    HELLO = 0x01
    HELLO_ACK = 0x02
    MSG = 0x10
    FILE_META = 0x11
    FILE_CHUNK = 0x12
    FILE_ACK = 0x13
    FILE_DONE = 0x14
    PING = 0x15
    BYE = 0x16
    ERROR = 0x17
    PONG = 0x18


@dataclass(frozen=True)
class Frame:
    """A decoded frame: message type plus raw payload bytes."""

    msg_type: MsgType
    payload: bytes


def _coerce_type(msg_type):
    """Return a ``MsgType`` or raise :class:`InvalidFrame`."""
    try:
        return MsgType(int(msg_type))
    except (TypeError, ValueError, OverflowError):
        raise InvalidFrame(
            "unknown message type: {!r}".format(msg_type)
        )


def encode_frame(msg_type, payload):
    """Encode one frame; raise before building an oversized buffer."""
    mtype = _coerce_type(msg_type)
    if not isinstance(payload, (bytes, bytearray)):
        raise InvalidFrame("payload must be bytes")
    payload = bytes(payload)
    length = TYPE_SIZE + len(payload)
    if length > MAX_FRAME:
        raise FrameTooLarge(
            "frame length {} exceeds {}".format(length, MAX_FRAME)
        )
    return _LENGTH.pack(length) + bytes([int(mtype)]) + payload


class FrameDecoder:
    """Incremental decoder for a non-blocking TCP stream.

    Once a malformed frame is seen the decoder is broken: every later
    ``feed`` re-raises the same error and the caller must close the
    connection.
    """

    def __init__(self, max_frame=MAX_FRAME):
        self._max_frame = max_frame
        self._buffer = bytearray()
        self._error = None

    def feed(self, data):
        """Append ``data`` and return every complete :class:`Frame`."""
        if self._error is not None:
            raise self._error
        self._buffer.extend(data)
        frames = []
        while True:
            if len(self._buffer) < LENGTH_SIZE:
                break
            length = _LENGTH.unpack_from(self._buffer, 0)[0]
            if length < 1:
                self._break(InvalidFrame(
                    "invalid length: {}".format(length)
                ))
            if length > self._max_frame:
                self._break(FrameTooLarge(
                    "frame length {} exceeds {}".format(
                        length, self._max_frame
                    )
                ))
            end = LENGTH_SIZE + length
            if len(self._buffer) < end:
                break
            body = bytes(self._buffer[LENGTH_SIZE:end])
            del self._buffer[:end]
            raw_type = body[0]
            try:
                mtype = MsgType(raw_type)
            except ValueError:
                self._break(InvalidFrame(
                    "unknown message type: {!r}".format(raw_type)
                ))
            frames.append(Frame(mtype, body[1:]))
        return frames

    def _break(self, error):
        """Mark the decoder broken and raise ``error``."""
        self._error = error
        self._buffer.clear()
        logger.debug("frame decoder broken: %s", error)
        raise error


def _recv_exact(sock, size):
    """Read exactly ``size`` bytes or raise :class:`ConnectionClosed`."""
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionClosed(
                "connection closed with {} bytes missing".format(
                    remaining
                )
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(sock, max_frame=MAX_FRAME):
    """Blocking read of one frame; validates length before payload."""
    raw_length = _recv_exact(sock, LENGTH_SIZE)
    length = _LENGTH.unpack(raw_length)[0]
    if length < 1:
        raise InvalidFrame("invalid length: {}".format(length))
    if length > max_frame:
        raise FrameTooLarge(
            "frame length {} exceeds {}".format(length, max_frame)
        )
    body = _recv_exact(sock, length)
    raw_type = body[0]
    try:
        mtype = MsgType(raw_type)
    except ValueError:
        raise InvalidFrame(
            "unknown message type: {!r}".format(raw_type)
        )
    return Frame(mtype, body[1:])


def send_frame(sock, msg_type, payload):
    """Encode and send one frame with ``sendall``."""
    sock.sendall(encode_frame(msg_type, payload))


def encode_json(obj):
    """Encode a JSON object as compact UTF-8 bytes."""
    return json.dumps(
        obj, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def decode_json(data):
    """Decode UTF-8 JSON into a dict or raise :class:`InvalidFrame`."""
    try:
        text = bytes(data).decode("utf-8")
    except (UnicodeDecodeError, TypeError):
        raise InvalidFrame("payload is not valid UTF-8")
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        raise InvalidFrame("payload is not valid JSON")
    if not isinstance(obj, dict):
        raise InvalidFrame("JSON payload must be an object")
    return obj
