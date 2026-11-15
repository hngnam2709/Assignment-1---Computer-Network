"""Chunking, hashing and progress for file transfers."""

import hashlib
import os
import time

CHUNK_SIZE = 65536
WINDOW = 8
MAX_FILE = 50 * 1024 * 1024
MAX_NAME = 128


def sha256_bytes(data):
    """Return the hex SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    """Return the hex SHA-256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def split_chunks(data, chunk_size=CHUNK_SIZE):
    """Split bytes into fixed-size chunks."""
    return [
        data[offset:offset + chunk_size]
        for offset in range(0, len(data), chunk_size)
    ]


def safe_name(filename):
    """Return a basename-only, bounded filename for storage."""
    name = os.path.basename(str(filename or "").replace("\\", "/"))
    name = name.strip()
    if name in ("", ".", ".."):
        return "file.bin"
    name = "".join(
        char for char in name if char not in "\x00\r\n"
    )
    if not name:
        return "file.bin"
    if len(name) > MAX_NAME:
        stem, extension = os.path.splitext(name)
        extension = extension[:16]
        name = stem[:MAX_NAME - len(extension)] + extension
    return name


def send_batches(send_chunk, read_ack, total, window=WINDOW):
    """Send at most ``window`` chunks before waiting for acks."""
    acked = 0
    while acked < total:
        end = min(acked + window, total)
        for index in range(acked, end):
            send_chunk(index)
        while acked < end:
            acked = read_ack(acked)
    return acked


class FileTransfer:
    """Track one outgoing or incoming transfer."""

    def __init__(self, transfer_id, filename, size, sha256,
                 direction, sender=None, receiver=None):
        self.transfer_id = transfer_id
        self.filename = safe_name(filename)
        self.size = max(0, int(size))
        self.sha256 = sha256 or ""
        self.direction = direction
        self.sender = sender
        self.receiver = receiver
        self.state = "pending"
        self.transferred = 0
        self.started = time.time()
        self.path = None
        self.error = None

    def progress(self):
        """Return a JSON-ready progress snapshot."""
        pct = 0.0
        if self.size:
            pct = 100.0 * self.transferred / self.size
        elapsed = max(0.001, time.time() - self.started)
        speed = self.transferred / elapsed
        remaining = max(0, self.size - self.transferred)
        eta = remaining / speed if speed else 0.0
        return {
            "transfer_id": self.transfer_id,
            "filename": self.filename,
            "size": self.size,
            "transferred": self.transferred,
            "progress_pct": round(pct, 2),
            "speed": round(speed, 1),
            "eta": round(eta, 1),
            "state": self.state,
            "error": self.error,
        }
