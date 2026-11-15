"""Peer HTTP application: login, chat, broadcast, inbox and files."""

import base64
import binascii
import json
from urllib.parse import parse_qs

from core.auth import format_cookie, parse_cookies
from core.file_transfer import MAX_FILE
from daemon import StreapRous
from p2p.node import PeerError


def create_peer_app(node):
    """Build a StreapRous app whose routes call ``node``."""
    app = StreapRous()

    def body_dict(body):
        try:
            data = json.loads(body or "{}")
        except (json.JSONDecodeError, TypeError):
            return None
        return data if isinstance(data, dict) else None

    def error(status, message):
        return (status, {"error": message}, None)

    def session(headers):
        if node.sessions is None:
            return None
        cookies = parse_cookies((headers or {}).get("cookie", ""))
        token = cookies.get(node.cookie_name)
        if token is None:
            return None
        return node.sessions.get(token)

    @app.route("/ping", methods=["GET"])
    def ping(headers=None, body=""):
        """Return readiness JSON for local simulation."""
        return (200, {"ok": True}, None)

    @app.route("/login", methods=["POST"])
    def login(headers=None, body=""):
        data = body_dict(body)
        if data is None:
            return error(400, "invalid json")
        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str):
            return error(400, "missing fields")
        if not isinstance(password, str):
            return error(400, "missing fields")
        if node.username is not None and node.username != username:
            return error(409, "already logged in")
        try:
            node.login(username, password)
        except PeerError as exc:
            return error(exc.status, str(exc))
        token = node.sessions.create(username)
        cookie = format_cookie(
            node.cookie_name, token, node.sessions.ttl
        )
        return (
            200,
            {"ok": True, "username": username},
            {"Set-Cookie": cookie},
        )

    @app.route("/connect-peer", methods=["POST"])
    def connect_peer(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        data = body_dict(body)
        if data is None or not isinstance(data.get("target"), str):
            return error(400, "missing target")
        try:
            node.connect(data["target"])
        except PeerError as exc:
            return error(exc.status, str(exc))
        return (200, {"ok": True, "target": data["target"]}, None)

    @app.route("/send-peer", methods=["POST"])
    def send_peer(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        data = body_dict(body)
        if data is None:
            return error(400, "invalid json")
        target = data.get("target")
        text = data.get("text")
        if not isinstance(target, str):
            return error(400, "missing fields")
        if not isinstance(text, str):
            return error(400, "missing fields")
        try:
            msg_id, ts = node.send_to(target, text)
        except PeerError as exc:
            return error(exc.status, str(exc))
        return (
            200,
            {"ok": True, "msg_id": msg_id, "ts": ts},
            None,
        )

    @app.route("/broadcast-peer", methods=["POST"])
    def broadcast_peer(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        data = body_dict(body)
        if data is None:
            return error(400, "invalid json")
        text = data.get("text")
        channel = data.get("channel")
        if not isinstance(text, str):
            return error(400, "missing text")
        if channel is not None and not isinstance(channel, str):
            return error(400, "invalid channel")
        try:
            result = node.broadcast(text, channel)
        except PeerError as exc:
            return error(exc.status, str(exc))
        return (200, result, None)

    @app.route("/whoami", methods=["GET"])
    def whoami(headers=None, body=""):
        user = session(headers)
        if user is None:
            return error(401, "unauthorized")
        return (200, {"username": user}, None)

    @app.route("/peers", methods=["GET"])
    def peers(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        try:
            return (200, {"peers": node.peers()}, None)
        except PeerError as exc:
            return error(exc.status, str(exc))

    @app.route("/channels", methods=["GET"])
    def channels(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        try:
            return (200, {"channels": node.channels()}, None)
        except PeerError as exc:
            return error(exc.status, str(exc))

    @app.route("/channels", methods=["POST"])
    def create_channel(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        data = body_dict(body)
        name = data.get("name") if data else None
        if not isinstance(name, str) or not name.strip():
            return error(400, "missing name")
        try:
            result = node.create_channel(name.strip())
        except PeerError as exc:
            return error(exc.status, str(exc))
        return (200, result, None)

    @app.route("/logout", methods=["POST"])
    def logout(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        node.logout()
        return (200, {"ok": True}, None)

    @app.route("/upload", methods=["POST"])
    def upload(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        data = body_dict(body)
        if data is None:
            return error(400, "invalid json")
        target = data.get("target")
        filename = data.get("filename")
        encoded = data.get("data_b64")
        size = data.get("size")
        if not isinstance(target, str) or not isinstance(filename, str):
            return error(400, "missing fields")
        if not isinstance(encoded, str):
            return error(400, "missing data")
        if not isinstance(size, int) or size < 0:
            return error(400, "invalid size")
        if size > MAX_FILE:
            return error(413, "file too large")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            return error(400, "invalid data")
        if len(raw) != size:
            return error(400, "size mismatch")
        try:
            transfer_id = node.send_file(
                target, filename, raw, data.get("sha256")
            )
        except PeerError as exc:
            return error(exc.status, str(exc))
        return (200, {"transfer_id": transfer_id}, None)

    @app.route("/file-status", methods=["GET"])
    def file_status(headers=None, body=""):
        user = session(headers)
        if user is None:
            return error(401, "unauthorized")
        query = parse_qs((headers or {}).get("x-query", ""))
        transfer_id = query.get("id", [""])[0]
        if not transfer_id:
            return error(400, "missing id")
        status = node.file_status(transfer_id, user)
        if status is None:
            return error(404, "unknown transfer")
        return (200, status, None)

    @app.route("/download", methods=["GET"])
    def download(headers=None, body=""):
        user = session(headers)
        if user is None:
            return error(401, "unauthorized")
        query = parse_qs((headers or {}).get("x-query", ""))
        transfer_id = query.get("id", [""])[0]
        found = node.download_path(transfer_id, user)
        if found is None:
            return error(404, "not ready")
        path, filename = found
        try:
            with open(path, "rb") as handle:
                payload = handle.read()
        except OSError:
            return error(404, "not found")
        safe = filename.replace('"', "_")
        disposition = 'attachment; filename="{}"'.format(safe)
        return (
            200,
            payload,
            {
                "Content-Type": "application/octet-stream",
                "Content-Disposition": disposition,
            },
        )

    @app.route("/inbox", methods=["GET"])
    def inbox(headers=None, body=""):
        if session(headers) is None:
            return error(401, "unauthorized")
        query = parse_qs((headers or {}).get("x-query", ""))
        try:
            since = int(query.get("since", ["0"])[0])
            wait = int(query.get("wait", ["0"])[0])
        except (TypeError, ValueError):
            return error(400, "invalid query")
        if since < 0 or wait < 0 or wait > 25:
            return error(400, "invalid query")
        return (200, node.wait_for_messages(since, wait), None)

    return app
