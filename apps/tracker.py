"""Tracker web application: login, peer registry and channels."""

import json
import logging
import os
from urllib.parse import parse_qs

from core.auth import (
    SessionStore,
    UserStore,
    format_cookie,
    parse_basic,
    parse_cookies,
)
from core.presence import DEFAULT_UDP_PORT, PresenceServer
from core.tracker_state import TrackerState
from daemon import StreapRous

logger = logging.getLogger(__name__)
app = StreapRous()

USERS = UserStore(
    os.environ.get("TRACKER_USERS", os.path.join("db", "users.json"))
)
SESSIONS = SessionStore(
    ttl=int(os.environ.get("SESSION_TTL", "1800")),
    cookie_name=os.environ.get("TRACKER_COOKIE", "tracker_session"),
)
STATE = TrackerState(peer_ttl=int(os.environ.get("PEER_TTL", "15")))
PRESENCE = None
MAX_TEXT = 4000


def _json_body(body):
    """Parse a JSON object body, returning None when invalid."""
    try:
        data = json.loads(body or "{}")
    except (json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _current_user(headers):
    """Return (username, token) from the session cookie."""
    cookies = parse_cookies((headers or {}).get("cookie", ""))
    token = cookies.get(SESSIONS.cookie_name)
    if token is None:
        return None, None
    return SESSIONS.get(token), token


def _unauthorized():
    """Return the standard 401 tuple."""
    return (401, {"error": "unauthorized"}, None)


@app.route("/login", methods=["POST"])
def login(headers=None, body=""):
    """Validate credentials and set a session cookie."""
    data = _json_body(body)
    if data is None:
        return (400, {"error": "invalid json"}, None)
    username = data.get("username")
    password = data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return (400, {"error": "missing fields"}, None)
    if USERS.authenticate(username, password) is None:
        return (401, {"error": "invalid credentials"}, None)
    token = SESSIONS.create(username)
    cookie = format_cookie(SESSIONS.cookie_name, token, SESSIONS.ttl)
    return (
        200,
        {"ok": True, "username": username},
        {"Set-Cookie": cookie},
    )


@app.route("/submit-info", methods=["POST"])
def submit_info(headers=None, body=""):
    """Register or update the caller's listening ports."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    data = _json_body(body)
    if data is None:
        return (400, {"error": "invalid json"}, None)
    try:
        http_port = int(data["http_port"])
        p2p_port = int(data["p2p_port"])
    except (KeyError, TypeError, ValueError):
        return (400, {"error": "invalid ports"}, None)
    if not (1 <= http_port <= 65535):
        return (400, {"error": "invalid ports"}, None)
    if not (1 <= p2p_port <= 65535):
        return (400, {"error": "invalid ports"}, None)
    ip = (headers or {}).get("x-client-ip")
    if not ip:
        return (400, {"error": "missing client ip"}, None)
    hb_key = STATE.submit_info(user, ip, http_port, p2p_port)
    udp_port = PRESENCE.port if PRESENCE is not None else None
    return (
        200,
        {
            "ok": True,
            "ip": ip,
            "hb_key": hb_key,
            "udp_port": udp_port,
        },
        None,
    )


@app.route("/get-list", methods=["GET"])
def get_list(headers=None, body=""):
    """Return online peers within the tracker TTL."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    return (200, {"peers": STATE.get_peers()}, None)


@app.route("/session-key", methods=["POST"])
def session_key(headers=None, body=""):
    """Return the pairwise key for the cookie's user and ``peer``."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    data = _json_body(body)
    if data is None:
        return (400, {"error": "invalid json"}, None)
    peer = data.get("peer")
    if not isinstance(peer, str) or not peer:
        return (400, {"error": "missing peer"}, None)
    if not STATE.has_peer(peer):
        return (404, {"error": "unknown peer"}, None)
    return (200, {"key": STATE.session_key(user, peer)}, None)


@app.route("/get-channels", methods=["GET"])
def get_channels(headers=None, body=""):
    """Return channels the caller belongs to."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    return (
        200,
        {"channels": STATE.get_channels_for(user)},
        None,
    )


@app.route("/add-list", methods=["POST"])
def add_list(headers=None, body=""):
    """Create a channel and add the caller as a member."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    data = _json_body(body)
    if data is None:
        return (400, {"error": "invalid json"}, None)
    name = data.get("name")
    if data.get("type") != "channel" or not isinstance(name, str):
        return (400, {"error": "invalid channel"}, None)
    members = STATE.add_channel(name, user)
    return (200, {"channel": name, "members": members}, None)


@app.route("/relay", methods=["POST"])
def relay(headers=None, body=""):
    """Route authenticated chat through the tracker."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    data = _json_body(body)
    if data is None:
        return (400, {"error": "invalid json"}, None)
    text = data.get("text")
    target = data.get("target")
    channel = data.get("channel")
    if not isinstance(text, str) or not text:
        return (400, {"error": "invalid text"}, None)
    if len(text) > MAX_TEXT:
        return (400, {"error": "text too long"}, None)
    if target is not None and not isinstance(target, str):
        return (400, {"error": "invalid target"}, None)
    if channel is not None and not isinstance(channel, str):
        return (400, {"error": "invalid channel"}, None)
    if target is not None and channel is not None:
        return (400, {"error": "ambiguous recipient"}, None)
    if target == user:
        return (400, {"error": "cannot send to self"}, None)
    result = STATE.relay_message(
        user, text, target=target, channel=channel
    )
    if result.get("error") == "target_offline":
        return (404, {"error": "target not online"}, None)
    if result.get("error") == "not_channel_member":
        return (403, {"error": "not a channel member"}, None)
    return (200, result, None)


@app.route("/relay-inbox", methods=["GET"])
def relay_inbox(headers=None, body=""):
    """Long-poll messages queued for the authenticated session user."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    query = parse_qs((headers or {}).get("x-query", ""))
    try:
        since = int(query.get("since", ["0"])[0])
        wait = int(query.get("wait", ["0"])[0])
    except (TypeError, ValueError):
        return (400, {"error": "invalid query"}, None)
    if since < 0 or wait < 0 or wait > 25:
        return (400, {"error": "invalid query"}, None)
    return (200, STATE.relay_inbox(user, since, wait), None)


@app.route("/heartbeat", methods=["POST"])
def heartbeat(headers=None, body=""):
    """Refresh the caller's last_seen timestamp."""
    user, _ = _current_user(headers)
    if user is None:
        return _unauthorized()
    STATE.heartbeat(user)
    return (200, {"ok": True}, None)


@app.route("/logout", methods=["POST"])
def logout(headers=None, body=""):
    """Destroy the session and mark the peer offline."""
    user, token = _current_user(headers)
    if user is None:
        return _unauthorized()
    SESSIONS.destroy(token)
    STATE.logout(user)
    return (200, {"ok": True}, None)


@app.route("/whoami-basic", methods=["GET"])
def whoami_basic(headers=None, body=""):
    """Prove Basic Auth support (RFC 7235)."""
    creds = parse_basic((headers or {}).get("authorization", ""))
    challenge = {"WWW-Authenticate": 'Basic realm="tracker"'}
    if creds is None:
        return (401, {"error": "unauthorized"}, challenge)
    username, password = creds
    if USERS.authenticate(username, password) is None:
        return (401, {"error": "unauthorized"}, challenge)
    return (200, {"username": username}, None)


@app.route("/ping", methods=["GET"])
def ping(headers=None, body=""):
    """Return readiness JSON for local simulation."""
    return (200, {"ok": True}, None)


def create_tracker(ip, port, udp_port=None):
    """Start HTTP and UDP presence listeners on ``ip``."""
    global PRESENCE
    if udp_port is None:
        udp_port = int(
            os.environ.get("TRACKER_UDP_PORT", str(DEFAULT_UDP_PORT))
        )
    bind_ip = ip or "0.0.0.0"
    http_host = "127.0.0.1" if bind_ip == "0.0.0.0" else bind_ip
    http_url = "http://{}:{}".format(http_host, port)
    try:
        PRESENCE = PresenceServer(
            STATE, bind_ip, udp_port, http_url
        )
        PRESENCE.start()
        logger.info(
            "presence UDP listener on %s:%s",
            bind_ip, PRESENCE.port,
        )
    except OSError as exc:
        logger.warning("presence UDP listener failed: %s", exc)
        PRESENCE = None
    app.prepare_address(ip, port)
    app.run()
