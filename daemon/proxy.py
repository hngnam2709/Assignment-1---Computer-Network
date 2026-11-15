#
# Copyright (C) 2026 pdnguyen of HCMC University of Technology VNU-HCM.
# All rights reserved.
# This file is part of the CO3093/CO3094 course.
#
# StreapRous release
#
# The authors hereby grant to Licensee personal permission to use
# and modify the Licensed Source Code for the sole purpose of studying
# while attending the course
#

"""
daemon.proxy
~~~~~~~~~~~~~~~~~

This module implements a simple proxy server using Python's socket and threading libraries.
It routes incoming HTTP requests to backend services based on hostname mappings and returns
the corresponding responses to clients.

Requirement:
-----------------
- socket: provides socket networking interface.
- threading: enables concurrent client handling via threads.
- response: customized :class: `Response <Response>` utilities.
- httpadapter: :class: `HttpAdapter <HttpAdapter >` adapter for HTTP request processing.
- dictionary: :class: `CaseInsensitiveDict <CaseInsensitiveDict>` for managing headers and cookies.

"""
import socket
import threading
from http import HTTPStatus
from .response import *
from .httpadapter import HttpAdapter
from .dictionary import CaseInsensitiveDict

#: A dictionary mapping hostnames to backend IP and port tuples.
#: Used to determine routing targets for incoming requests.
PROXY_PASS = {
    "192.168.56.103:8080": ('192.168.56.103', 9000),
    "app1.local": ('192.168.56.103', 9001),
    "app2.local": ('192.168.56.103', 9002),
}

_RR_LOCK = threading.Lock()
_RR_COUNTERS = {}


def _error_response(status, message):
    """Build a small text/plain error response."""
    body = "{} {}".format(status, message).encode("utf-8")
    reason = HTTPStatus(status).phrase
    head = (
        "HTTP/1.1 {} {}\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Content-Length: {}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).format(status, reason, len(body)).encode("utf-8")
    return head + body


def _read_request(conn, max_body=1024 * 1024):
    """Read headers and the full Content-Length body."""
    raw = b""
    while True:
        chunk = conn.recv(65536)
        if not chunk:
            return raw
        raw += chunk
        if len(raw) > max_body + 65536:
            return None
        head, separator, body = raw.partition(b"\r\n\r\n")
        if not separator:
            continue
        length = 0
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                try:
                    length = int(line.split(b":", 1)[1])
                except ValueError:
                    length = 0
                break
        if length > max_body:
            return None
        if len(body) >= length:
            return raw


def forward_request(host, port, request):
    """Forward raw bytes to a backend; return None on failure."""
    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.settimeout(3)
    try:
        backend.connect((host, port))
        backend.settimeout(30)
        backend.sendall(request)
        response = b""
        while True:
            try:
                chunk = backend.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            response += chunk
        return response
    except OSError as exc:
        print("[Proxy] backend error {}:{}: {}".format(
            host, port, exc))
        return None
    finally:
        backend.close()


def resolve_routing_policy(hostname, routes):
    """Return (host, port) for a hostname, or (None, None)."""
    entry = routes.get(hostname)
    if entry is None:
        return None, None
    targets, policy = entry
    if isinstance(targets, str):
        targets = [targets]
    targets = [target for target in targets if target]
    if not targets:
        return None, None
    if policy == "round-robin" and len(targets) > 1:
        with _RR_LOCK:
            index = _RR_COUNTERS.get(hostname, 0) % len(targets)
            _RR_COUNTERS[hostname] = index + 1
        target = targets[index]
    else:
        target = targets[0]
    host, _, port = target.rpartition(":")
    if not host or not port.isdigit():
        return None, None
    return host, int(port)

def handle_client(ip, port, conn, addr, routes):
    """Read one request, route by Host, and relay the response."""
    try:
        raw = _read_request(conn)
        if raw is None:
            conn.sendall(_error_response(413, "Payload Too Large"))
            return
        if not raw:
            return
        hostname = None
        for line in raw.split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                hostname = line.split(b":", 1)[1].strip()
                break
        if not hostname:
            conn.sendall(_error_response(400, "Missing Host"))
            return
        hostname = hostname.decode("latin-1").split(":", 1)[0].lower()
        resolved = resolve_routing_policy(hostname, routes)
        if resolved[0] is None:
            conn.sendall(_error_response(404, "Unknown Host"))
            return
        resolved_host, resolved_port = resolved
        print("[Proxy] {} Host {} -> {}:{}".format(
            addr, hostname, resolved_host, resolved_port))
        response = forward_request(
            resolved_host, resolved_port, raw
        )
        if not response:
            conn.sendall(_error_response(502, "Bad Gateway"))
            return
        conn.sendall(response)
    except OSError as exc:
        print("[Proxy] client error {}: {}".format(addr, exc))
    finally:
        try:
            conn.close()
        except OSError:
            pass


def run_proxy(ip, port, routes):
    """Accept connections and handle each in a daemon thread."""
    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        proxy.bind((ip, port))
        proxy.listen(50)
        print("[Proxy] Listening on IP {} port {}".format(ip, port))
        while True:
            conn, addr = proxy.accept()
            threading.Thread(
                target=handle_client,
                args=(ip, port, conn, addr, routes),
                daemon=True,
            ).start()
    except socket.error as exc:
        print("[Proxy] socket error: {}".format(exc))
    finally:
        proxy.close()

def create_proxy(ip, port, routes):
    """
    Entry point for launching the proxy server.

    :params ip (str): IP address to bind the proxy server.
    :params port (int): port number to listen on.
    :params routes (dict): dictionary mapping hostnames and location.
    """

    run_proxy(ip, port, routes)
