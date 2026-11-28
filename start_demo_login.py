"""Serve the local demo login page and route logins to their peers."""

import argparse
import json
from contextlib import closing
from html import escape
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from urllib.parse import parse_qs

from daemon import StreapRous

HOST = "127.0.0.1"
PORT = 9010
PEER_PORTS = {"demo0": 9001, "demo1": 9002, "demo2": 9003}
PAGE = Path(__file__).resolve().parent / "www" / "demo-login.html"


def create_app(port):
    """Build the shared login page for the three local demo peers."""
    app = StreapRous()
    authority = "{}:{}".format(HOST, port)
    origin = "http://" + authority
    template = PAGE.read_text(encoding="utf-8")

    def render(status=200, error=""):
        return status, template.replace("<!-- ERROR -->", escape(error)), {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
        }

    @app.route("/index.html")
    def index(headers, body):
        if headers.get("host") != authority:
            return 303, "", {"Location": origin + "/"}
        return render()

    @app.route("/demo-login", methods=["POST"])
    def login(headers, body):
        if (headers.get("host") != authority
                or headers.get("origin", origin) != origin):
            return render(403, "Hãy mở lại trang đăng nhập chung.")
        try:
            fields = parse_qs(body, keep_blank_values=True, max_num_fields=2)
        except ValueError:
            return render(400, "Dữ liệu đăng nhập không hợp lệ.")
        username = fields.get("username", [""])[0].strip()
        password = fields.get("password", [""])[0]
        if not username or not password:
            return render(400, "Nhập đủ tên đăng nhập và mật khẩu.")
        peer_port = PEER_PORTS.get(username)
        if peer_port is None:
            return render(401, "Sai tên đăng nhập hoặc mật khẩu.")

        payload = json.dumps({"username": username, "password": password})
        try:
            with closing(HTTPConnection(HOST, peer_port, timeout=8)) as peer:
                peer.request("POST", "/login", payload, {
                    "Content-Type": "application/json",
                })
                response = peer.getresponse()
                status = response.status
                cookie = response.getheader("Set-Cookie")
        except (OSError, HTTPException):
            return render(502, "Peer chưa sẵn sàng. Hãy thử lại sau.")

        if status == 401:
            return render(401, "Sai tên đăng nhập hoặc mật khẩu.")
        if status == 409:
            return render(409, "Peer đang được dùng bởi tài khoản khác.")
        if status != 200 or not cookie:
            return render(502, "Peer chưa sẵn sàng. Hãy thử lại sau.")

        # Both ports use the same loopback host, so the peer cookie follows.
        return 303, "", {
            "Location": "http://{}:{}/".format(HOST, peer_port),
            "Set-Cookie": cookie,
            "Cache-Control": "no-store",
        }

    return app


def main():
    """Start the demo login page on the loopback interface."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    app = create_app(args.port)
    app.prepare_address(HOST, args.port)
    app.run()


if __name__ == "__main__":
    main()
