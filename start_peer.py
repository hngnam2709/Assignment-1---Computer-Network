"""Start a peer daemon (HTTP app plus P2P listener)."""

import argparse
import logging
import signal

from apps.peer import create_peer_app
from p2p.node import PeerNode


def _install_shutdown(node):
    """Send BYE/logout and close sockets on SIGINT or SIGTERM."""
    def shutdown(_signum, _frame):
        node.logout()
        node.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)


def main():
    """Parse arguments, start the listener and run the HTTP app."""
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    parser = argparse.ArgumentParser(prog="peer")
    parser.add_argument("--ip", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=8000)
    parser.add_argument("--p2p-port", type=int, default=8001)
    parser.add_argument(
        "--tracker-url", default="http://127.0.0.1:9000"
    )
    args = parser.parse_args()
    node = PeerNode(
        args.ip,
        args.http_port,
        args.p2p_port,
        args.tracker_url,
    )
    node.start_listener()
    _install_shutdown(node)
    app = create_peer_app(node)
    app.prepare_address(args.ip, args.http_port)
    app.run()


if __name__ == "__main__":
    main()
