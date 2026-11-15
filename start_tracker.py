"""Start the tracker web application."""

import argparse
import os

from apps.tracker import create_tracker
from core.presence import DEFAULT_UDP_PORT


def main():
    """Parse arguments and run the tracker."""
    parser = argparse.ArgumentParser(prog="tracker")
    parser.add_argument("--server-ip", default="127.0.0.1")
    parser.add_argument("--server-port", type=int, default=9000)
    parser.add_argument(
        "--udp-port",
        type=int,
        default=int(
            os.environ.get("TRACKER_UDP_PORT", str(DEFAULT_UDP_PORT))
        ),
    )
    args = parser.parse_args()
    create_tracker(args.server_ip, args.server_port, args.udp_port)


if __name__ == "__main__":
    main()
