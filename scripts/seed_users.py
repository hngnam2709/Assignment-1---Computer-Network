"""Create demo users in db/users.json."""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEMO_USERS = {
    "alice": "alice-demo",
    "bob": "bob-demo",
    "carol": "carol-demo",
}


def main():
    """Hash demo passwords and write the user store."""
    sys.path.insert(0, ROOT)
    from core.auth import hash_password

    os.makedirs(os.path.join(ROOT, "db"), exist_ok=True)
    users = {
        name: {"password": hash_password(password)}
        for name, password in DEMO_USERS.items()
    }
    path = os.path.join(ROOT, "db", "users.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(users, handle, indent=2)
    for name, password in DEMO_USERS.items():
        print("{}: {}".format(name, password))


if __name__ == "__main__":
    main()
