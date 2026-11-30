"""Operator command line (run on the server, inside the app container).

    docker compose exec app python -m scripts.admin promote alice     # give an existing account the operator role
    docker compose exec app python -m scripts.admin demote alice
    docker compose exec app python -m scripts.admin list

The web interface cannot create administrators. An administrator manages accounts and the service; the role grants no
access to anyone's messages or keys (see SECURITY.md)."""
import sys

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import make_engine
from app.models import User
from app.services import admin as svc


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("promote", "demote", "list") or (argv[0] != "list" and len(argv) != 2):
        print(__doc__)
        return 2
    settings = get_settings()
    db = sessionmaker(make_engine(settings.database_url, settings))()
    try:
        if argv[0] == "list":
            for name in db.scalars(select(User.username).where(User.is_admin.is_(True)).order_by(User.username)):
                print(name)
            return 0
        try:
            svc.set_admin(db, argv[1], argv[0] == "promote")
        except svc.NotFound:
            print("No such account. Register it normally first, then promote it.")
            return 1
        print(f"{argv[1].lower()}: {'now an administrator' if argv[0] == 'promote' else 'no longer an administrator'}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
