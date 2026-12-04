"""Operator command line (run on the server, inside the app container).

    docker compose exec app python -m scripts.admin promote alice owner      # roles: owner | security | support | operator
    docker compose exec app python -m scripts.admin demote alice
    docker compose exec app python -m scripts.admin list
    docker compose exec app python -m scripts.admin mfa-enroll alice     # prints a secret once; add it to an authenticator app
    docker compose exec app python -m scripts.admin mfa-remove alice
    docker compose exec app python -m scripts.admin mfa-seal             # seals authenticator secrets stored before sealing existed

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
    ok_shape = bool(argv) and ((argv[0] == "list") or (argv[0] in ("demote", "mfa-enroll", "mfa-remove") and len(argv) == 2) or (argv[0] == "mfa-seal" and len(argv) == 1) or (argv[0] == "promote" and len(argv) in (2, 3)))
    if not ok_shape:
        print(__doc__)
        return 2
    settings = get_settings()
    db = sessionmaker(make_engine(settings.database_url, settings))()
    try:
        if argv[0] == "list":
            for name, role in db.execute(select(User.username, User.admin_role).where(User.is_admin.is_(True)).order_by(User.username)):
                print(f"{name}\t{role}")
            return 0
        if argv[0] == "mfa-seal":
            try:
                print(f"{svc.mfa_seal_all(db, settings)} authenticator secret(s) sealed")
            except svc.Refused as e:
                print(str(e))
                return 1
            return 0
        if argv[0] in ("mfa-enroll", "mfa-remove"):
            try:
                if argv[0] == "mfa-remove":
                    svc.mfa_remove(db, argv[1])
                    print(f"{argv[1].lower()}: authenticator removed")
                else:
                    secret, uri = svc.mfa_enroll(db, settings, argv[1])
                    print(f"Secret (shown once): {secret}\nURI: {uri}")
            except svc.NotFound:
                print("No such account.")
                return 1
            except svc.Refused as e:
                print(str(e))
                return 1
            return 0
        try:
            role = (argv[2] if len(argv) == 3 else "owner") if argv[0] == "promote" else None
            svc.set_admin(db, argv[1], role)
        except ValueError:
            print("Unknown role. Use one of: " + ", ".join(svc.ROLES))
            return 2
        except svc.NotFound:
            print("No such account. Register it normally first, then promote it.")
            return 1
        print(f"{argv[1].lower()}: {('now an administrator, role ' + role) if role else 'no longer an administrator'}")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
