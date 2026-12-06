"""Federation key management on the server (no web access). Usage:
  python -m scripts.federation init                   create the identity key (refuses to overwrite)
  python -m scripts.federation show                   print this server's onion address, public key and fingerprint
  python -m scripts.federation rotate STATEMENT_FILE  make a new key; the old key signs a statement for peers; the old key file is kept
  python -m scripts.federation rotation-queue FILE    queue an existing statement file for delivery (if `rotate` could not)
  python -m scripts.federation rotation-status        show whether each trusted peer has acknowledged our statement
  python -m scripts.federation accept ONION FILE      apply a peer's rotation statement by hand (valid only if the key we pinned signed it)
`rotate` queues the statement for every trusted peer; after you restart, the server delivers it over Tor and retries until each peer answers.
Until a peer accepts it, that peer refuses our requests (they are signed with the new key); queued messages wait and retry.
Trust decisions (add, approve, block, revoke) are made in the admin panel."""
import json
import os
import sys
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.database import make_engine
from app.federation import identity, rotation, trust
from app.models import FederationRotation


def _print_identity(s, ident) -> None:
    print("onion:      ", s.federation_onion or "(set TORMAIL_FEDERATION_ONION)")
    print("public key: ", identity.public_b64(ident.public_raw))
    print("fingerprint:", ident.fingerprint)


def main(argv: list[str]) -> int:
    s = get_settings()
    cmd = argv[0] if argv else ""
    if cmd == "init":
        ident = identity.ServerIdentity.generate()
        try:
            ident.save(s.federation_key_path)
        except FileExistsError:
            print(f"{s.federation_key_path} already exists; refusing to overwrite. Use `rotate` to replace it.")
            return 1
    elif cmd == "show":
        ident = identity.ServerIdentity.load(s.federation_key_path)
    elif cmd == "rotate" and len(argv) == 2:
        old = identity.ServerIdentity.load(s.federation_key_path)
        new = identity.ServerIdentity.generate()
        statement = trust.make_rotation_statement(old, s.federation_onion, new.public_raw)
        out = Path(argv[1])
        if out.exists():
            print(f"{out} already exists; refusing to overwrite.")
            return 1
        out.write_text(json.dumps(statement, indent=2) + "\n")
        key_path = Path(s.federation_key_path)
        backup = key_path.with_name(f"{key_path.name}.old-{old.fingerprint.replace(' ', '')[:8]}")
        os.rename(key_path, backup)            # the old key is kept (0600) so you can still sign for peers who have not yet switched
        new.save(key_path)
        print(f"Old key kept as {backup}. Statement written to {out}.")
        db = sessionmaker(make_engine(s.database_url, s))()
        try:
            queued = rotation.enqueue(db, statement)
        except Exception as e:  # noqa: BLE001 - the key is already replaced; do not stop halfway
            db.rollback()
            print(f"WARNING: could not queue the statement for automatic delivery ({type(e).__name__}). Is the database migrated and reachable?")
            print(f"Give {out} to each peer operator to apply with `accept`, or fix the database and run `python -m scripts.federation rotation-queue FILE`.")
        else:
            print(f"Restart this server: it will send the statement to the {queued} trusted peer(s) itself and retry until they answer.")
            print("Check progress with: python -m scripts.federation rotation-status. Giving the file to a peer operator by hand still works.")
        finally:
            db.close()
        ident = new
    elif cmd == "rotation-queue" and len(argv) == 2:
        statement = json.loads(Path(argv[1]).read_text())
        db = sessionmaker(make_engine(s.database_url, s))()
        try:
            print(f"queued for {rotation.enqueue(db, statement)} trusted peer(s)")
        finally:
            db.close()
        return 0
    elif cmd == "rotation-status":
        db = sessionmaker(make_engine(s.database_url, s))()
        try:
            for r in db.scalars(select(FederationRotation).order_by(FederationRotation.created_at)):
                print(f"{r.server}  {r.state}  attempts={r.attempts}  {r.last_error}")
        finally:
            db.close()
        return 0
    elif cmd == "accept" and len(argv) == 3:
        statement = json.loads(Path(argv[2]).read_text())
        db = sessionmaker(make_engine(s.database_url, s))()
        try:
            srv = trust.accept_rotation(db, argv[1], statement)
            db.commit()
        except trust.TrustError as e:
            db.commit()                          # a refused statement is audited
            print("refused:", e)
            return 1
        print(f"{srv.onion} now pinned to fingerprint {srv.fingerprint}")
        return 0
    else:
        print(__doc__)
        return 2
    _print_identity(s, ident)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
