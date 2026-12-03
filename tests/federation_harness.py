"""Two (or more) real Tor-Mail server processes plus a fake Tor: a SOCKS5 proxy that only knows the test servers' onion names.
Federation traffic must go through it (socks5h), so these tests prove there is no direct path and that only onion names are asked for."""
import base64
import hashlib
import os
import select
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
from argon2 import PasswordHasher
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.federation.identity import ServerIdentity
from app.models import Folder, User, UserKey
from app.services.auth import FOLDER_KINDS

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "correct horse battery staple 42"


def onion_for(seed: bytes) -> str:
    pub = hashlib.sha256(seed).digest()
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return base64.b32encode(pub + chk + b"\x03").decode().lower() + ".onion"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeTor:
    """SOCKS5 (no auth, CONNECT by domain name). Unknown names are refused. `requested` records every name asked for."""

    def __init__(self):
        self.routes: dict[str, int] = {}
        self.requested: list[str] = []
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                s = self.request
                try:
                    s.recv(262)
                    s.sendall(b"\x05\x00")
                    hdr = s.recv(4)
                    if len(hdr) < 4 or hdr[1] != 1:
                        return
                    if hdr[3] == 3:
                        n = s.recv(1)[0]
                        host = s.recv(n).decode()
                    else:
                        s.recv(4 if hdr[3] == 1 else 16)
                        host = "<ip>"
                    s.recv(2)
                    outer.requested.append(host)
                    port = outer.routes.get(host)
                    if port is None:
                        s.sendall(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    try:
                        up = socket.create_connection(("127.0.0.1", port), timeout=5)
                    except OSError:
                        s.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                        return
                    s.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                    with up:
                        while True:
                            r, _, _ = select.select([s, up], [], [], 30)
                            if not r:
                                return
                            for a in r:
                                data = a.recv(65536)
                                if not data:
                                    return
                                (up if a is s else s).sendall(data)
                except OSError:
                    return

        class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.port = free_port()
        self.server = S(("127.0.0.1", self.port), H)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class Instance:
    def __init__(self, name: str, tmp: Path, tor: FakeTor, extra_env: dict | None = None):
        self.name, self.tmp, self.tor = name, tmp / name, tor
        self.tmp.mkdir()
        self.port = free_port()
        self.onion = onion_for(name.encode())
        self.db_path = self.tmp / "db.sqlite"
        self.key_path = self.tmp / "federation_key.pem"
        self.identity = ServerIdentity.generate()
        self.identity.save(self.key_path)
        self.env = {
            **os.environ, "TORMAIL_ENV": "development", "TORMAIL_DATABASE_URL": f"sqlite:///{self.db_path}",
            "TORMAIL_COOKIE_SECURE": "false", "TORMAIL_SECRET_KEY": f"{name}-" + "k" * 40,
            "TORMAIL_FEDERATION_ENABLED": "true", "TORMAIL_FEDERATION_ONION": self.onion,
            "TORMAIL_FEDERATION_KEY_PATH": str(self.key_path), "TORMAIL_FEDERATION_SOCKS_PROXY": f"socks5h://127.0.0.1:{tor.port}",
            "TORMAIL_FEDERATION_BACKOFF_BASE_SECONDS": "1", "TORMAIL_FEDERATION_BACKOFF_CAP_SECONDS": "2",
            "TORMAIL_FEDERATION_WORKER_INTERVAL_SECONDS": "0.3", "TORMAIL_FEDERATION_REQUEST_TIMEOUT_SECONDS": "5",
            "TORMAIL_ARGON2_TIME_COST": "1", "TORMAIL_ARGON2_MEMORY_KIB": "64", "TORMAIL_ARGON2_PARALLELISM": "1",
            **(extra_env or {}),
        }
        subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=ROOT, env=self.env, check=True, capture_output=True)
        self.engine = create_engine(f"sqlite:///{self.db_path}")
        self.session = sessionmaker(self.engine, expire_on_commit=False)
        self.proc = None
        tor.routes[self.onion] = self.port

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:factory", "--factory", "--host", "127.0.0.1", "--port", str(self.port), "--no-access-log"],
            cwd=ROOT, env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(150):
            try:
                if httpx.get(f"http://127.0.0.1:{self.port}/healthz", timeout=1).status_code == 200:
                    return
            except httpx.HTTPError:
                time.sleep(0.1)
        self.proc.kill()
        raise RuntimeError("instance did not start: " + self.proc.stderr.read().decode())

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(timeout=10)
            self.proc = None

    def add_user(self, username: str, with_key: bool = True) -> User:
        with self.session() as db:
            u = User(username=username, password_hash=PasswordHasher(time_cost=1, memory_cost=64, parallelism=1).hash(PASSWORD))
            db.add(u)
            db.flush()
            db.add_all(Folder(user_id=u.id, kind=k) for k in FOLDER_KINDS)
            if with_key:
                db.add(UserKey(user_id=u.id, public_key_armored="-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nx\n-----END PGP PUBLIC KEY BLOCK-----",
                               fingerprint=hashlib.sha1(username.encode()).hexdigest().upper(), is_active=True))
            db.commit()
            db.expunge(u)
            return u

    def trust(self, other: "Instance") -> None:
        from app.federation import trust
        with self.session() as db:
            srv = trust.add_server(db, "test", "owner", other.onion, __import__("app.federation.identity", fromlist=["x"]).public_b64(other.identity.public_raw))
            trust.approve(db, "test", "owner", other.onion, srv.fingerprint)
            db.commit()

    def login(self, username: str) -> httpx.Client:
        c = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", timeout=30)
        r = c.post("/api/auth/login", json={"username": username, "password": PASSWORD})
        assert r.status_code == 200, r.text
        c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
        return c
