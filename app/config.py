"""Application configuration.

All settings come from environment variables (or a local .env file in dev).
In production mode the app refuses to start with insecure settings instead of
silently downgrading security.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ConfigError(RuntimeError):
    """Raised when production configuration is unsafe."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TORMAIL_", env_file=".env", extra="ignore")

    env: Literal["development", "test", "production"] = "development"
    database_url: str = "sqlite:///./dev.db"
    # PgBouncer (transaction pooling): see docs/PGBOUNCER.md. `database_url` then points at PgBouncer, and `database_direct_url` at PostgreSQL itself
    # (used for LISTEN/NOTIFY and for migrations, which do not work through a transaction pooler).
    db_pgbouncer: bool = False
    database_direct_url: str | None = None
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_timeout_seconds: int = Field(default=10, ge=1, le=120)       # wait for a free connection, then answer 503
    db_statement_timeout_ms: int = Field(default=15000, ge=100)          # PostgreSQL: a runaway query is cancelled
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=60)

    # Secret used to sign short-lived tokens (PoW challenges, CSRF). No default in prod.
    secret_key: str = ""

    # Network binding. Must stay on a local interface; Tor forwards to it.
    bind_host: str = "127.0.0.1"
    bind_port: int = 8000

    # Federation (optional; off by default). The onion address is this server's own v3 address; the key file is a 0600 Ed25519
    # key created with `python -m scripts.federation init`.
    federation_enabled: bool = False
    federation_onion: str = ""
    federation_key_path: str = "federation_key.pem"
    federation_socks_proxy: str = "socks5h://127.0.0.1:9050"     # Tor's SOCKS port; `socks5h` so the proxy resolves .onion names
    federation_max_attempts: int = Field(default=12, ge=1, le=100)
    federation_backoff_base_seconds: int = Field(default=30, ge=1)
    federation_backoff_cap_seconds: int = Field(default=21600, ge=1)
    federation_request_timeout_seconds: int = Field(default=60, ge=1, le=300)
    federation_max_queue_per_server: int = Field(default=1000, ge=1)
    federation_in_per_hour: int = Field(default=2000, ge=1)       # accepted deliveries per sending server per hour
    federation_worker_interval_seconds: float = Field(default=5.0, ge=0.1)
    federation_keylookups_per_hour: int = Field(default=60, ge=1)   # remote key lookups per local user per hour
    federation_max_attachments: int = Field(default=3, ge=0, le=10)      # per chat message sent to another server
    federation_staged_blobs_per_sender: int = Field(default=50, ge=1)
    federation_worker_threads: int = Field(default=4, ge=1, le=32)

    # Cookies
    cookie_secure: bool = True
    session_idle_minutes: int = Field(default=30, ge=1, le=1440)
    session_absolute_hours: int = Field(default=12, ge=1, le=168)

    # Password hashing (Argon2id)
    argon2_time_cost: int = Field(default=3, ge=1)
    argon2_memory_kib: int = Field(default=65536, ge=8)
    argon2_parallelism: int = Field(default=2, ge=1)
    require_admin_mfa: bool = False        # when true, an administrator without an enrolled authenticator gets no access to /api/admin
    chat_poll_recheck_seconds: float = Field(default=5.0, ge=1, le=60)     # idle long polls re-query this often; raise to 30 with ONE app process (wake-ups are in-process)
    auth_max_concurrent: int = Field(default=4, ge=1, le=64)               # password hashes running at once (each uses argon2_memory_kib)
    auth_queue_timeout_seconds: float = Field(default=5.0, ge=0.1, le=60)   # how long a login waits for a slot before 503

    # Abuse limits (no IP addresses are used or stored)
    pow_difficulty_bits: int = Field(default=20, ge=0, le=32)
    register_global_per_hour: int = Field(default=60, ge=1)
    login_global_per_minute: int = Field(default=300, ge=1)
    login_lock_threshold: int = Field(default=5, ge=1)
    max_message_bytes: int = Field(default=256 * 1024, ge=1024)
    max_recipients: int = Field(default=20, ge=1)
    send_per_hour: int = Field(default=60, ge=1)
    send_per_day: int = Field(default=300, ge=1)
    page_size_default: int = Field(default=25, ge=1)
    page_size_max: int = Field(default=50, ge=1)
    max_request_bytes: int = Field(default=512 * 1024, ge=1024)

    # Chat
    chat_max_message_bytes: int = Field(default=64 * 1024, ge=1024)
    chat_max_blob_bytes: int = Field(default=2 * 1024 * 1024, ge=1024)   # encrypted attachment, per file
    chat_max_members: int = Field(default=50, ge=2)
    chat_send_per_minute: int = Field(default=60, ge=1)
    chat_blobs_per_day: int = Field(default=100, ge=1)
    chat_new_per_hour: int = Field(default=30, ge=1)
    chat_user_blob_quota_bytes: int = Field(default=50 * 1024 * 1024, ge=1024)   # stored attachments per account
    max_drafts_per_user: int = Field(default=50, ge=1, le=500)
    scheduled_max_pending: int = Field(default=20, ge=1, le=500)
    scheduled_max_days: int = Field(default=30, ge=1, le=365)
    scheduled_interval_seconds: float = Field(default=30.0, ge=0.2, le=600)
    max_labels_bytes: int = Field(default=400_000, ge=1_000, le=5_000_000)
    mail_user_sent_quota_bytes: int = Field(default=100 * 1024 * 1024, ge=1024)  # stored sent mail per account

    # Lets users store a passphrase-encrypted copy of their private key on the server. Off by default: anyone with the
    # database could then guess passphrases offline. Turn on only if you accept that for your users.
    allow_server_key_backup: bool = False

    # Directory (mounted read-only) where the host-side backup and update scripts write small JSON status files.
    status_dir: str = "/var/lib/tormail-status"
    socket_path: str = "/run/tormail/app.sock"      # only used by the operator health page to check that the socket exists

    # Shown on the privacy page. Plain text; set it to how users can reach the operator.
    operator_contact: str = Field(default="", max_length=300)

    # Data retention
    trash_purge_days: int = Field(default=30, ge=1)

    @model_validator(mode="after")
    def _validate_pgbouncer(self) -> "Settings":
        if self.db_pgbouncer and self.database_url.startswith(("postgresql", "postgres")) and not self.database_direct_url:
            raise ConfigError("TORMAIL_DB_PGBOUNCER needs TORMAIL_DATABASE_DIRECT_URL (the real PostgreSQL address, used for LISTEN/NOTIFY and migrations)")
        return self

    @model_validator(mode="after")
    def _validate_for_environment(self) -> "Settings":
        if self.env != "production":
            return self
        problems: list[str] = []
        if len(self.secret_key) < 32 or self.secret_key.startswith("change-me"):
            problems.append("TORMAIL_SECRET_KEY must be set to a random value of 32+ characters")
        if self.bind_host not in ("127.0.0.1", "::1"):
            # Docker deployments bind inside an isolated internal network; they must opt in explicitly.
            if not _internal_network_ack():
                problems.append(
                    "TORMAIL_BIND_HOST must be a loopback address (or set "
                    "TORMAIL_INTERNAL_NETWORK_ACK=1 when running on an isolated container network)"
                )
        if not self.cookie_secure:
            problems.append("TORMAIL_COOKIE_SECURE must not be disabled in production")
        if self.database_url.startswith("sqlite"):
            problems.append("SQLite is for development/testing only; use PostgreSQL in production")
        if self.argon2_time_cost < 2 or self.argon2_memory_kib < 19456:
            problems.append("Argon2id parameters are below the OWASP minimum (t>=2, m>=19456 KiB)")
        if problems:
            raise ConfigError("Unsafe production configuration:\n - " + "\n - ".join(problems))
        return self


def _internal_network_ack() -> bool:
    import os

    return os.environ.get("TORMAIL_INTERNAL_NETWORK_ACK") == "1"


@lru_cache
def get_settings() -> Settings:
    return Settings()
