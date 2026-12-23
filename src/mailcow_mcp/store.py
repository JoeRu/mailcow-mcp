"""SQLite storage. It receives hashes and sealed data only, never tokens or passwords."""

import os
import sqlite3
import stat
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock
from typing import Any, Literal

Kind = Literal["code", "access", "refresh"]

_SCHEMA_VERSION = 1
_BUSY_SECONDS = 10

# connections.client_id is no foreign key: a cached client ID document expires while
# connections made with it live on.
_SCHEMA = (
    """CREATE TABLE clients (
        id TEXT PRIMARY KEY,
        source TEXT NOT NULL CHECK (source IN ('dcr', 'cimd')),
        data TEXT NOT NULL,
        expires_at REAL,
        last_used_at REAL NOT NULL
    ) STRICT""",
    """CREATE TABLE pending (
        id TEXT PRIMARY KEY,
        data TEXT NOT NULL,
        expires_at REAL NOT NULL
    ) STRICT""",
    """CREATE TABLE connections (
        id TEXT PRIMARY KEY,
        mailbox TEXT NOT NULL,
        client_id TEXT NOT NULL,
        scopes TEXT NOT NULL,
        sealed_password BLOB NOT NULL,
        created_at REAL NOT NULL,
        last_used_at REAL NOT NULL
    ) STRICT""",
    # The check on hash refuses a raw token passed by mistake.
    """CREATE TABLE secrets (
        hash TEXT PRIMARY KEY CHECK (length(hash) = 64 AND hash NOT GLOB '*[^0-9a-f]*'),
        kind TEXT NOT NULL CHECK (kind IN ('code', 'access', 'refresh')),
        connection_id TEXT NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
        wrapped_key BLOB NOT NULL,
        expires_at REAL NOT NULL,
        used_at REAL,
        data TEXT NOT NULL
    ) STRICT""",
    "CREATE INDEX secrets_connection ON secrets (connection_id)",
    # One row for each sent message while it counts towards the send limit.
    """CREATE TABLE sends (
        mailbox TEXT NOT NULL,
        expires_at REAL NOT NULL
    ) STRICT""",
    "CREATE INDEX sends_mailbox ON sends (mailbox, expires_at)",
)


class StoreError(Exception):
    """The database cannot be used by this version."""


@dataclass(frozen=True, slots=True)
class Connection:
    id: str
    mailbox: str
    client_id: str
    scopes: tuple[str, ...]
    sealed_password: bytes = field(repr=False)
    created_at: float
    last_used_at: float


@dataclass(frozen=True, slots=True)
class SecretRow:
    kind: Kind
    connection_id: str
    wrapped_key: bytes = field(repr=False)
    """Empty once the secret is used: only live secrets may open the connection key."""
    expires_at: float
    used_at: float | None
    data: str = field(repr=False)
    """JSON owned by the oauth module."""


class Store:
    """One database file. Safe to share between threads, and between processes."""

    def __init__(self, path: Path, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._lock = RLock()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # SQLite gives the WAL and SHM files the mode of the database. The file is not
        # opened here, because closing it would drop the locks of other connections.
        with suppress(FileExistsError):
            os.mknod(path, 0o600 | stat.S_IFREG)
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(f"{path}{suffix}", 0o600)
            except FileNotFoundError:
                if not suffix:
                    raise
        self._db = sqlite3.connect(
            path, timeout=_BUSY_SECONDS, isolation_level=None, check_same_thread=False
        )
        try:
            self._db.execute("PRAGMA foreign_keys = ON")
            self._db.execute("PRAGMA secure_delete = ON")
            self._enable_wal()
            self._db.execute("PRAGMA synchronous = FULL")
            self._create_schema()
        except BaseException:
            self._db.close()
            raise

    def _enable_wal(self) -> None:
        # SQLite does not apply the busy timeout to this change.
        deadline = time.monotonic() + _BUSY_SECONDS
        while True:
            try:
                self._db.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as error:
                busy = error.sqlite_errorcode & 0xFF == sqlite3.SQLITE_BUSY
                if not busy or time.monotonic() > deadline:
                    raise
                time.sleep(0.01)

    def _create_schema(self) -> None:
        with self._transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version > _SCHEMA_VERSION:
                raise StoreError(
                    f"the database has schema version {version}, which is newer than "
                    f"this program supports ({_SCHEMA_VERSION})"
                )
            if version == 0:
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise

    def _row(self, query: str, *values: object) -> Any:
        with self._lock:
            return self._db.execute(query, values).fetchone()

    def _truncate_wal(self) -> None:
        """Remove old page versions, which may hold deleted keys, from the WAL file."""
        with self._lock:
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # Clients: registered by DCR, or cached client ID documents

    def put_client(
        self, client_id: str, source: Literal["dcr", "cimd"], data: str, expires_at: float | None
    ) -> None:
        with self._transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO clients (id, source, data, expires_at, last_used_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (client_id, source, data, expires_at, self._clock()),
            )

    def get_client(self, client_id: str) -> str | None:
        """Return the client's data, or None if unknown or expired."""
        row = self._row(
            "SELECT data FROM clients WHERE id = ? AND (expires_at IS NULL OR expires_at > ?)",
            client_id,
            self._clock(),
        )
        return row[0] if row else None

    def mark_client_used(self, client_id: str) -> None:
        """Record the use of a DCR client, which then stays until purge finds it abandoned.

        Client ID documents still expire.
        """
        with self._transaction() as db:
            now = self._clock()
            db.execute(
                "UPDATE clients SET expires_at = NULL, last_used_at = ? "
                "WHERE id = ? AND source = 'dcr' AND (expires_at IS NULL OR expires_at > ?)",
                (now, client_id, now),
            )

    # Sign-ins in progress

    def put_pending(self, pending_id: str, data: str, expires_at: float) -> None:
        with self._transaction() as db:
            db.execute(
                "INSERT OR REPLACE INTO pending (id, data, expires_at) VALUES (?, ?, ?)",
                (pending_id, data, expires_at),
            )

    def get_pending(self, pending_id: str) -> str | None:
        row = self._row(
            "SELECT data FROM pending WHERE id = ? AND expires_at > ?", pending_id, self._clock()
        )
        return row[0] if row else None

    def take_pending(self, pending_id: str) -> str | None:
        """Return and delete a sign-in. Only one caller gets it."""
        with self._transaction() as db:
            row = db.execute(
                "DELETE FROM pending WHERE id = ? RETURNING data, expires_at", (pending_id,)
            ).fetchone()
            return row[0] if row and row[1] > self._clock() else None

    # Connections and their codes and tokens. secret_hash is always vault.token_hash(...).

    @staticmethod
    def _insert_secret(db: sqlite3.Connection, secret_hash: str, secret: SecretRow) -> None:
        db.execute(
            "INSERT INTO secrets "
            "(hash, kind, connection_id, wrapped_key, expires_at, used_at, data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                secret_hash,
                secret.kind,
                secret.connection_id,
                secret.wrapped_key,
                secret.expires_at,
                secret.used_at,
                secret.data,
            ),
        )

    def create_connection(
        self, connection: Connection, secret_hash: str, secret: SecretRow
    ) -> None:
        """Store a connection with its first secret, or neither."""
        if secret.connection_id != connection.id:
            raise ValueError("the secret belongs to another connection")
        with self._transaction() as db:
            db.execute(
                "INSERT INTO connections "
                "(id, mailbox, client_id, scopes, sealed_password, created_at, last_used_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    connection.id,
                    connection.mailbox,
                    connection.client_id,
                    " ".join(connection.scopes),
                    connection.sealed_password,
                    connection.created_at,
                    connection.last_used_at,
                ),
            )
            self._insert_secret(db, secret_hash, secret)

    def get_connection(self, connection_id: str) -> Connection | None:
        row = self._row(
            "SELECT id, mailbox, client_id, scopes, sealed_password, created_at, last_used_at "
            "FROM connections WHERE id = ?",
            connection_id,
        )
        if not row:
            return None
        return Connection(
            id=row[0],
            mailbox=row[1],
            client_id=row[2],
            scopes=tuple(row[3].split()),
            sealed_password=row[4],
            created_at=row[5],
            last_used_at=row[6],
        )

    def touch_connection(self, connection_id: str) -> None:
        with self._transaction() as db:
            db.execute(
                "UPDATE connections SET last_used_at = ? WHERE id = ?",
                (self._clock(), connection_id),
            )

    def delete_connection(self, connection_id: str) -> bool:
        """Delete a connection with all its codes and tokens."""
        with self._transaction() as db:
            deleted = db.execute("DELETE FROM connections WHERE id = ?", (connection_id,)).rowcount
        if deleted:
            self._truncate_wal()
        return deleted > 0

    def get_secret(self, secret_hash: str, kind: Kind) -> SecretRow | None:
        """Return a secret even if it is used or expired. The caller must check both."""
        row = self._row(
            "SELECT kind, connection_id, wrapped_key, expires_at, used_at, data "
            "FROM secrets WHERE hash = ? AND kind = ?",
            secret_hash,
            kind,
        )
        if not row:
            return None
        return SecretRow(
            kind=row[0],
            connection_id=row[1],
            wrapped_key=row[2],
            expires_at=row[3],
            used_at=row[4],
            data=row[5],
        )

    def exchange(self, secret_hash: str, kind: Kind, new: Sequence[tuple[str, SecretRow]]) -> bool:
        """Mark a secret used and insert its successors, in one transaction.

        Returns False and changes nothing if it is missing, used or expired; only one of
        several concurrent callers gets True. The used secret loses its wrapped key, so
        unwrap the key before the call.
        """
        with self._transaction() as db:
            now = self._clock()
            row = db.execute(
                "UPDATE secrets SET used_at = ?, wrapped_key = x'' "
                "WHERE hash = ? AND kind = ? AND used_at IS NULL AND expires_at > ? "
                "RETURNING connection_id",
                (now, secret_hash, kind, now),
            ).fetchone()
            if not row:
                return False
            for new_hash, secret in new:
                if secret.connection_id != row[0]:
                    raise ValueError("the new secret belongs to another connection")
                self._insert_secret(db, new_hash, secret)
            return True

    def delete_secret(self, secret_hash: str) -> bool:
        with self._transaction() as db:
            return db.execute("DELETE FROM secrets WHERE hash = ?", (secret_hash,)).rowcount > 0

    def purge(self, client_retention: float) -> None:
        """Delete what has expired, and connections that no code or refresh token can renew.

        Used secrets stay until they expire, so that their reuse is noticed. Used clients
        without a connection stay for client_retention seconds after their last use,
        because they return with the same ID when the user signs in again.
        """
        with self._transaction() as db:
            now = self._clock()
            for table in ("pending", "clients", "secrets", "sends"):
                db.execute(f"DELETE FROM {table} WHERE expires_at <= ?", (now,))
            db.execute(
                "DELETE FROM connections WHERE id NOT IN (SELECT connection_id FROM secrets "
                "WHERE kind IN ('code', 'refresh') AND used_at IS NULL)"
            )
            db.execute(
                "DELETE FROM clients WHERE expires_at IS NULL AND last_used_at < ? "
                "AND id NOT IN (SELECT client_id FROM connections)",
                (now - client_retention,),
            )
        self._truncate_wal()

    # Sent messages, for limits.py only

    def count_send(self, mailbox: str, limit: int, seconds: int, now: float) -> float | None:
        """Count a message for the given time and return None, in one transaction.

        If limit messages are counted already, return the seconds until there is room.
        """
        with self._transaction() as db:
            # The message that must expire before the count is below the limit.
            row = db.execute(
                "SELECT expires_at FROM sends WHERE mailbox = ? AND expires_at > ? "
                "ORDER BY expires_at DESC LIMIT 1 OFFSET ?",
                (mailbox, now, limit - 1),
            ).fetchone()
            if row:
                return float(row[0] - now)
            db.execute(
                "INSERT INTO sends (mailbox, expires_at) VALUES (?, ?)", (mailbox, now + seconds)
            )
            return None
