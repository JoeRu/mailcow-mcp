import json
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from pathlib import Path
from random import Random
from threading import Barrier
from typing import Any

import pytest

from mailcow_mcp.store import Connection, Kind, SecretRow, Store, StoreError
from mailcow_mcp.vault import new_connection_key, seal, token_hash, unseal, unwrap_key, wrap_key

NOW = 1_800_000_000.0
RETENTION = 1000.0


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "mailcow-mcp.db"


@pytest.fixture
def store(path: Path, clock: Clock) -> Iterator[Store]:
    store = Store(path, clock)
    yield store
    store.close()


def connection(name: str = "c1") -> Connection:
    return Connection(
        id=name,
        mailbox="user@example.org",
        client_id="client",
        scopes=("mail:read", "mail:organise"),
        sealed_password=b"sealed-" + name.encode(),
        created_at=NOW,
        last_used_at=NOW,
    )


def secret(kind: Kind, name: str = "c1", expires_at: float = NOW + 100) -> SecretRow:
    return SecretRow(
        kind=kind,
        connection_id=name,
        wrapped_key=b"wrapped-" + kind.encode(),
        expires_at=expires_at,
        used_at=None,
        data=json.dumps({"for": kind}),
    )


def race[T](calls: list[Callable[[], T]]) -> list[T]:
    """Run all calls at once, each in its own thread."""
    barrier = Barrier(len(calls))

    def run(call: Callable[[], T]) -> T:
        barrier.wait()
        return call()

    with ThreadPoolExecutor(len(calls)) as pool:
        return list(pool.map(run, calls))


def raw(path: Path) -> bytes:
    return b"".join(file.read_bytes() for file in sorted(path.parent.iterdir()))


# --- file and schema


def test_files_are_private(path: Path, store: Store) -> None:
    store.put_pending("p", "{}", NOW + 1)
    modes = {file.name: stat.S_IMODE(file.stat().st_mode) for file in path.parent.iterdir()}
    assert modes == {path.name: 0o600, f"{path.name}-wal": 0o600, f"{path.name}-shm": 0o600}
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_existing_files_are_made_private(path: Path, store: Store) -> None:
    store.put_pending("p", "{}", NOW + 1)
    for file in path.parent.iterdir():
        file.chmod(0o644)
    Store(path).close()
    assert {stat.S_IMODE(file.stat().st_mode) for file in path.parent.iterdir()} == {0o600}


def test_connection_settings(store: Store) -> None:
    def pragma(name: str) -> object:
        return store._db.execute(f"PRAGMA {name}").fetchone()[0]

    assert pragma("journal_mode") == "wal"
    assert pragma("foreign_keys") == 1
    assert pragma("secure_delete") == 1
    assert pragma("busy_timeout") >= 5000  # type: ignore[operator]
    assert pragma("user_version") == 1


def test_a_database_without_wal_stops_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with pytest.raises(StoreError, match="WAL"):
        Store(Path(":memory:"))  # SQLite keeps journal mode "memory" here


def test_newer_schema_stops_startup(path: Path, store: Store) -> None:
    store.close()
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version = 2")
    db.close()
    with pytest.raises(StoreError, match="newer"):
        Store(path)


def test_data_survives_reopening(path: Path, store: Store, clock: Clock) -> None:
    store.create_connection(connection(), token_hash("code"), secret("code"))
    store.close()
    again = Store(path, clock)
    assert again.get_connection("c1") == connection()
    assert again.get_secret(token_hash("code"), "code") == secret("code")
    again.close()


def test_stores_opened_at_once_on_a_new_file(path: Path) -> None:
    for number in range(20):
        file = path.with_name(f"{number}.db")
        for opened in race([partial(Store, file)] * 6):
            opened.close()


# --- clients


def test_clients(store: Store, clock: Clock) -> None:
    assert store.get_client("a") is None
    store.put_client("a", "dcr", "one", NOW + 10)
    store.put_client("b", "dcr", "two", None)
    store.put_client("https://c.example/", "cimd", "three", NOW + 10)
    assert store.get_client("a") == "one"
    store.put_client("https://c.example/", "cimd", "four", NOW + 20)
    assert store.get_client("https://c.example/") == "four"
    clock.now = NOW + 10
    assert store.get_client("a") is None
    assert store.get_client("https://c.example/") == "four"


def test_only_a_used_dcr_client_stops_expiring(store: Store, clock: Clock) -> None:
    for name, source in [("used", "dcr"), ("unused", "dcr"), ("document", "cimd")]:
        store.put_client(name, source, name, NOW + 10)  # type: ignore[arg-type]
    assert store.mark_client_used("used") is True
    assert store.mark_client_used("document") is True
    assert store.mark_client_used("unknown") is False
    clock.now = NOW + 10
    assert store.mark_client_used("used") is True
    assert store.mark_client_used("unused") is False
    assert store.mark_client_used("document") is False
    store.purge(RETENTION)
    clients = [store.get_client(name) for name in ("used", "unused", "document")]
    assert clients == ["used", None, None]


# --- pending


def test_pending_is_taken_once(store: Store) -> None:
    store.put_pending("p", "data", NOW + 10)
    assert store.get_pending("p") == "data"
    assert store.get_pending("p") == "data"
    assert store.take_pending("p") == "data"
    assert store.take_pending("p") is None
    assert store.get_pending("p") is None


def test_expired_pending_is_gone(store: Store, clock: Clock) -> None:
    store.put_pending("p", "data", NOW + 10)
    clock.now = NOW + 10
    assert store.get_pending("p") is None
    assert store.take_pending("p") is None


# --- connections and secrets


def test_repr_shows_no_key_or_sealed_data() -> None:
    assert "sealed" not in repr(connection()).replace("sealed_password", "sealed")
    row = replace(secret("access"), data='{"x":"private"}')
    assert "wrapped-" not in repr(row) and "private" not in repr(row)


def test_touch_connection(store: Store, clock: Clock) -> None:
    store.create_connection(connection(), token_hash("code"), secret("code"))
    clock.now = NOW + 5
    store.touch_connection("c1")
    assert store.get_connection("c1") == replace(connection(), last_used_at=NOW + 5)
    assert store.get_connection("unknown") is None


def test_create_connection_is_one_transaction(store: Store) -> None:
    store.create_connection(connection("c1"), token_hash("same"), secret("code", "c1"))
    with pytest.raises(sqlite3.IntegrityError):
        store.create_connection(connection("c2"), token_hash("same"), secret("code", "c2"))
    assert store.get_connection("c2") is None
    with pytest.raises(ValueError):
        store.create_connection(connection("c3"), token_hash("other"), secret("code", "c1"))
    assert store.get_connection("c3") is None


def test_a_raw_token_is_not_accepted_as_a_hash(store: Store) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        store.create_connection(connection(), "T" * 64, secret("code"))
    assert store.get_connection("c1") is None


def test_deleting_a_connection_deletes_its_secrets(store: Store) -> None:
    store.create_connection(connection("c1"), token_hash("one"), secret("code", "c1"))
    store.create_connection(connection("c2"), token_hash("two"), secret("code", "c2"))
    assert store.delete_connection("c1") is True
    assert store.delete_connection("c1") is False
    assert store.get_connection("c1") is None
    assert store.get_secret(token_hash("one"), "code") is None
    assert store.exchange(token_hash("one"), "code", []) is False
    assert store.get_secret(token_hash("two"), "code") is not None


def test_secret_is_found_only_with_its_kind(store: Store) -> None:
    store.create_connection(connection(), token_hash("code"), secret("code"))
    assert store.get_secret(token_hash("code"), "access") is None
    assert store.exchange(token_hash("code"), "refresh", []) is False
    assert store.delete_secret(token_hash("code")) is True
    assert store.delete_secret(token_hash("code")) is False
    assert store.get_connection("c1") is not None


def test_exchange(store: Store, clock: Clock) -> None:
    store.create_connection(connection(), token_hash("code"), secret("code"))
    new = [(token_hash(kind), secret(kind)) for kind in ("access", "refresh")]
    clock.now = NOW + 1
    assert store.exchange(token_hash("code"), "code", new) is True
    assert store.get_secret(token_hash("access"), "access") == secret("access")
    assert store.get_secret(token_hash("refresh"), "refresh") == secret("refresh")
    # A used secret is no longer live, so its copy of the key is gone.
    used = store.get_secret(token_hash("code"), "code")
    assert used == replace(secret("code"), used_at=NOW + 1, wrapped_key=b"")
    clock.now = NOW + 2
    assert (
        store.exchange(token_hash("code"), "code", [(token_hash("x"), secret("access"))]) is False
    )
    assert store.get_secret(token_hash("x"), "access") is None
    assert store.get_secret(token_hash("code"), "code") == used


def test_exchange_of_an_expired_secret_changes_nothing(store: Store, clock: Clock) -> None:
    store.create_connection(connection(), token_hash("code"), secret("code"))
    clock.now = NOW + 100
    assert (
        store.exchange(token_hash("code"), "code", [(token_hash("x"), secret("access"))]) is False
    )
    assert store.get_secret(token_hash("code"), "code") == secret("code")
    assert store.get_secret(token_hash("x"), "access") is None


def test_failed_exchange_leaves_the_old_secret_usable(store: Store) -> None:
    store.create_connection(connection("c1"), token_hash("one"), secret("code", "c1"))
    store.create_connection(connection("c2"), token_hash("two"), secret("code", "c2"))
    with pytest.raises(sqlite3.IntegrityError):
        store.exchange(
            token_hash("one"),
            "code",
            [(token_hash("new"), secret("access")), (token_hash("two"), secret("refresh"))],
        )
    with pytest.raises(ValueError):  # a token must not move to another connection
        store.exchange(token_hash("one"), "code", [(token_hash("new"), secret("access", "c2"))])
    assert store.get_secret(token_hash("new"), "access") is None
    assert store.get_secret(token_hash("one"), "code") == secret("code")
    assert store.exchange(token_hash("one"), "code", []) is True


# --- concurrency


@pytest.fixture(params=[1, 2], ids=["one store", "two stores"])
def stores(request: pytest.FixtureRequest, path: Path, clock: Clock) -> Iterator[list[Store]]:
    stores = [Store(path, clock) for _ in range(request.param)]
    yield stores
    for store in stores:
        store.close()


def test_exactly_one_concurrent_exchange_wins(stores: list[Store]) -> None:
    for number in range(20):
        name = f"c{number}"
        old = token_hash(f"old{number}")
        stores[0].create_connection(connection(name), old, secret("refresh", name))

        results = race(
            [
                partial(
                    stores[caller % len(stores)].exchange,
                    old,
                    "refresh",
                    [(token_hash(f"{name}-{caller}"), secret("refresh", name))],
                )
                for caller in range(16)
            ]
        )
        assert results.count(True) == 1
        found = [
            stores[0].get_secret(token_hash(f"{name}-{caller}"), "refresh") is not None
            for caller in range(16)
        ]
        assert found == results


def test_exactly_one_concurrent_take_pending_wins(stores: list[Store]) -> None:
    for number in range(20):
        name = f"p{number}"
        stores[0].put_pending(name, "data", NOW + 10)
        results = race(
            [partial(stores[caller % len(stores)].take_pending, name) for caller in range(16)]
        )
        assert sorted(results, key=str) == [None] * 15 + ["data"]


# --- what anybody can store has a limit


def stored(store: Store, table: str) -> list[str]:
    return [row[0] for row in store._db.execute(f"SELECT id FROM {table} ORDER BY rowid")]


def test_oldest_unused_registration_gives_way(
    store: Store, clock: Clock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("mailcow_mcp.store._MAX_UNUSED", 3)
    data = "x" * 100
    store.put_client("connected", "dcr", data, NOW + 10)
    store.create_connection(
        replace(connection(), client_id="connected"), token_hash("one"), secret("refresh")
    )
    store.put_client("used", "dcr", data, NOW + 10)
    store.mark_client_used("used")
    store.put_client("https://x.example/c", "cimd", data, NOW + 10)
    for number in range(6):
        clock.now += 1
        store.put_client(f"new {number}", "dcr", data, NOW + 100)
    kept = ["connected", "used", "https://x.example/c"]
    assert sorted(stored(store, "clients")) == sorted([*kept, "new 3", "new 4", "new 5"])


def test_oldest_sign_in_gives_way(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("mailcow_mcp.store._MAX_UNUSED", 3)
    for number in range(6):
        store.put_pending(str(number), "x" * 100, NOW + 100 + number // 2)
    assert stored(store, "pending") == ["3", "4", "5"]


# --- purge


def test_purge_needs_no_memory_for_the_whole_database(tmp_path: Path) -> None:
    """VACUUM copies it, and in the container a full /tmp would count as memory as well."""
    script = """if True:
        import os, resource, sys
        from pathlib import Path
        from mailcow_mcp.store import Store
        store = Store(Path(sys.argv[1]) / "data" / "test.db")
        with store._transaction() as db:
            for number in range(80):
                db.execute(
                    "INSERT INTO clients VALUES (?, 'dcr', ?, NULL, 9e9)", (number, "x" * 10**6)
                )
        store._truncate_wal()
        names, before = set(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        def look(*_):  # is called for every statement, also for those of VACUUM
            for number in os.listdir("/proc/self/fd"):
                try:
                    names.add(os.readlink(f"/proc/self/fd/{number}"))
                except OSError:
                    pass
            return 0
        store._db.set_authorizer(look)
        assert store.purge(1e9)
        print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // 1024)
        print(any(name.endswith("(deleted)") and sys.argv[1] in name for name in names))
        print([entry.name for entry in Path(sys.argv[1], "data").iterdir()])
    """
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)], capture_output=True, text=True, check=True
    )
    grown, beside, files = done.stdout.splitlines()
    assert int(grown) < 20  # MiB
    assert beside == "True" and "etilqs" not in files


def test_purge(store: Store, clock: Clock) -> None:
    store.put_pending("old", "x", NOW + 10)
    store.put_pending("new", "x", NOW + 11)
    store.put_client("old", "dcr", "x", NOW + 10)
    store.put_client("new", "dcr", "x", NOW + 11)
    store.put_client("used", "dcr", "x", None)
    # Rotated: the used refresh token must stay, to detect its reuse.
    store.create_connection(connection("live"), token_hash("r1"), secret("refresh", "live"))
    new = [
        (token_hash("r2"), secret("refresh", "live")),
        (token_hash("a"), secret("access", "live", NOW + 10)),
    ]
    assert store.exchange(token_hash("r1"), "refresh", new)
    store.create_connection(connection("code"), token_hash("c"), secret("code", "code"))
    store.create_connection(connection("dead"), token_hash("d"), secret("code", "dead", NOW + 10))
    # Only a used code and an access token are left: nothing can renew this connection.
    store.create_connection(connection("ended"), token_hash("e"), secret("code", "ended"))
    assert store.exchange(token_hash("e"), "code", [(token_hash("ea"), secret("access", "ended"))])
    clock.now = NOW + 10
    store.purge(RETENTION)

    def names(table: str, column: str = "id") -> set[str]:
        return {row[0] for row in store._db.execute(f"SELECT {column} FROM {table}")}

    assert names("pending") == {"new"}
    assert names("clients") == {"new", "used"}
    assert names("connections") == {"live", "code"}
    assert names("secrets", "hash") == {token_hash(token) for token in ("r1", "r2", "c")}


def used_client(store: Store) -> None:
    store.put_client("client", "dcr", "data", NOW + 10)
    store.mark_client_used("client")


def test_purge_keeps_a_recently_used_client_without_connection(store: Store, clock: Clock) -> None:
    used_client(store)
    clock.now = NOW + RETENTION
    store.purge(RETENTION)
    assert store.get_client("client") == "data"


def test_purge_deletes_an_old_client_without_connection(store: Store, clock: Clock) -> None:
    used_client(store)
    clock.now = NOW + RETENTION + 1
    store.purge(RETENTION)
    assert store.get_client("client") is None


def test_purge_keeps_an_old_client_with_a_connection(store: Store, clock: Clock) -> None:
    used_client(store)
    row = secret("refresh", expires_at=NOW + 2 * RETENTION)
    store.create_connection(connection(), token_hash("one"), row)
    clock.now = NOW + RETENTION + 1
    store.purge(RETENTION)
    assert store.get_client("client") == "data"
    store.delete_connection("c1")
    store.purge(RETENTION)
    assert store.get_client("client") is None


def test_purge_keeps_an_expired_client_with_a_connection(store: Store, clock: Clock) -> None:
    store.put_client("client", "dcr", "data", NOW + 10)  # never marked as used
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    clock.now = NOW + 10
    store.purge(RETENTION)
    assert store._db.execute("SELECT id FROM clients").fetchall() == [("client",)]
    store.delete_connection("c1")
    store.purge(RETENTION)
    assert store._db.execute("SELECT id FROM clients").fetchall() == []


def test_each_use_of_a_client_restarts_its_retention(store: Store, clock: Clock) -> None:
    used_client(store)
    clock.now = NOW + 500
    store.mark_client_used("client")
    clock.now = NOW + 500 + RETENTION
    store.purge(RETENTION)
    assert store.get_client("client") == "data"
    clock.now += 1
    store.purge(RETENTION)
    assert store.get_client("client") is None


# --- what the files reveal


def test_files_contain_no_password_or_token(path: Path, store: Store) -> None:
    password, server_secret, key = "app-password-in-clear", bytes(range(32)), new_connection_key()
    context = "password|c1|user@example.org"

    def row(token: str, kind: Kind) -> tuple[str, SecretRow]:
        wrapped = wrap_key(key, token, server_secret, kind)
        return token_hash(token), replace(secret(kind), wrapped_key=wrapped)

    sealed = seal(key, password.encode(), context)
    store.create_connection(
        replace(connection(), sealed_password=sealed), *row("code-in-clear", "code")
    )
    assert (path.parent / f"{path.name}-wal").stat().st_size > 0
    assert sealed in raw(path) and b"in-clear" not in raw(path)
    new = [row("access-in-clear", "access"), row("refresh-in-clear", "refresh")]
    assert store.exchange(token_hash("code-in-clear"), "code", new)

    files = raw(path)
    assert sealed in files and token_hash("access-in-clear").encode() in files
    assert b"in-clear" not in files
    assert key not in files and server_secret not in files

    # With a live token the password can be read.
    found, stored = (
        store.get_secret(token_hash("access-in-clear"), "access"),
        store.get_connection("c1"),
    )
    assert found and stored
    opened = unwrap_key(found.wrapped_key, "access-in-clear", server_secret, "access")
    assert unseal(opened, stored.sealed_password, context) == password.encode()


def test_ended_keys_leave_the_files_at_once(path: Path, store: Store) -> None:
    def row(kind: Kind, key: bytes) -> SecretRow:
        return replace(secret(kind), wrapped_key=key)

    keys = [b"wrapped-key-number-%d" % number for number in range(3)]
    store.create_connection(connection(), token_hash("0"), row("code", keys[0]))
    new = [(token_hash("1"), row("access", keys[1])), (token_hash("2"), row("refresh", keys[2]))]
    assert store.exchange(token_hash("0"), "code", new)
    assert [key in raw(path) for key in keys] == [False, True, True]
    assert store.delete_secret(token_hash("1"))
    assert [key in raw(path) for key in keys] == [False, False, True]
    assert connection().sealed_password in raw(path)
    assert store.delete_connection("c1")
    assert [key in raw(path) for key in keys] == [False] * 3
    assert connection().sealed_password not in raw(path)


@contextmanager
def reader(path: Path) -> Iterator[None]:
    """Another connection with an open read transaction, which blocks checkpoints."""
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("BEGIN")
    db.execute("SELECT count(*) FROM connections").fetchone()
    try:
        yield
    finally:
        db.close()


def end_by_exchange(store: Store) -> bool:
    return store.exchange(token_hash("one"), "refresh", [])


def end_by_revocation(store: Store) -> bool:
    return store.delete_secret(token_hash("one"))


def end_by_deletion(store: Store) -> bool:
    return store.delete_connection("c1")


@pytest.mark.parametrize("end", [end_by_exchange, end_by_revocation, end_by_deletion])
def test_blocked_cleanup_is_quick_and_retried_on_the_next_write(
    path: Path, store: Store, end: Callable[[Store], bool]
) -> None:
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    key = secret("refresh").wrapped_key
    with reader(path):
        start = time.monotonic()
        assert end(store) is True
        assert time.monotonic() - start < 2
        assert key in raw(path)  # the reader still needs the old page
        row = store.get_secret(token_hash("one"), "refresh")
        assert row is None or row.wrapped_key == b""
    store.put_pending("p", "any write", NOW + 10)
    assert key not in raw(path)
    assert store._db.execute("PRAGMA busy_timeout").fetchone()[0] >= 5000


def test_purge_reports_blocked_cleanup(path: Path, store: Store) -> None:
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    with reader(path):
        store.delete_connection("c1")
        assert store.purge(RETENTION) is False
        assert connection().sealed_password in raw(path)
    assert store.purge(RETENTION) is True
    assert connection().sealed_password not in raw(path)
    assert store.purge(RETENTION) is True


def test_purge_reports_and_repeats_a_failed_rebuild(store: Store) -> None:
    def deny_vacuum(action: int, *_: object) -> int:
        return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_ATTACH else sqlite3.SQLITE_OK

    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    store._db.set_authorizer(deny_vacuum)
    assert store.purge(RETENTION) is False
    assert store.purge(RETENTION) is False
    store._db.set_authorizer(None)
    assert store.purge(RETENTION) is True


def test_purge_without_memory_is_reported_and_repeated(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """VACUUM copies the database in memory, and Python reports that as MemoryError."""

    class Full:
        def __init__(self, db: sqlite3.Connection) -> None:
            self.db = db

        def __getattr__(self, name: str) -> Any:
            return getattr(self.db, name)

        def execute(self, statement: str, *values: Any) -> Any:
            if statement == "VACUUM":
                assert store._wal_pending  # even if the process ends here
                raise MemoryError
            return self.db.execute(statement, *values)

    assert store.purge(RETENTION) is True
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    store.delete_connection("c1")
    with monkeypatch.context() as patch:
        patch.setattr(store, "_db", Full(store._db))
        assert store.purge(RETENTION) is False
    assert store._db.execute("PRAGMA busy_timeout").fetchone()[0] >= 5000
    assert store.purge(RETENTION) is True


def rebuilds(store: Store) -> int:
    """Run purge and count the VACUUM statements."""
    statements: list[str] = []
    store._db.set_trace_callback(statements.append)
    assert store.purge(RETENTION) is True
    store._db.set_trace_callback(None)
    return statements.count("VACUUM")


def test_purge_rebuilds_only_after_changes(path: Path, store: Store, clock: Clock) -> None:
    assert rebuilds(store) == 1  # what an earlier process left behind is unknown
    assert rebuilds(store) == 0
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    store.delete_connection("c1")
    assert rebuilds(store) == 1
    assert rebuilds(store) == 0
    other = Store(path, clock)
    other.create_connection(connection(), token_hash("one"), secret("refresh"))
    other.delete_connection("c1")
    other.close()
    assert rebuilds(store) == 1


def test_leftovers_of_a_crash_leave_the_wal_at_startup(path: Path, store: Store) -> None:
    store.create_connection(connection(), token_hash("one"), secret("refresh"))
    with reader(path):
        store.delete_connection("c1")
        crashed = raw(path)
        assert secret("refresh").wrapped_key in crashed
        copy = path.parent.parent / "copy" / path.name
        copy.parent.mkdir()
        for file in path.parent.iterdir():
            (copy.parent / file.name).write_bytes(file.read_bytes())
    again = Store(copy)
    assert secret("refresh").wrapped_key not in raw(copy)
    again.close()


@pytest.mark.parametrize("seed", [3, 5])  # both fail without VACUUM
def test_no_ended_key_is_left_after_many_operations(
    path: Path, store: Store, clock: Clock, seed: int
) -> None:
    random = Random(seed)
    written: set[bytes] = set()
    tokens: dict[str, str] = {}  # live refresh token hash -> connection

    def blob(size: int) -> bytes:
        written.add(value := random.randbytes(size))
        return value

    def row(kind: Kind, name: str) -> tuple[str, SecretRow]:
        lifetime = random.choice([50, 5000])
        data = json.dumps({"x": "y" * random.randrange(200)})
        new = SecretRow(kind, name, blob(61), clock.now + lifetime, None, data)
        return token_hash(str(random.random())), new

    for number in range(1000):
        clock.now += random.random()
        action = random.random()
        if action < 0.4 or not tokens:
            name = f"{random.getrandbits(64):x}"
            new = replace(connection(name), sealed_password=blob(random.randrange(40, 120)))
            first = row("refresh", name)
            store.create_connection(new, *first)
            tokens[first[0]] = name
            continue
        old = random.choice(list(tokens))
        name = tokens[old]
        if action < 0.7:
            access, refresh = row("access", name), row("refresh", name)
            if store.exchange(old, "refresh", [access, refresh]):
                tokens[refresh[0]] = name
            del tokens[old]
        elif action < 0.8:
            store.delete_secret(old)
            del tokens[old]
        elif action < 0.9:
            store.delete_connection(name)
            tokens = {key: value for key, value in tokens.items() if value != name}
        else:
            store.touch_connection(name)
        if number % 200 == 199:
            store.purge(RETENTION)
    store.purge(RETENTION)

    live = {
        value
        for table, column in (("connections", "sealed_password"), ("secrets", "wrapped_key"))
        for (value,) in store._db.execute(f"SELECT {column} FROM {table}")
    }
    files = raw(path)
    ended = written - live
    assert len(ended) > 100 and len(live & written) > 20
    assert all(value in files for value in live & written)
    # The middle is enough: a partly overwritten copy counts as well.
    assert [value for value in ended if value[12:36] in files] == []


def test_least_recently_used_documents_are_evicted(store: Store, clock: Clock) -> None:
    store.put_client("registered", "dcr", "{}", None)
    for number in range(1000):
        clock.now += 1
        store.put_client(f"https://{number}/", "cimd", "{}", NOW + 10_000)
    clock.now += 1
    assert store.mark_client_used("https://0/")
    clock.now += 1
    store.put_client("https://new/", "cimd", "{}", NOW + 10_000)
    assert store.get_client("https://1/") is None
    for kept in ("https://0/", "https://2/", "https://999/", "https://new/", "registered"):
        assert store.get_client(kept)
    store.put_client("https://new/", "cimd", "{}", NOW + 10_000)  # replaces itself
    assert store.get_client("https://2/")
