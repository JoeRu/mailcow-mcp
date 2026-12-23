import json
import sqlite3
import stat
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from pathlib import Path
from threading import Barrier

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
    store.mark_client_used("used")
    store.mark_client_used("document")
    store.mark_client_used("unknown")
    clock.now = NOW + 10
    store.mark_client_used("unused")  # too late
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


# --- purge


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
    new = [row("access-in-clear", "access"), row("refresh-in-clear", "refresh")]
    assert store.exchange(token_hash("code-in-clear"), "code", new)

    files = raw(path)
    assert (path.parent / f"{path.name}-wal").stat().st_size > 0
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


def test_used_and_deleted_keys_leave_the_files(path: Path, store: Store) -> None:
    old = replace(secret("refresh"), wrapped_key=b"wrapped-for-used-token")
    store.create_connection(connection(), token_hash("one"), old)
    assert store.exchange(token_hash("one"), "refresh", [(token_hash("two"), secret("refresh"))])
    store.purge(RETENTION)
    assert old.wrapped_key not in raw(path)
    assert connection().sealed_password in raw(path)
    store.delete_connection("c1")
    assert connection().sealed_password not in raw(path)
    assert secret("refresh").wrapped_key not in raw(path)
