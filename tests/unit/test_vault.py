import errno
import fcntl
import os
import stat
import traceback
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context
from pathlib import Path
from threading import Barrier

import pytest

from mailcow_mcp import vault
from mailcow_mcp.vault import (
    VaultError,
    load_server_secret,
    new_connection_key,
    seal,
    token_hash,
    unseal,
    unwrap_key,
    wrap_key,
)

KEY = bytes(range(32))
SECRET = bytes(range(32, 64))
TOKEN = "token-one"
CONTEXT = "password|c1|user@example.org"


def secret_file(directory: Path) -> Path:
    return directory / vault.SECRET_FILE


def test_seal_round_trip() -> None:
    blob = seal(KEY, b"app password", CONTEXT)
    assert b"app password" not in blob
    assert unseal(KEY, blob, CONTEXT) == b"app password"


def test_seal_uses_a_new_nonce_each_time() -> None:
    assert len({seal(KEY, b"x", CONTEXT) for _ in range(100)}) == 100


def test_unseal_needs_the_same_key_and_context() -> None:
    blob = seal(KEY, b"x", CONTEXT)
    for key, context in [
        (new_connection_key(), CONTEXT),
        (KEY[:16], CONTEXT),
        (b"", CONTEXT),
        (KEY, "password|c2|user@example.org"),
        (KEY, "password|c1|other@example.org"),
        (KEY, ""),
    ]:
        with pytest.raises(VaultError):
            unseal(key, blob, context)


def test_wrap_round_trip() -> None:
    blob = wrap_key(KEY, TOKEN, SECRET, "access")
    assert KEY not in blob
    assert unwrap_key(blob, TOKEN, SECRET, "access") == KEY


def test_unwrap_needs_the_same_token_secret_and_purpose() -> None:
    blob = wrap_key(KEY, TOKEN, SECRET, "access")
    for token, secret, purpose in [
        ("token-two", SECRET, "access"),
        ("", SECRET, "access"),
        (TOKEN, bytes(32), "access"),
        (TOKEN, b"", "access"),
        (TOKEN, SECRET, "refresh"),
        (TOKEN, SECRET, ""),
    ]:
        with pytest.raises(VaultError):
            unwrap_key(blob, token, secret, purpose)


def test_purpose_is_bound_in_key_derivation_and_in_associated_data() -> None:
    blob = wrap_key(KEY, TOKEN, SECRET, "access")
    derived = vault._wrapping_key(TOKEN, SECRET, "access")
    assert derived != vault._wrapping_key(TOKEN, SECRET, "refresh")
    assert unseal(derived, blob, "access") == KEY
    with pytest.raises(VaultError):
        unseal(derived, blob, "refresh")


@pytest.mark.parametrize(
    ("blob", "open_blob"),
    [
        (seal(KEY, b"app password", CONTEXT), lambda b: unseal(KEY, b, CONTEXT)),
        (
            wrap_key(KEY, TOKEN, SECRET, "code"),
            lambda b: unwrap_key(b, TOKEN, SECRET, "code"),
        ),
    ],
    ids=["seal", "wrap"],
)
def test_any_changed_or_missing_byte_is_detected(
    blob: bytes, open_blob: Callable[[bytes], bytes]
) -> None:
    open_blob(blob)
    for index in range(len(blob)):
        for bits in (0x01, 0x80, 0xFF):
            changed = bytearray(blob)
            changed[index] ^= bits
            with pytest.raises(VaultError):
                open_blob(bytes(changed))
        with pytest.raises(VaultError):
            open_blob(blob[:index])
    with pytest.raises(VaultError):
        open_blob(blob + b"\0")


def test_weak_input_is_refused_when_storing() -> None:
    with pytest.raises(ValueError):
        seal(KEY[:16], b"x", CONTEXT)
    with pytest.raises(ValueError):
        wrap_key(KEY[:16], TOKEN, SECRET, "access")
    with pytest.raises(ValueError):  # the server secret alone would open it
        wrap_key(KEY, "", SECRET, "access")
    with pytest.raises(ValueError):
        wrap_key(KEY, TOKEN, b"", "access")


def test_errors_do_not_show_secrets_or_the_cause() -> None:
    with pytest.raises(VaultError) as error:
        unwrap_key(wrap_key(KEY, TOKEN, SECRET, "access"), "hunter2", SECRET, "access")
    assert "hunter2" not in str(error.value)
    assert error.value.__cause__ is None and error.value.__suppress_context__


def test_a_token_that_is_no_valid_text_is_not_shown() -> None:
    token = "hunter2\ud800"
    calls: list[Callable[[], object]] = [
        lambda: token_hash(token),
        lambda: wrap_key(KEY, token, SECRET, "access"),
        lambda: unwrap_key(wrap_key(KEY, TOKEN, SECRET, "access"), token, SECRET, "access"),
    ]
    for call in calls:
        with pytest.raises(VaultError) as error:
            call()
        assert "hunter2" not in repr(error.value)
        assert "hunter2" not in "".join(traceback.format_exception(error.value))


def test_connection_keys_are_random() -> None:
    keys = {new_connection_key() for _ in range(100)}
    assert len(keys) == 100
    assert {len(key) for key in keys} == {32}


def test_token_hash_is_sha256_hex() -> None:
    assert token_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_secret_is_created_once_and_private(tmp_path: Path) -> None:
    directory = tmp_path / "secret"
    old_umask = os.umask(0)
    try:
        secret = load_server_secret(directory)
    finally:
        os.umask(old_umask)
    assert len(secret) == 32
    assert load_server_secret(directory) == secret
    assert list(directory.iterdir()) == [secret_file(directory)]
    assert secret_file(directory).read_bytes() == secret
    assert stat.S_IMODE(secret_file(directory).stat().st_mode) == 0o600
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert load_server_secret(tmp_path) != secret


@pytest.mark.parametrize("size", [0, 31, 33])
def test_secret_of_wrong_size_stops_startup(tmp_path: Path, size: int) -> None:
    path = secret_file(tmp_path)
    path.write_bytes(b"x" * size)
    path.chmod(0o600)
    with pytest.raises(VaultError, match="32 bytes"):
        load_server_secret(tmp_path)
    assert path.read_bytes() == b"x" * size


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o620, 0o660])
def test_secret_open_to_others_stops_startup(tmp_path: Path, mode: int) -> None:
    load_server_secret(tmp_path)
    secret_file(tmp_path).chmod(mode)
    with pytest.raises(VaultError, match="0600"):
        load_server_secret(tmp_path)


def test_symlinked_secret_stops_startup(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(bytes(32))
    target.chmod(0o600)
    secret_file(tmp_path).symlink_to(target)
    with pytest.raises(VaultError, match="symlink"):
        load_server_secret(tmp_path)
    target.unlink()  # a dangling link is not replaced either
    with pytest.raises(VaultError, match="symlink"):
        load_server_secret(tmp_path)


def test_secret_that_is_no_regular_file_stops_startup(tmp_path: Path) -> None:
    os.mkfifo(secret_file(tmp_path), 0o600)
    with pytest.raises(VaultError, match="regular file"):
        load_server_secret(tmp_path)


@pytest.mark.parametrize("code", [errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS])
def test_volume_without_hard_links_stops_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    def link(source: Path, target: Path) -> None:
        raise OSError(code, os.strerror(code))

    monkeypatch.setattr(os, "link", link)
    with pytest.raises(VaultError, match="does not support hard links") as error:
        load_server_secret(tmp_path)
    assert str(tmp_path) in str(error.value)
    assert list(tmp_path.iterdir()) == []


LEFTOVER = f".{vault.SECRET_FILE}.0123456789abcdef"


@pytest.mark.parametrize("existing", [True, False])
def test_leftover_temporary_files_are_removed(tmp_path: Path, existing: bool) -> None:
    secret = load_server_secret(tmp_path) if existing else None
    (tmp_path / LEFTOVER).write_bytes(b"x" * 7)
    others = {f".{vault.SECRET_FILE}.backup", f"{LEFTOVER}.txt", LEFTOVER[1:]}
    for name in others:
        (tmp_path / name).write_text("keep")
    loaded = load_server_secret(tmp_path)
    assert secret in (None, loaded)
    assert {file.name for file in tmp_path.iterdir()} == others | {vault.SECRET_FILE}


def test_a_symlink_named_like_a_leftover_is_not_followed(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_text("keep")
    (tmp_path / LEFTOVER).symlink_to(target)
    load_server_secret(tmp_path)
    assert (tmp_path / LEFTOVER).is_symlink()
    assert target.read_text() == "keep"


def test_no_other_process_can_clean_up_during_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    link, locked = os.link, []

    def checked_link(source: Path, target: Path) -> None:
        descriptor = os.open(tmp_path, os.O_RDONLY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            locked.append(True)
        finally:
            os.close(descriptor)
        link(source, target)

    monkeypatch.setattr(os, "link", checked_link)
    load_server_secret(tmp_path)
    assert locked == [True]


def test_processes_creating_the_secret_at_once_agree(tmp_path: Path) -> None:
    directories = [tmp_path / str(number) for number in range(20)]
    with ProcessPoolExecutor(4, mp_context=get_context("spawn")) as pool:
        for directory in directories:
            directory.mkdir()
            (directory / LEFTOVER).write_bytes(b"x")
            results = list(pool.map(load_server_secret, [directory] * 4))
            assert len(set(results)) == 1


def test_threads_creating_the_secret_at_once_agree(tmp_path: Path) -> None:
    barrier = Barrier(8)

    def load(directory: Path) -> bytes:
        barrier.wait()
        return load_server_secret(directory)

    with ThreadPoolExecutor(8) as pool:
        for number in range(30):
            directory = tmp_path / str(number)
            assert len(set(pool.map(load, [directory] * 8))) == 1
            assert len(list(directory.iterdir())) == 1
