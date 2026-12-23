"""Encryption of app passwords and wrapping of connection keys (spec 4.5).

A connection key encrypts the app password. It is stored only wrapped, under a key
derived from a live code or token and the server secret, so the database and the
server secret together still do not reveal a password.
"""

import errno
import fcntl
import hashlib
import os
import re
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECRET_FILE = "server-secret"

_KEY_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_VERSION = b"\x01"


class VaultError(Exception):
    """Sealed data cannot be opened, or the server secret cannot be used."""


@contextmanager
def _locked(directory: Path) -> Iterator[int]:
    """Keep other processes out of load_server_secret. Closing the descriptor unlocks."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield descriptor
    finally:
        os.close(descriptor)


def _remove_leftovers(directory: Path) -> None:
    """Delete temporary files of a creation that was killed. Needs the lock."""
    pattern = re.compile(rf"\.{re.escape(SECRET_FILE)}\.[0-9a-f]{{16}}")
    with os.scandir(directory) as entries:
        for entry in entries:
            if pattern.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
                os.unlink(entry.path)


def _create_secret(path: Path, directory: int) -> None:
    """Create path with a random secret unless it exists.

    The file is written under a temporary name and then linked, which fails like O_EXCL
    if the name is taken. So a crash cannot leave a half-written secret behind.
    """
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(secrets.token_bytes(_KEY_BYTES))
            file.flush()
            os.fsync(file.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            pass  # Another process was first; its secret counts.
        except OSError as error:
            if error.errno in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
                raise VaultError(
                    f"{path} cannot be created: the file system does not support hard links"
                ) from None
            raise
    finally:
        temporary.unlink()
    os.fsync(directory)


def _read_secret(path: Path) -> bytes:
    # O_NONBLOCK: opening a FIFO must not hang.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as file:
        status = os.fstat(file.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise VaultError(f"{path} must be a regular file")
        if stat.S_IMODE(status.st_mode) & 0o077:
            raise VaultError(f"{path} is open to group or others; set its mode to 0600")
        secret = file.read(_KEY_BYTES + 1)
    if len(secret) != _KEY_BYTES:
        raise VaultError(f"{path} must contain exactly {_KEY_BYTES} bytes")
    return secret


def load_server_secret(directory: Path) -> bytes:
    """Return the server secret, creating it on the first start."""
    path = directory / SECRET_FILE
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _locked(directory) as descriptor:
            _remove_leftovers(directory)
            try:
                return _read_secret(path)
            except FileNotFoundError:
                _create_secret(path, descriptor)
                return _read_secret(path)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise VaultError(f"{path} must not be a symlink") from None
        raise VaultError(f"{path} cannot be used: {error.strerror}") from None


def _encode(text: str) -> bytes:
    try:
        return text.encode()
    except UnicodeEncodeError:  # its repr contains the text
        raise VaultError("text is not valid Unicode") from None


def new_connection_key() -> bytes:
    return secrets.token_bytes(_KEY_BYTES)


def seal(key: bytes, plaintext: bytes, context: str) -> bytes:
    """Encrypt plaintext. The result opens only with the same key and context."""
    if len(key) != _KEY_BYTES:
        raise ValueError(f"key must have {_KEY_BYTES} bytes")
    nonce = secrets.token_bytes(_NONCE_BYTES)
    return _VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, _encode(context))


def unseal(key: bytes, blob: bytes, context: str) -> bytes:
    """Decrypt the result of seal. Raises VaultError on any mismatch."""
    header = len(_VERSION) + _NONCE_BYTES
    valid = len(blob) >= header + _TAG_BYTES and blob.startswith(_VERSION)
    if not valid or len(key) != _KEY_BYTES:
        raise VaultError("sealed data cannot be opened")
    try:
        return AESGCM(key).decrypt(blob[len(_VERSION) : header], blob[header:], _encode(context))
    except InvalidTag:
        raise VaultError("sealed data cannot be opened") from None


def _wrapping_key(token: str, server_secret: bytes, purpose: str) -> bytes:
    info = _encode(f"mailcow-mcp/{purpose}")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=_KEY_BYTES, salt=server_secret, info=info)
    return hkdf.derive(_encode(token))


def wrap_key(key: bytes, token: str, server_secret: bytes, purpose: str) -> bytes:
    """Encrypt a connection key so that it opens only with token and server secret.

    token must be a random string with at least 128 bits of entropy.
    """
    # With an empty token the server secret alone would open the key.
    if not token or len(key) != _KEY_BYTES or len(server_secret) != _KEY_BYTES:
        raise ValueError("key, token or server secret has the wrong size")
    return seal(_wrapping_key(token, server_secret, purpose), key, purpose)


def unwrap_key(blob: bytes, token: str, server_secret: bytes, purpose: str) -> bytes:
    """Return the connection key. Raises VaultError on any mismatch."""
    return unseal(_wrapping_key(token, server_secret, purpose), blob, purpose)


def token_hash(token: str) -> str:
    """Return the name under which a code or token is stored."""
    return hashlib.sha256(_encode(token)).hexdigest()
