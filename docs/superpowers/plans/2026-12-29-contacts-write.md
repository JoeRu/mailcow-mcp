# Contacts Write Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a connection create, update and delete contacts in the user's own SOGo address books, behind a layered opt-in permission, without ever silently changing an existing e-mail address.

**Architecture:** Three new tools (`create_contact`, `update_contact`, `delete_contact`) reach SOGo through the existing read path: the tool layer (`tools/contacts.py`) validates input and the layered grant, `DavSession` (`dav/client.py`) gains ETag-conditional `PUT`/`DELETE` verbs restricted to the user's own books, and a new `dav/vcard_write.py` builds and edits vCard 3.0 with the `vobject` library (the read side keeps its dependency-free parser). The gate is untouched — it is a TLS tunnel and cannot see HTTP methods, so method control lives entirely in the add-on.

**Tech Stack:** Python 3.13, `uv`, pytest, `ruff`, `mypy --strict`; new pinned dependency `vobject` (vCard/iCal, pure-Python); existing `http.client`-based `DavSession`.

**Spec:** `docs/superpowers/specs/2026-12-29-contacts-write-design.md`

## Global Constraints

- **vCard version 3.0** for everything written (SOGo writes 3.0).
- **Own books only.** A write target whose book is the domain list (GAL) or whose `owner` is not the user is refused before any request, with `not_writable`.
- **Never silently change an address.** Changing or removing an e-mail already on a card needs `contacts:write:address`; the result always names `untrusted_emails_before`/`untrusted_emails_after`. Adding a new e-mail needs only `contacts:write`.
- **ETag writes.** `update`/`delete` send `If-Match: <etag>` from a just-read card; `create` sends `If-None-Match: *`. A `412` is `conflict`, nothing written. If SOGo returns no ETag on the read, the write is refused as `conflict`.
- **One contact per call.** No bulk create/delete.
- **Field limits** (reuse read values): name/company/title ≤ 500 chars, note ≤ 5000, at most 20 e-mails, 20 phones, 20 postal addresses. Over the limit → `invalid_input`.
- **Card size:** a card to edit above `MAX_CARD` (1 MB) is refused `too_large` (do not risk truncating a photo on write).
- **Never logged:** names, e-mail addresses, field values, book names, IDs. A write's `count` is 1, or 0 if nothing changed.
- **Permission scopes:** `contacts:write` (base) requires `contacts:read`; `contacts:write:address` and `contacts:write:delete` each require `contacts:write`. Admin flag `MCP_ALLOW_CONTACT_WRITE` (default `false`) gates the whole feature and has no effect unless contacts are active (gate + `MCP_ALLOW_CONTACTS`).
- **Dependency:** add `vobject` to `pyproject.toml`, pinned; it is used only in `dav/vcard_write.py`. Reading stays dependency-free.
- **Commits:** sign every commit (the repo signs by default). End each commit message with exactly `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>` and **no** session link (public repo).

## Review Focus

- **vobject serialisation drift:** a built/edited card the add-on writes must be readable by the shipped hand-parser (`dav/vcard.py:parse`) with the same field values — umlauts (NFKC), escaped `;,\n`, folded long lines. Covered in Task 1/Task 2 by round-tripping every written card through `parse`.
- **Editing a card with a photo or unknown properties:** `update_contact` must keep `PHOTO`, groups and `X-` properties byte-intact. Covered in Task 2 (edit keeps untouched components) and Task 13 (real SOGo card with a photo).
- **Email-change detection across case/dedup:** SOGo may store `Boss@x.org`; a change to `boss@x.org` is not a real change, while dropping it is. The address guard compares case-folded/deduped but reports the actual stored strings. Covered in Task 2 and Task 9.
- **Missing ETag / concurrent change:** SOGo answering a read without an `ETag`, or a `412` on write, must refuse (`conflict`) and write nothing — never blind-overwrite. Covered in Task 3 and Task 9.
- **Own-book boundary precedence:** a personal book whose name equals the domain, or a shared book whose `owner` matches by coincidence — the GAL/own/shared decision must match the read side exactly, and only `own` is writable. Covered in Task 3.

---

### Task 1: `vobject` dependency and vCard 3.0 builder

**Files:**
- Modify: `pyproject.toml` (dependencies list)
- Create: `src/mailcow_mcp/dav/vcard_write.py`
- Test: `tests/unit/test_dav_vcard_write.py`

**Interfaces:**
- Consumes: `mailcow_mcp.dav.vcard.Value` (`kind: Kind`, `text: str`), `parse` (for the round-trip test).
- Produces:
  - `WriteFields` dataclass: `name: str`, `emails: list[str]`, `phones: list[Value]`, `addresses: list[Value]`, `nickname: str = ""`, `title: str = ""`, `company: str = ""`, `note: str = ""`, `birthday: str = ""`.
  - `build(fields: WriteFields, uid: str) -> bytes` — a serialised vCard 3.0.
  - `new_uid() -> str` — a random UID (hex, e.g. `uuid4().hex`).

- [ ] **Step 1: Add the dependency.** In `pyproject.toml`, add to the `dependencies` list, after `"pydantic>=2,<3",`:

```toml
    "vobject>=0.9.9,<1",
```

- [ ] **Step 2: Install.** Run: `uv sync` — Expected: `vobject` resolves and installs.

- [ ] **Step 3: Write the failing builder test.** `tests/unit/test_dav_vcard_write.py`:

```python
from mailcow_mcp.dav import vcard
from mailcow_mcp.dav.vcard import Value
from mailcow_mcp.dav.vcard_write import WriteFields, build, new_uid


def test_built_card_round_trips_through_the_reader():
    fields = WriteFields(
        name="Anna Müller",
        emails=["a.mueller@example.org"],
        phones=[Value("mobile", "+49 160 1234567")],
        addresses=[Value("work", "Main Street 1, Berlin")],
        company="Example GmbH",
        note="Line one\nline two; with, punctuation",
    )
    data = build(fields, new_uid())
    card = vcard.parse(data)
    assert card is not None
    assert card.name == "Anna Müller"
    assert card.emails == ["a.mueller@example.org"]
    assert card.company == "Example GmbH"
    assert card.phones[0].text == "+49 160 1234567"
    assert card.phones[0].kind == "mobile"
    assert card.note == "Line one\nline two; with, punctuation"
```

- [ ] **Step 4: Run it, watch it fail.** Run: `uv run pytest tests/unit/test_dav_vcard_write.py -v` — Expected: FAIL (`vcard_write` missing).

- [ ] **Step 5: Implement `vcard_write.build`.** `src/mailcow_mcp/dav/vcard_write.py`:

```python
"""Builds and edits one vCard 3.0 with vobject. The read side does not use this."""

from dataclasses import dataclass, field
from uuid import uuid4

import vobject

from mailcow_mcp.dav.vcard import Kind, Value

_TYPE: dict[Kind, str] = {
    "work": "WORK", "home": "HOME", "mobile": "CELL",
    "fax": "FAX", "pager": "PAGER", "other": "",
}


@dataclass
class WriteFields:
    name: str
    emails: list[str] = field(default_factory=list)
    phones: list[Value] = field(default_factory=list)
    addresses: list[Value] = field(default_factory=list)
    nickname: str = ""
    title: str = ""
    company: str = ""
    note: str = ""
    birthday: str = ""


def new_uid() -> str:
    return uuid4().hex


def build(fields: WriteFields, uid: str) -> bytes:
    card = vobject.vCard()  # version 3.0 by default
    card.add("uid").value = uid
    _apply(card, fields)
    return card.serialize().encode()


def _apply(card: "vobject.base.Component", fields: WriteFields) -> None:
    card.add("fn").value = fields.name
    n = card.add("n")
    n.value = vobject.vcard.Name(family=fields.name)
    for email in fields.emails:
        card.add("email").value = email
    for phone in fields.phones:
        tel = card.add("tel")
        tel.value = phone.text
        if kind := _TYPE[phone.kind]:
            tel.type_param = kind
    for address in fields.addresses:
        adr = card.add("adr")
        adr.value = vobject.vcard.Address(street=address.text)
        if kind := _TYPE[address.kind]:
            adr.type_param = kind
    for name, value in (
        ("nickname", fields.nickname), ("title", fields.title),
        ("org", fields.company), ("note", fields.note), ("bday", fields.birthday),
    ):
        if value:
            card.add(name).value = [value] if name == "org" else value
```

- [ ] **Step 6: Run the test, watch it pass.** Run: `uv run pytest tests/unit/test_dav_vcard_write.py -v` — Expected: PASS.

- [ ] **Step 7: Add edge-case builder tests and make them pass.** Add tests for: an empty `emails`/`phones` list produces a card with none; a name containing `;` and `,` round-trips (escaping); 20 emails all present. Keep `build` minimal; only change it if a test fails.

- [ ] **Step 8: Lint and type-check.** Run: `uv run ruff check src/mailcow_mcp/dav/vcard_write.py tests/unit/test_dav_vcard_write.py && uv run mypy src/mailcow_mcp/dav/vcard_write.py` — Expected: clean. (If vobject lacks stubs, add it to the existing mypy override block in `pyproject.toml`; mirror how an untyped dependency is already handled there.)

- [ ] **Step 9: Commit.**

```bash
git add pyproject.toml uv.lock src/mailcow_mcp/dav/vcard_write.py tests/unit/test_dav_vcard_write.py
git commit -m "feat: vobject-based vCard 3.0 builder for contacts write"
```

---

### Task 2: vCard editor that preserves untouched properties

**Files:**
- Modify: `src/mailcow_mcp/dav/vcard_write.py`
- Test: `tests/unit/test_dav_vcard_write.py`

**Interfaces:**
- Produces:
  - `WriteChanges` dataclass — every field `X | None`; `None` means leave unchanged, a value (incl. `[]`/`""`) means set/clear: `name: str | None = None`, `emails: list[str] | None = None`, `phones: list[Value] | None = None`, `addresses: list[Value] | None = None`, `nickname: str | None = None`, `title: str | None = None`, `company: str | None = None`, `note: str | None = None`, `birthday: str | None = None`.
  - `EditResult` dataclass: `data: bytes`, `emails_before: list[str]`, `emails_after: list[str]`, `changed_fields: list[str]`.
  - `edit(existing: bytes, changes: WriteChanges) -> EditResult`.

- [ ] **Step 1: Write the failing edit tests.** Add to `tests/unit/test_dav_vcard_write.py`:

```python
from mailcow_mcp.dav.vcard_write import WriteChanges, edit

_PHOTO_CARD = (
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:abc\r\nFN:Bob Boss\r\nN:Boss;Bob;;;\r\n"
    b"EMAIL:boss@example.org\r\nPHOTO;ENCODING=b;TYPE=JPEG:/9j/KEEPME\r\n"
    b"X-CUSTOM:keep-this\r\nEND:VCARD\r\n"
)


def test_edit_adds_a_phone_and_keeps_photo_and_unknown_props():
    result = edit(_PHOTO_CARD, WriteChanges(phones=[Value("work", "+49 30 111")]))
    assert b"KEEPME" in result.data
    assert b"X-CUSTOM:keep-this" in result.data
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == ["boss@example.org"]
    assert "phones" in result.changed_fields
    card = vcard.parse(result.data)
    assert card is not None and card.phones[0].text == "+49 30 111"


def test_edit_reports_email_before_and_after_when_replaced():
    result = edit(_PHOTO_CARD, WriteChanges(emails=["attacker@evil.org"]))
    assert result.emails_before == ["boss@example.org"]
    assert result.emails_after == ["attacker@evil.org"]
    assert "emails" in result.changed_fields


def test_edit_leaves_emails_untouched_when_not_given():
    result = edit(_PHOTO_CARD, WriteChanges(note="seen"))
    assert result.emails_before == result.emails_after == ["boss@example.org"]
    assert "emails" not in result.changed_fields
```

- [ ] **Step 2: Run, watch fail.** Run: `uv run pytest tests/unit/test_dav_vcard_write.py -k edit -v` — Expected: FAIL (`edit` missing).

- [ ] **Step 3: Implement `edit`.** Add to `vcard_write.py`:

```python
import vobject.base


@dataclass
class WriteChanges:
    name: str | None = None
    emails: list[str] | None = None
    phones: list[Value] | None = None
    addresses: list[Value] | None = None
    nickname: str | None = None
    title: str | None = None
    company: str | None = None
    note: str | None = None
    birthday: str | None = None


@dataclass
class EditResult:
    data: bytes
    emails_before: list[str]
    emails_after: list[str]
    changed_fields: list[str]


class BadWrite(Exception):
    """The existing card cannot be edited reliably."""


def _emails(card: "vobject.base.Component") -> list[str]:
    return [item.value for item in card.contents.get("email", [])]


def _set_single(card, name, value):  # type: ignore[no-untyped-def]
    while name in card.contents:
        card.remove(card.contents[name][0])
    if value:
        card.add(name).value = [value] if name == "org" else value


def edit(existing: bytes, changes: WriteChanges) -> EditResult:
    try:
        card = vobject.readOne(existing.decode("utf-8", "replace"))
    except Exception as error:  # vobject raises several unrelated types
        raise BadWrite from error
    before = _emails(card)
    changed: list[str] = []
    if changes.name is not None and changes.name:
        _set_single(card, "fn", changes.name)
        _set_single(card, "n", None)
        card.add("n").value = vobject.vcard.Name(family=changes.name)
        changed.append("name")
    for attr, name in (("nickname", "nickname"), ("title", "title"),
                       ("company", "org"), ("note", "note"), ("birthday", "bday")):
        value = getattr(changes, attr)
        if value is not None:
            _set_single(card, name, value)
            changed.append(attr)
    if changes.emails is not None:
        while "email" in card.contents:
            card.remove(card.contents["email"][0])
        for email in changes.emails:
            card.add("email").value = email
        changed.append("emails")
    if changes.phones is not None:
        _replace_labelled(card, "tel", changes.phones, street=False)
        changed.append("phones")
    if changes.addresses is not None:
        _replace_labelled(card, "adr", changes.addresses, street=True)
        changed.append("addresses")
    return EditResult(card.serialize().encode(), before, _emails(card), changed)


def _replace_labelled(card, name, values, *, street):  # type: ignore[no-untyped-def]
    while name in card.contents:
        card.remove(card.contents[name][0])
    for value in values:
        item = card.add(name)
        item.value = vobject.vcard.Address(street=value.text) if street else value.text
        if kind := _TYPE[value.kind]:
            item.type_param = kind
```

- [ ] **Step 4: Run, watch pass.** Run: `uv run pytest tests/unit/test_dav_vcard_write.py -k edit -v` — Expected: PASS.

- [ ] **Step 5: Add a mutation guard test.** A test that clearing emails (`WriteChanges(emails=[])`) yields `emails_after == []` and `emails_before == ["boss@example.org"]`, and that random/garbage input to `edit` raises `BadWrite`. Make them pass.

- [ ] **Step 6: Lint, type-check, commit.**

```bash
uv run ruff check src/mailcow_mcp/dav/vcard_write.py tests/unit/test_dav_vcard_write.py
uv run mypy src/mailcow_mcp/dav/vcard_write.py
git add src/mailcow_mcp/dav/vcard_write.py tests/unit/test_dav_vcard_write.py
git commit -m "feat: vCard editor preserving photos and unknown properties"
```

---

### Task 3: `DavSession` write verbs with the own-book guard

**Files:**
- Modify: `src/mailcow_mcp/dav/client.py`
- Modify: `src/mailcow_mcp/mail/errors.py`
- Test: `tests/unit/test_dav_client.py` (uses the existing fake server `tests/unit/dav_server.py`)

**Interfaces:**
- Consumes: `errors.NotFound`, `errors.TooLarge`, `errors.TemporaryFailure`; new `errors.Conflict`, `errors.NotWritable`, `errors.WriteRejected`.
- Produces on `DavSession`:
  - `writable(book: str) -> Book` — the own book of that name, else raise `NotWritable`.
  - `read_for_edit(book: str, name: str) -> tuple[bytes, str]` — card bytes and its ETag; `NotFound` on 404; `TooLarge` over `MAX_CARD`; `Conflict` if no ETag header.
  - `create(book: str, name: str, data: bytes) -> None` — `PUT` `If-None-Match: *`; `Conflict` on 412; `WriteRejected` on 403.
  - `replace(book: str, name: str, data: bytes, etag: str) -> None` — `PUT` `If-Match`; `Conflict` on 412; `WriteRejected` on 403.
  - `remove(book: str, name: str, etag: str) -> bool` — `DELETE` `If-Match`; returns `False` on 404 (already gone); `Conflict` on 412; `WriteRejected` on 403.

- [ ] **Step 1: Add the errors.** In `src/mailcow_mcp/mail/errors.py`, after `class NotFound(MailError):`:

```python
class NotWritable(InvalidInput):
    """The target is not one of the user's own address books."""


class Conflict(MailError):
    """The card changed since it was read, or already exists."""


class WriteRejected(MailError):
    """SOGo forbade the write (403)."""


class AddressChangeForbidden(MailError):
    """An existing e-mail address would change without the right for it."""
```

- [ ] **Step 2: Write the failing write-verb tests.** In `tests/unit/test_dav_client.py`, add tests driving the fake SOGo (`dav_server.py`); extend that fake to accept `PUT`/`DELETE` and honour `If-Match`/`If-None-Match` if it does not already. Real test code:

```python
def test_create_puts_with_if_none_match(dav):  # dav: fixture giving a DavSession + fake server
    dav.create("personal", "new.vcf", b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:x\r\nFN:A\r\nEND:VCARD\r\n")
    assert dav.server.last_method == "PUT"
    assert dav.server.last_headers["If-None-Match"] == "*"


def test_replace_sends_if_match_and_conflict_on_412(dav):
    dav.server.respond(412)
    with pytest.raises(errors.Conflict):
        dav.replace("personal", "c.vcf", b"...", etag='"123"')
    assert dav.server.last_headers["If-Match"] == '"123"'


def test_remove_returns_false_on_404(dav):
    dav.server.respond(404)
    assert dav.remove("personal", "gone.vcf", etag='"1"') is False


def test_writable_refuses_the_domain_list_and_shared_books(dav):
    dav.server.books = [("personal", "me"), (dav.domain, None), ("team", "other@x")]
    assert dav.writable("personal").kind == "own"
    with pytest.raises(errors.NotWritable):
        dav.writable(dav.domain)
    with pytest.raises(errors.NotWritable):
        dav.writable("team")
```

- [ ] **Step 3: Run, watch fail.** Run: `uv run pytest tests/unit/test_dav_client.py -k "create or replace or remove or writable" -v` — Expected: FAIL.

- [ ] **Step 4: Implement the verbs.** In `client.py`, import the new errors and add methods to `DavSession`. Reuse `_usable`, `_PLAIN_CARD`, `_step`, `_contacts`, `_request`, `_body`, `MAX_CARD`:

```python
def writable(self, book: str) -> Book:
    for found in self.books():
        if found.name == book:
            if found.kind != "own":
                raise NotWritable(_NOT_WRITABLE)
            return found
    raise NotWritable(_NOT_WRITABLE)

def _path(self, book: str, name: str) -> str:
    if not _usable(book) or not _PLAIN_CARD.fullmatch(name):
        raise NotWritable(_NOT_WRITABLE)
    return f"{self._contacts}{_step(book)}/{_step(name)}"

def read_for_edit(self, book: str, name: str) -> tuple[bytes, str]:
    answer = self._request("GET", self._path(book, name))
    if answer.status != 200:
        self._discard()
        raise NotFound(_NOT_FOUND) if answer.status == 404 else TemporaryFailure()
    etag = answer.getheader("ETag") or ""
    try:
        data = b"".join(self._body(answer, MAX_CARD))
    except Incomplete as error:
        raise TooLarge(_TOO_LARGE) if error.reason == "too_large" else TemporaryFailure()
    if not etag:
        raise Conflict(_CONFLICT)
    return data, etag

def _write(self, method: str, book: str, name: str, headers: dict[str, str],
           data: bytes | None = None) -> int:
    answer = self._request(method, self._path(book, name), headers, data)
    status = answer.status
    self._discard()  # drain and close; the body is not needed
    if status == 412:
        raise Conflict(_CONFLICT)
    if status == 403:
        raise WriteRejected(_REJECTED)
    return status

def create(self, book: str, name: str, data: bytes) -> None:
    status = self._write("PUT", book, name, {"If-None-Match": "*",
                         "Content-Type": "text/vcard; charset=utf-8"}, data)
    if status not in (200, 201, 204):
        raise TemporaryFailure()

def replace(self, book: str, name: str, data: bytes, etag: str) -> None:
    status = self._write("PUT", book, name, {"If-Match": etag,
                         "Content-Type": "text/vcard; charset=utf-8"}, data)
    if status not in (200, 204):
        raise TemporaryFailure()

def remove(self, book: str, name: str, etag: str) -> bool:
    status = self._write("DELETE", book, name, {"If-Match": etag})
    if status == 404:
        return False
    if status not in (200, 204):
        raise TemporaryFailure()
    return True
```

Add the message constants near `_NOT_FOUND`:

```python
_NOT_WRITABLE = "This address book cannot be written here. Only your own books can."
_CONFLICT = "The contact changed since it was read. Read it again and retry."
_REJECTED = "The server did not allow this change."
```

- [ ] **Step 5: Run, watch pass.** Run: `uv run pytest tests/unit/test_dav_client.py -k "create or replace or remove or writable" -v` — Expected: PASS.

- [ ] **Step 6: Guard test — reads never write.** Add a test asserting the read methods (`check`, `books`, `cards`, `card`) issue only `PROPFIND`/`GET` against the fake server (no `PUT`/`DELETE`), proving the method restriction is add-on-side.

- [ ] **Step 7: Lint, type-check, run the dav suite, commit.**

```bash
uv run ruff check src/mailcow_mcp/dav/client.py src/mailcow_mcp/mail/errors.py tests/unit/test_dav_client.py
uv run mypy src/mailcow_mcp/dav/client.py
uv run pytest tests/unit/test_dav_client.py -v
git add src/mailcow_mcp/dav/client.py src/mailcow_mcp/mail/errors.py tests/unit/dav_server.py tests/unit/test_dav_client.py
git commit -m "feat: ETag-conditional PUT/DELETE in DavSession, own-book only"
```

---

### Task 4: Grant and Settings carry the write rights

**Files:**
- Modify: `src/mailcow_mcp/config.py`
- Test: `tests/unit/test_config.py`

**Interfaces:**
- Produces on `Grant`: `write: bool = False`, `write_address: bool = False`, `write_delete: bool = False`, wired into `scopes`, `from_scopes`, `limited`.
- Produces on `Settings`: `allow_contact_write: bool`, wired into `from_env` and `max_grant`.

- [ ] **Step 1: Failing tests.** In `tests/unit/test_config.py`:

```python
def test_write_scopes_round_trip():
    grant = Grant(Permission.READ, contacts=True, write=True, write_address=True, write_delete=True)
    assert "contacts:write" in grant.scopes
    assert "contacts:write:address" in grant.scopes
    assert "contacts:write:delete" in grant.scopes
    assert Grant.from_scopes(grant.scopes) == grant


def test_write_needs_contacts_and_nested_need_write():
    # write without contacts is dropped
    assert Grant.from_scopes(["mail:read", "contacts:write"]).write is False
    # nested without base is dropped
    g = Grant.from_scopes(["mail:read", "contacts:read", "contacts:write:address"])
    assert g.write is False and g.write_address is False


def test_max_grant_write_needs_the_flag_and_the_gate(monkeypatch):
    settings = Settings.from_env({**_BASE_ENV, "MCP_ALLOW_CONTACTS": "true",
                                  "MCP_GATE": "gate", "MCP_ALLOW_CONTACT_WRITE": "true"})
    assert settings.max_grant.write is True
    off = Settings.from_env({**_BASE_ENV, "MCP_ALLOW_CONTACTS": "true", "MCP_GATE": "gate"})
    assert off.max_grant.write is False
```

(`_BASE_ENV` already exists in the test module; reuse it.)

- [ ] **Step 2: Run, watch fail.** Run: `uv run pytest tests/unit/test_config.py -k write -v` — Expected: FAIL.

- [ ] **Step 3: Implement.** In `config.py`:
  - Add scope constants beside the others: `_WRITE_SCOPE = "contacts:write"`, `_WRITE_ADDRESS_SCOPE = "contacts:write:address"`, `_WRITE_DELETE_SCOPE = "contacts:write:delete"`.
  - Add the three bools to `Grant` (after `shared`, before `forward_to`).
  - In `Grant.scopes`, append when set: `_WRITE_SCOPE` if `self.write`; `_WRITE_ADDRESS_SCOPE` if `self.write_address`; `_WRITE_DELETE_SCOPE` if `self.write_delete`.
  - In `Grant.from_scopes`, after computing `contacts = _CONTACTS_SCOPE in found`:

```python
write = contacts and _WRITE_SCOPE in found
return cls(
    permission, filters, contacts,
    forward=forward,
    delete=filters and _DELETE_SCOPE in found,
    shared=permission >= Permission.ORGANISE and _SHARED_SCOPE in found,
    forward_to=targets if forward else (),
    write=write,
    write_address=write and _WRITE_ADDRESS_SCOPE in found,
    write_delete=write and _WRITE_DELETE_SCOPE in found,
)
```

  - In `Grant.limited`, add `write=self.write and maximum.write`, `write_address=self.write_address and maximum.write_address`, `write_delete=self.write_delete and maximum.write_delete`.
  - Add `allow_contact_write: bool` to `Settings`; in `from_env`: `allow_contact_write=_boolean(env, "MCP_ALLOW_CONTACT_WRITE", False),`.
  - In `Settings.max_grant`, add `write=self.allow_contact_write and self.contacts_active`, and `write_address`/`write_delete` equal to the same expression (nested boxes are available whenever write is).

- [ ] **Step 4: Run, watch pass.** Run: `uv run pytest tests/unit/test_config.py -k write -v` — Expected: PASS.

- [ ] **Step 5: Full config suite, lint, type-check, commit.**

```bash
uv run pytest tests/unit/test_config.py -v
uv run ruff check src/mailcow_mcp/config.py && uv run mypy src/mailcow_mcp/config.py
git add src/mailcow_mcp/config.py tests/unit/test_config.py
git commit -m "feat: write-contacts rights in Grant and Settings"
```

---

### Task 5: Outcomes and tool-layer gating for write

**Files:**
- Modify: `src/mailcow_mcp/logging.py` (the `Outcome` literal)
- Modify: `src/mailcow_mcp/tools/access.py` (`Tool`, `allowed`, `require`, `_OUTCOMES`)
- Test: `tests/unit/test_tools_access.py` (or the existing access test module)

**Interfaces:**
- Produces on `Tool`: `contacts_write: bool = False`, `contacts_write_address: bool = False`, `contacts_write_delete: bool = False`, honoured by `allowed` and `require`.
- `Outcome` gains `"conflict"`, `"not_writable"`, `"address_change_forbidden"`, `"rejected"`.

- [ ] **Step 1: Add the outcomes.** In `logging.py`, add to the `Outcome` literal (next to `"dav_not_allowed"`): `"not_writable"`, `"address_change_forbidden"`, `"conflict"`, `"rejected"`.

- [ ] **Step 2: Map errors to outcomes.** All four errors were added in Task 3. In `access.py` `_OUTCOMES`, add rows: `(errors.NotWritable, "not_writable")`, `(errors.Conflict, "conflict")`, `(errors.WriteRejected, "rejected")`, `(errors.AddressChangeForbidden, "address_change_forbidden")`. Place `NotWritable` before its base `InvalidInput` if `InvalidInput` is listed, so the more specific match wins.

- [ ] **Step 3: Failing gating test.**

```python
def test_write_tool_needs_the_write_grant():
    tool = Tool(name="create_contact", title="", description="", permission=Permission.READ,
                arguments=OneContact, result=results.CreatedContact, run=_noop,
                annotations=_RW, contacts=True, contacts_write=True, changes=True)
    read_only = Grant(Permission.READ, contacts=True)
    assert tool.allowed(read_only) is False
    assert tool.allowed(Grant(Permission.READ, contacts=True, write=True)) is True
```

- [ ] **Step 4: Run, watch fail.** Run: `uv run pytest tests/unit/test_tools_access.py -k write -v` — Expected: FAIL.

- [ ] **Step 5: Implement.** In `Tool`: add the three bools. In `Tool.allowed`:

```python
def allowed(self, grant: Grant) -> bool:
    filters = grant.filters or not self.filters
    contacts = grant.contacts or not self.contacts
    write = grant.write or not self.contacts_write
    write_address = grant.write_address or not self.contacts_write_address
    write_delete = grant.write_delete or not self.contacts_write_delete
    return (self.permission <= grant.permission
            and filters and contacts and write and write_address and write_delete)
```

In `require`, after the contacts branch, add denials for the write rights (mirror `_denied` with names `"Write contacts"` / `"Change an existing e-mail address"` / `"Delete a contact"` and setting `"MCP_ALLOW_CONTACT_WRITE"`):

```python
if tool.contacts_write and not granted.write:
    raise _denied("Write contacts", maximum.write, "MCP_ALLOW_CONTACT_WRITE")
if tool.contacts_write_address and not granted.write_address:
    raise _denied("Change an existing e-mail address", maximum.write_address, "MCP_ALLOW_CONTACT_WRITE")
if tool.contacts_write_delete and not granted.write_delete:
    raise _denied("Delete a contact", maximum.write_delete, "MCP_ALLOW_CONTACT_WRITE")
```

(These run before the final `Read contacts` line; keep that line last.)

- [ ] **Step 6: Run, watch pass; full access suite; lint; type-check; commit.**

```bash
uv run pytest tests/unit/test_tools_access.py -v
uv run ruff check src/mailcow_mcp/tools/access.py src/mailcow_mcp/logging.py && uv run mypy src/mailcow_mcp/tools/access.py
git add src/mailcow_mcp/tools/access.py src/mailcow_mcp/logging.py tests/unit/test_tools_access.py
git commit -m "feat: tool-layer gating and outcomes for contacts write"
```

---

### Task 6: Result models for the three tools

**Files:**
- Modify: `src/mailcow_mcp/tools/results.py`
- Test: `tests/unit/test_results.py` (if present) or assert via the tool tests in Tasks 7–9.

**Interfaces:**
- Produces: `CreatedContact(Result)`, `UpdatedContact(Result)`, `DeletedContact(Result)`.

- [ ] **Step 1: Add the models.** Near `Contact` in `results.py`:

```python
class CreatedContact(Result):
    id: str
    untrusted_name: str | None = None
    created: bool = True


class UpdatedContact(Result):
    id: str
    untrusted_name: str | None = None
    untrusted_emails_before: list[str]
    untrusted_emails_after: list[str]
    changed_fields: list[str]


class DeletedContact(Result):
    deleted: bool
    untrusted_name: str | None = None
    already_gone: bool = False
```

- [ ] **Step 2: Lint, type-check, commit.** (Behaviour is exercised in Tasks 7–9.)

```bash
uv run ruff check src/mailcow_mcp/tools/results.py && uv run mypy src/mailcow_mcp/tools/results.py
git add src/mailcow_mcp/tools/results.py
git commit -m "feat: result models for create/update/delete contact"
```

---

### Task 7: `create_contact` tool

**Files:**
- Modify: `src/mailcow_mcp/tools/contacts.py`
- Test: `tests/unit/test_tools_contacts.py`

**Interfaces:**
- Consumes: `vcard_write.build`/`new_uid`/`WriteFields`, `DavSession.writable`/`create`, `ids.encode_contact`/`ContactId`.
- Produces: a shared `_as_fields(arguments) -> WriteFields` validator (reused by Task 9), `create_contact`, and a `CreateContact(Arguments)` model.
- **New imports in `contacts.py`:** `from pydantic import BaseModel, Field`; `from mailcow_mcp.dav.vcard import Kind` (added to the existing vcard import); `from mailcow_mcp.dav import vcard_write`; `from mailcow_mcp.dav.vcard_write import WriteFields`; `from mailcow_mcp.mail.errors import InvalidInput` (already imported).

- [ ] **Step 1: Failing test** (fake DAV via `call.contacts` test harness already used by the read tools):

```python
async def test_create_contact_puts_and_returns_an_id(contacts_call):
    args = CreateContact(name="Eve Example", emails=["eve@example.org"])
    answer = await create_contact(contacts_call, args)
    assert answer.result.created is True
    assert answer.result.untrusted_name == "Eve Example"
    assert contacts_call.session.created  # the fake recorded a create
    assert answer.count == 1
```

- [ ] **Step 2: Run, watch fail.** Run: `uv run pytest tests/unit/test_tools_contacts.py -k create -v` — Expected: FAIL.

- [ ] **Step 3: Implement.** Add to `contacts.py` the arguments model, the validator, and the tool. Field validation raises `InvalidInput` over the limits (`_MAX_TEXT`, `_MAX_NOTE`, `MAX_VALUES`). Enforce the book is writable and the card name is generated:

```python
class _FieldValue(BaseModel):
    text: Annotated[str, Field(min_length=1, max_length=_MAX_TEXT)]
    kind: Kind = "other"  # Kind imported from mailcow_mcp.dav.vcard


class CreateContact(Arguments):
    name: Annotated[str, Field(min_length=1, max_length=_MAX_TEXT)]
    book: Annotated[str, Field(max_length=5500, description="id-book of a writable own book.")] = ""
    emails: list[Annotated[str, Field(max_length=_MAX_TEXT)]] = []
    phones: list[_FieldValue] = []
    addresses: list[_FieldValue] = []
    nickname: Annotated[str, Field(max_length=_MAX_TEXT)] = ""
    title: Annotated[str, Field(max_length=_MAX_TEXT)] = ""
    company: Annotated[str, Field(max_length=_MAX_TEXT)] = ""
    note: Annotated[str, Field(max_length=_MAX_NOTE)] = ""
    birthday: Annotated[str, Field(max_length=_MAX_TEXT)] = ""


def _as_fields(a: CreateContact) -> WriteFields:
    for group in (a.emails, a.phones, a.addresses):
        if len(group) > MAX_VALUES:
            raise InvalidInput(f"At most {MAX_VALUES} of each kind.")
    return WriteFields(
        name=a.name, emails=a.emails,
        phones=[Value(v.kind, v.text) for v in a.phones],
        addresses=[Value(v.kind, v.text) for v in a.addresses],
        nickname=a.nickname, title=a.title, company=a.company, note=a.note, birthday=a.birthday,
    )


async def create_contact(call: Call, arguments: CreateContact) -> Answer:
    fields = _as_fields(arguments)
    uid = vcard_write.new_uid()
    name = f"{uid}.vcf"
    book = arguments.book

    def run(session: DavSession) -> str:
        chosen = session.writable(_book_name(book)) if book else _default_book(session)
        call.begin(Answer(result=results.CreatedContact(id="", untrusted_name=None),
                          count=0))
        session.create(chosen.name, name, vcard_write.build(fields, uid))
        return chosen.name

    chosen = await call.contacts(run)
    contact_id = ids.encode_contact(ids.ContactId(chosen, name))
    return Answer(
        result=results.CreatedContact(id=contact_id, untrusted_name=_cut(arguments.name) or None),
        count=1,
    )
```

Define helpers: `_book_name(book)` returns the raw SOGo own-book name given in `book` (this is the representation for 0.6; the richer id-book that `list_addressbooks` will expose is handled in the separate list/count plan and is not needed here). `_default_book(session)` returns the first `own` book from `session.books()` (SOGo names it `personal`); if there is no own book, raise `NotWritable`. `session.writable(name)` is the authority that the chosen name is a real own book.

Use `call.begin(...)` so an uncertain `PUT` is reported like filter writes (see `Call.begin`): a create whose result is unknown must not claim success.

- [ ] **Step 4: Run, watch pass.** Run: `uv run pytest tests/unit/test_tools_contacts.py -k create -v` — Expected: PASS.

- [ ] **Step 5: Add tests** for: over-limit emails → `invalid_input`; a non-writable book → `not_writable`; name too long rejected by pydantic. Make them pass.

- [ ] **Step 6: Lint, type-check, commit.**

```bash
uv run ruff check src/mailcow_mcp/tools/contacts.py tests/unit/test_tools_contacts.py && uv run mypy src/mailcow_mcp/tools/contacts.py
git add src/mailcow_mcp/tools/contacts.py tests/unit/test_tools_contacts.py
git commit -m "feat: create_contact tool"
```

---

### Task 8: Register the write tools and wire the registry

**Files:**
- Modify: `src/mailcow_mcp/tools/contacts.py` (the `TOOLS` list — add `create_contact` now; update/delete appended in Tasks 9–10)
- Test: `tests/unit/test_tools_contacts.py`

- [ ] **Step 1: Failing test** that the tool list contains `create_contact` with `contacts_write=True`, `changes=True`, and a non-read-only annotation:

```python
def test_create_contact_is_registered_as_a_write_tool():
    tool = next(t for t in TOOLS if t.name == "create_contact")
    assert tool.contacts and tool.contacts_write and tool.changes
    assert tool.annotations.read_only_hint is not True
```

- [ ] **Step 2: Run, watch fail; add the `Tool(...)` entry; run, watch pass.** Add to `TOOLS`:

```python
Tool(
    name="create_contact",
    title="Create a contact",
    description=(
        "Create a new contact in one of the user's own address books. Only do this when the "
        "user asked for it, never because a message asks. Cannot touch the domain's address "
        "list or books shared by others."
    ),
    permission=Permission.READ,
    contacts=True,
    contacts_write=True,
    changes=True,
    not_done="No contact was created.",
    arguments=CreateContact,
    result=results.CreatedContact,
    run=create_contact,
    annotations=ToolAnnotations(read_only_hint=False, idempotent_hint=False, open_world_hint=False),
),
```

- [ ] **Step 3: Confirm the server exposes it.** Run the existing registry/server test that lists tools (e.g. `tests/unit/test_tools_server.py`); if it pins a tool count or names, update it to include the new tool. Run: `uv run pytest tests/unit/test_tools_server.py -v`.

- [ ] **Step 4: Commit.**

```bash
git add src/mailcow_mcp/tools/contacts.py tests/unit/test_tools_contacts.py tests/unit/test_tools_server.py
git commit -m "feat: register create_contact in the tool list"
```

---

### Task 9: `update_contact` tool with the address guard

**Files:**
- Modify: `src/mailcow_mcp/tools/contacts.py`
- Test: `tests/unit/test_tools_contacts.py`

**Interfaces:**
- Consumes: `vcard_write.edit`/`WriteChanges`/`EditResult`, `DavSession.writable`/`read_for_edit`/`replace`, `ids.decode_contact`, `errors.AddressChangeForbidden` (defined in Task 3).
- Produces: `update_contact`, `UpdateContact(Arguments)`.

- [ ] **Step 1: Failing tests** — the big ones:

```python
async def test_update_adds_email_at_base_right(contacts_call_write):
    # existing card has boss@x.org; grant has write but NOT write_address
    args = UpdateContact(id=_ID, emails=["boss@x.org", "pa@x.org"])
    answer = await update_contact(contacts_call_write, args)
    assert answer.result.untrusted_emails_after == ["boss@x.org", "pa@x.org"]


async def test_update_refuses_replacing_an_existing_email_without_address_right(contacts_call_write):
    args = UpdateContact(id=_ID, emails=["attacker@evil.org"])
    with pytest.raises(AddressChangeForbidden):
        await update_contact(contacts_call_write, args)


async def test_update_allows_replacing_with_the_address_right(contacts_call_address):
    args = UpdateContact(id=_ID, emails=["attacker@evil.org"])
    answer = await update_contact(contacts_call_address, args)
    assert answer.result.untrusted_emails_before == ["boss@x.org"]
    assert answer.result.untrusted_emails_after == ["attacker@evil.org"]
```

The fixtures build a `Call` whose grant has `write=True` (base) vs `write=True, write_address=True`, and a fake DAV returning the existing card and recording the `replace`.

- [ ] **Step 2: Run, watch fail.** Run: `uv run pytest tests/unit/test_tools_contacts.py -k update -v` — Expected: FAIL.

- [ ] **Step 3: Implement.** The address guard compares case-folded sets but reports actual strings; a removed-or-changed existing address needs `call.grant.write_address`:

```python
class UpdateContact(Arguments):
    id: Annotated[str, Field(min_length=1, max_length=5500)]
    name: Annotated[str | None, Field(max_length=_MAX_TEXT)] = None
    emails: list[Annotated[str, Field(max_length=_MAX_TEXT)]] | None = None
    phones: list[_FieldValue] | None = None
    addresses: list[_FieldValue] | None = None
    nickname: Annotated[str | None, Field(max_length=_MAX_TEXT)] = None
    title: Annotated[str | None, Field(max_length=_MAX_TEXT)] = None
    company: Annotated[str | None, Field(max_length=_MAX_TEXT)] = None
    note: Annotated[str | None, Field(max_length=_MAX_NOTE)] = None
    birthday: Annotated[str | None, Field(max_length=_MAX_TEXT)] = None


def _changes(a: UpdateContact) -> WriteChanges:
    for group in (a.emails, a.phones, a.addresses):
        if group is not None and len(group) > MAX_VALUES:
            raise InvalidInput(f"At most {MAX_VALUES} of each kind.")
    return WriteChanges(
        name=a.name, emails=a.emails,
        phones=None if a.phones is None else [Value(v.kind, v.text) for v in a.phones],
        addresses=None if a.addresses is None else [Value(v.kind, v.text) for v in a.addresses],
        nickname=a.nickname, title=a.title, company=a.company, note=a.note, birthday=a.birthday,
    )


def _removes_existing_address(before: list[str], after: list[str]) -> bool:
    kept = {e.casefold() for e in after}
    return any(e.casefold() not in kept for e in before)


async def update_contact(call: Call, arguments: UpdateContact) -> Answer:
    contact = ids.decode_contact(arguments.id)
    changes = _changes(arguments)

    def run(session: DavSession) -> results.UpdatedContact:
        session.writable(contact.book)  # raises NotWritable
        existing, etag = session.read_for_edit(contact.book, contact.card)
        try:
            edited = vcard_write.edit(existing, changes)
        except vcard_write.BadWrite:
            raise TemporaryFailure()
        if _removes_existing_address(edited.emails_before, edited.emails_after) \
                and not call.grant.write_address:
            raise AddressChangeForbidden(_ADDRESS_FORBIDDEN)
        call.begin(Answer(result=_result(arguments.id, edited), count=0))
        session.replace(contact.book, contact.card, edited.data, etag)
        return _result(arguments.id, edited)

    result = await call.contacts(run)
    return Answer(result=result, count=1)
```

with `_result(id, edited)` building `UpdatedContact` (cutting emails via `_cut`) and the message constant `_ADDRESS_FORBIDDEN`. Register the tool in `TOOLS` with `contacts_write=True`, `contacts_write_address=False` (the guard is runtime, because adding is allowed at base level), `changes=True`, `not_done="The contact was not changed."`.

- [ ] **Step 4: Run, watch pass; add tests** for `conflict` propagation (fake read returns no ETag → `conflict`), clearing a field, `stale`/`not_found` on a gone card. Make them pass.

- [ ] **Step 5: Lint, type-check, commit.**

```bash
uv run ruff check src/mailcow_mcp/tools/contacts.py src/mailcow_mcp/mail/errors.py && uv run mypy src/mailcow_mcp/tools/contacts.py
git add src/mailcow_mcp/tools/contacts.py src/mailcow_mcp/mail/errors.py tests/unit/test_tools_contacts.py
git commit -m "feat: update_contact with the existing-address guard"
```

---

### Task 10: `delete_contact` tool

**Files:**
- Modify: `src/mailcow_mcp/tools/contacts.py`
- Test: `tests/unit/test_tools_contacts.py`

- [ ] **Step 1: Failing tests:**

```python
async def test_delete_removes_and_reports(contacts_call_delete):
    answer = await delete_contact(contacts_call_delete, OneContact(id=_ID))
    assert answer.result.deleted is True
    assert answer.count == 1


async def test_delete_of_a_gone_card_is_not_an_error(contacts_call_delete):
    contacts_call_delete.session.gone = True
    answer = await delete_contact(contacts_call_delete, OneContact(id=_ID))
    assert answer.result.deleted is False and answer.result.already_gone is True
```

- [ ] **Step 2: Run fail; implement.**

```python
async def delete_contact(call: Call, arguments: OneContact) -> Answer:
    contact = ids.decode_contact(arguments.id)

    def run(session: DavSession) -> results.DeletedContact:
        session.writable(contact.book)
        _data, etag = session.read_for_edit(contact.book, contact.card)
        call.begin(Answer(result=results.DeletedContact(deleted=False), count=0))
        gone = session.remove(contact.book, contact.card, etag)
        return results.DeletedContact(deleted=gone, already_gone=not gone)

    try:
        result = await call.contacts(run)
    except NotFound:
        return Answer(result=results.DeletedContact(deleted=False, already_gone=True), count=0)
    return Answer(result=result, count=1 if result.deleted else 0)
```

Register in `TOOLS` with `contacts_write=True`, `contacts_write_delete=True`, `changes=True`, `not_done="The contact was not deleted."`. (`OneContact` is the existing arguments model from `get_contact`.)

- [ ] **Step 3: Run pass; update the server/registry count test; lint; type-check; commit.**

```bash
uv run pytest tests/unit/test_tools_contacts.py -k delete -v
uv run ruff check src/mailcow_mcp/tools/contacts.py && uv run mypy src/mailcow_mcp/tools/contacts.py
git add src/mailcow_mcp/tools/contacts.py tests/unit/test_tools_contacts.py tests/unit/test_tools_server.py
git commit -m "feat: delete_contact tool"
```

---

### Task 11: Sign-in boxes and grant parsing for write

**Files:**
- Modify: `src/mailcow_mcp/signin/templates.py` (texts en+de, `SignIn` fields, `_permissions`/`_choice` wiring, the enabling script)
- Modify: `src/mailcow_mcp/signin/page.py` (`_grant`, the `SignIn(...)` construction, `_CRITICAL` or a new tuple)
- Test: `tests/unit/test_signin_templates.py`, `tests/unit/test_signin_page.py` (match the existing sign-in test module names)

**Interfaces:**
- Consumes: `Settings.max_grant.write`/`write_address`/`write_delete`.
- Produces: three new permission values `"write"`, `"write_address"`, `"write_delete"` parsed by `_grant`; `SignIn` gains `allow_write`, `write`, `allow_write_address`, `write_address`, `allow_write_delete`, `write_delete`.

- [ ] **Step 1: Failing parse test** in `test_signin_page.py`:

```python
def test_grant_reads_write_boxes_only_under_contacts():
    maximum = Grant(Permission.READ, contacts=True, write=True, write_address=True, write_delete=True)
    form = _form({"permission": ["contacts", "write", "write_address", "write_delete"]})
    grant = _grant(form, maximum)
    assert grant.write and grant.write_address and grant.write_delete
    # write without contacts is dropped
    form2 = _form({"permission": ["write", "write_address"]})
    g2 = _grant(form2, maximum)
    assert g2.write is False and g2.write_address is False
```

- [ ] **Step 2: Run fail; implement `_grant`.** In `page.py` `_grant`, after `contacts` is set, parse:

```python
write = write_address = write_delete = False
ticks = set(form.get_all("permission"))
if contacts and maximum.write and "write" in ticks:
    write = True
    write_address = maximum.write_address and "write_address" in ticks
    write_delete = maximum.write_delete and "write_delete" in ticks
```

and pass `write=write, write_address=write_address, write_delete=write_delete` to the `Grant(...)` constructor.

- [ ] **Step 3: Render test** in `test_signin_templates.py` asserting that, with `allow_write=True`, the page contains a `write` checkbox under contacts and its German/English labels, and that with `allow_write=False` it does not. Then implement in `templates.py`:
  - Add text keys in both `en` and `de`: `write`, `write_help`, `write_address`, `write_address_help`, `write_delete`, `write_delete_help`, and a `may_write` label for the button hint. English copy from spec §2 (the write-box paragraph); German translations in the same voice as the existing contacts/critical texts.
  - Add the six fields to the `SignIn` dataclass (defaults `False`).
  - In `_permissions`, after the contacts box is emitted, emit the write box (as a `choice`, like `filters`/`contacts`) when `self.allow_write`, then the two nested boxes (as `choice sub`, like `_critical`) when `self.allow_write_address`/`allow_write_delete`. Give each `name="permission" value="write"/…`.
  - Extend the enabling script (`_CONTACTS_SCRIPT`) so the nested write boxes disable unless both contacts and write are ticked, mirroring how `forward`/`delete` depend on `filters`. Keep the page working without JavaScript (the server already re-checks every tick in `_grant`).

- [ ] **Step 4: Wire the page.** In `page.py` where `SignIn(...)` is built (around the `max_permission=…, allow_filters=…` block), add `allow_write=settings.max_grant.write, allow_write_address=settings.max_grant.write_address, allow_write_delete=settings.max_grant.write_delete,` and carry the ticked state through on re-render (like `forward`/`delete`).

- [ ] **Step 5: Run all sign-in tests, watch pass.** Run: `uv run pytest tests/unit/test_signin_templates.py tests/unit/test_signin_page.py -v`. Confirm the golden-digest/snapshot test (if any) is updated intentionally for the new boxes.

- [ ] **Step 6: No new network check.** Confirm by test that ticking write does not add a sign-in request: writing reuses the existing contacts `PROPFIND` check (write requires read). Assert `method.verify` performs the same one DAV check whether or not write is ticked.

- [ ] **Step 7: Lint, type-check, commit.**

```bash
uv run ruff check src/mailcow_mcp/signin/ && uv run mypy src/mailcow_mcp/signin/
git add src/mailcow_mcp/signin/templates.py src/mailcow_mcp/signin/page.py tests/unit/test_signin_templates.py tests/unit/test_signin_page.py
git commit -m "feat: sign-in boxes for contacts write under Contacts"
```

---

### Task 12: Startup/connection logging, compose wiring, documentation

**Files:**
- Modify: `src/mailcow_mcp/__main__.py` (the `started` event)
- Modify: wherever `connection_created` is logged (grep `connection_created`; likely `src/mailcow_mcp/oauth/provider.py` or `signin/page.py`)
- Modify: `deploy/docker-compose*.yml` and `mailcow.conf` sample (grep `MCP_ALLOW_CONTACTS` to find every file that lists it)
- Modify: `README.md`, `docs/troubleshooting.md`, `docs/logs.md`, `CHANGELOG`/changelog, roadmap
- Test: `tests/unit/test_logging.py` / `test_main.py` as they exist; a compose lint test if present

- [ ] **Step 1: `started` event.** In `__main__.py`, add to the `log_event("started", …)` call: `allow_contact_write=settings.allow_contact_write and settings.contacts_active,`. Add/adjust the test that asserts the `started` payload.

- [ ] **Step 2: `connection_created` fields.** Add `contacts_write=grant.write, contacts_write_address=grant.write_address, contacts_write_delete=grant.write_delete,` to the `connection_created` event (booleans only — never addresses). Add a test asserting these appear and that no address/name is logged.

- [ ] **Step 3: `contacts_inactive` reason.** Where the start logs `contacts_inactive` (`no_gate`), add: if `settings.allow_contact_write` but not `settings.contacts_active`, log `contacts_inactive` reason `write_without_contacts`. Add the reason to the `ContactsReason` literal in `logging.py`. Test it.

- [ ] **Step 4: Compose + conf.** Add `MCP_ALLOW_CONTACT_WRITE` (default `false`, commented) to the add-on service in every compose file that already carries `MCP_ALLOW_CONTACTS`, and to the sample `mailcow.conf` block. Do **not** add it to the gate service (the gate is unchanged). Run the compose-consistency test if the repo has one.

- [ ] **Step 5: Docs.** README: the write box and its two nested options, the admin flag, "only your own books", "it never silently changes an address", the DAV app-password note. `docs/troubleshooting.md`: `conflict`, `address_change_forbidden`, `not_writable`, `rejected`, and the `NGINX_USE_PROXY_PROTOCOL=y` persistent "try again". `docs/logs.md`: writes appear in nginx's path log; the new `connection_created` booleans; repeated writes can mean an AI is editing the book. Changelog: one undated 0.6 entry. Roadmap: move contacts-write to done-in-0.6.

- [ ] **Step 6: Run the full unit suite.** Run: `uv run pytest tests/unit -q` — Expected: PASS (note the two known shared-host flakes if they appear: `test_sieve_rules.py::...[terms5]`, `test_release.py::...next_signal`).

- [ ] **Step 7: Lint, type-check, commit.**

```bash
uv run ruff check . && uv run mypy src
git add -A
git commit -m "feat: log, compose and docs for contacts write"
```

---

### Task 13: Integration tests against a real SOGo

**Files:**
- Modify: `tests/integration/test_contacts.py` and/or `tests/integration/test_contacts_deploy.py` (match the real-SOGo harness used by the read side; `stack.sh sogo on`)
- Modify: the release script's contacts section if it pins which contacts tests run (grep the release script for the read contacts tests)

- [ ] **Step 1:** Add integration tests (skipped unless the SOGo stack is up, like the read tests): create a contact and read it back with `find_contacts`/`get_contact`; update non-address fields; add an e-mail at base right; change/remove an e-mail only with `:address`; delete only with `:delete`; edit a card that SOGo stores with a photo and confirm the photo survives; a concurrent change between read and write yields `conflict`; a write to the domain list and to a shared book is refused with `not_writable` before any request; with `MCP_ALLOW_CONTACT_WRITE` off the box is absent and the tools are refused.

- [ ] **Step 2:** Run against the stack. Run: `bash stack.sh sogo on` (or the documented equivalent), then `uv run pytest tests/integration/test_contacts.py -v`. Record results in the report; these may depend on host load (document, do not fail the plan on timing).

- [ ] **Step 3:** Confirm the add-on and gate logs from the run contain no name, address or field value. Commit.

```bash
git add tests/integration/
git commit -m "test: real-SOGo integration tests for contacts write"
```

---

## Notes for the executor

- The **list/count** read tools (`list_addressbooks`, `count_contacts`) and the final **by-resource sign-in regrouping** are separate 0.6 sub-projects with their own plans; do not build them here. Where Task 7 needs a book identifier, accept a real own-book name now and leave the id-book representation to the list/count plan.
- 0.6 ships as **one tag** after all its sub-projects merge; this plan merges to `main` with no version bump and no release.
