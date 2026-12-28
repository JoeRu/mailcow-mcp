# Organising many mails — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move or mark up to 1,000 messages in one reviewed step (with the count known first and a way back), add IMAP-keyword "labels", let the user move mail into shared folders with the critical right, return partial results from slow searches in large folders, and close the main-password gap by probing both Sieve and POP3.

**Architecture:** A new connection-keyed, in-memory **selection store** (TTL 15 min) holds the ids a `select_messages` call matched, so `move_messages`/`trash_messages`/`set_flags` can act on a named selection instead of a 1,000-id list the AI would have to type. The bulk engine (`ImapSession._organise`) gains blocks of 200 with a resume-safe recount, an hourly quota, and two follow-up selections in the result: `rest` (what is left) and `undo` (exactly what changed). Labels reuse IMAP keywords through the existing flag machinery. Shared-folder moves reuse Part-1's `grant.shared`. Large-folder search issues doubling date windows and returns what it has after 25 s with a cursor. Main-password recognition asks Sieve **and** the already-present POP3 probe when filters are not ticked.

**Tech Stack:** Python 3.13, `uv`, pytest, `ruff`, `mypy --strict`. IMAP via `imapclient`/`mailcow_mcp.mail.imap`; POP3 probe in `mailcow_mcp.mail.pop3`. No new runtime dependency.

**Spec:** `docs/superpowers/specs/2026-12-26-mail-organisation-design.md` (approved 2026-12-27). Extends the add-on design, the Sieve-filter design, and the critical-rights design.

**Depends on:** the **critical-rights + SOGo-take-over** branch (`feat/critical-rights`), which adds `Grant.shared` and `MCP_ALLOW_SHARED`. Build this plan on top of that work (branch off it or rebase onto it once it merges). Section 6 of the spec (the filter-work limit) and section 4.1 gap 1 (refusing moves *out* of a shared folder) already shipped in 0.4.0 — no task here; this plan only adds the `mail:shared`-gated relaxations.

## Global Constraints

- **All bulk tools need `Permission.ORGANISE`.** `select_messages` changes nothing; `move_messages`/`trash_messages`/`set_flags` change mail.
- **A selection is per connection, fixed at creation, kept 15 minutes, never extended with new mail.** It is identified by a short opaque name. `undo` lasts 24 hours or until the add-on restarts.
- **Bulk limits:** at most **1,000** per selection (`MCP_BULK_MAX` lowers it; `0` switches selections off); at most **100** into or out of Junk; at most **5,000** changed through selections per mailbox per hour; **one** selection-driven call at a time per mailbox. Work proceeds in **blocks of 200**; finished blocks are certain after a broken connection, the in-between block is re-checked against the source, nothing is repeated.
- **A selection-driven `move`/`trash`/`set_flags` must be given the source folder and the expected count; if either does not match the selection, nothing happens.** (So the user can judge "812 from INBOX to Archive" before the call.)
- **Private mail reaches a shared folder only with `mail:shared`** (from the critical-rights branch): then `move_messages` accepts a shared target, **ids only, at most 50, never a selection**; the user needs insert+read rights there (`folder_right_missing`); the answer names the full folder and warns others may read it. Creating/renaming/deleting shared folders stays impossible. Moving *out* of a shared folder also needs `mail:shared` (already relaxed in the critical-rights branch).
- **Labels are IMAP keywords:** only the five standard ones (important, work, personal, to do, later) **and** keywords a folder already has; never create a new keyword. Renamed labels the add-on cannot see are reported as such.
- **A slow search returns what it found.** After 25 s it returns the messages so far, how far back it reached, and a cursor; `total` is present **only** when everything was searched (an output-field change). Conversations step outward to 10,000 messages or 20 s. The add-on stores no mail of its own.
- **`untrusted_` prefix** stays on every sender-controlled field (subjects, names).
- **Main-password gap:** when filters are **not** ticked, sign-in probes **both** Sieve and POP3; the gap remains only if both are switched off. An app password that opens POP3 is refused at a **new** sign-in with a message saying what to change; existing connections stay. The sign-in page always says a main password cannot be caught in every case.

## Review Focus

- **A hostile mail that makes the AI move or trash in bulk.** The number and source folder must be stated and match; own folders only (unless `mail:shared`); the hourly quota holds; `undo` brings exactly the changed messages back. Test in Tasks 4 and 10.
- **Private mail pushed into a shared folder.** Refused without `mail:shared`; with it, ids-only ≤50 and the answer names the folder and warns. Test in Task 6.
- **Everything marked read, new mail overlooked.** The selection preview names the unread count; `undo` re-marks exactly those. Test in Tasks 3 and 4.
- **A connection that breaks mid-bulk.** Finished 200-blocks are certain; the interrupted block is recounted from the source; nothing is done twice. Test in Task 4 (fault injection, mirroring `test_change_goes_on_after_the_client_left`).
- **A slow search in a huge folder.** Returns a partial page with a cursor and the reached-back date, never an empty result, and omits `total`. Test in Tasks 7 and 10.

---

## File Structure

- `src/mailcow_mcp/tools/selections.py` (new) — the selection store (connection-keyed, TTL) and the `select_messages` tool.
- `src/mailcow_mcp/tools/organise.py` — bulk tools accept a selection + source + count; shared-target move; `set_labels`.
- `src/mailcow_mcp/tools/read.py` — `list_labels`; `search_messages`/`read_thread` partial-result fields.
- `src/mailcow_mcp/mail/imap.py` — `select()` (match up to N ids + stats), block-of-200 bulk with resume, keyword get/set, shared-target move guards, doubling-period search, larger conversation window.
- `src/mailcow_mcp/tools/access.py` — hold the selection store on `Mailboxes`/`Services`; clear on `end()`; the hourly quota; one-at-a-time lock.
- `src/mailcow_mcp/signin/method.py` + `templates.py` + `page.py` — probe both Sieve and POP3 without filters; the `pop3_main_password` refusal + strings.
- `src/mailcow_mcp/tools/results.py` — `Selection`, `Changes.rest`/`undo`, `Summary.labels`, `Labels`, search `reached_back`.
- `src/mailcow_mcp/config.py` — `MCP_BULK_MAX`.
- `docs/` + `CHANGELOG.md` + `docs/logs.md`.
- Tests: `tests/unit/test_{selections,tools_organise,tools_read,mail_imap,signin_method,config,results}.py`; `tests/integration/test_{imap,organise,folders,signin_pop3}.py`.

---

### Task 1: The selection store

**Files:**
- Create: `src/mailcow_mcp/tools/selections.py`
- Modify: `src/mailcow_mcp/tools/access.py` (hold the store on `Mailboxes`/`Services` L297-679; clear in `end()`/`forget()` L609-623), `src/mailcow_mcp/app.py` (periodic sweep beside `close_expired` L84)
- Test: `tests/unit/test_selections.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class Selection: name: str; folder: str; uidvalidity: int; mids: tuple[MessageId, ...]; made: float; unread: int` — the fixed set.
  - `class Selections:` an in-memory, `connection_id`-keyed store under a `threading.Condition`; `put(connection_id, selection) -> None`, `get(connection_id, name) -> Selection | None` (None when missing or older than `TTL = 900`), `drop(connection_id)` (on connection end), `sweep(now)` (periodic). A per-mailbox **one-at-a-time** flag and the **5,000/hour** counter live here too: `reserve(connection_id, mailbox, n) -> None` raises `TooMany`/`Busy` when the quota or the single-call lock would be exceeded, `release(...)`.
  - A short name from `secrets.token_urlsafe(6)`.
- Consumes: `MessageId` (`mail/ids.py`), the TTL/sweep pattern from `ImapPool` (imap.py L1768-1908) and the per-connection dicts on `Mailboxes` (access.py L333-338, cleared in `end()`).

- [ ] **Step 1: Failing test** — put a selection, get it back within TTL, get `None` after `made + 901`; `drop` removes it; `reserve` past 5,000/hour raises; a second concurrent `reserve` for the same mailbox raises `Busy`.
- [ ] **Step 2: Run, verify fail** — `uv run python -m pytest tests/unit/test_selections.py -v`.
- [ ] **Step 3: Implement** `Selections` (use a monotonic clock injected for tests, like `test_mail_pool.py`'s `Clock`).
- [ ] **Step 4: Wire lifecycle** — hold one `Selections` on `Services`/`Mailboxes`; call `drop` from `Mailboxes.end()`/`forget()`; add a `sweep` call to the periodic loop that already runs `ImapPool.close_expired` (app.py L84).
- [ ] **Step 5: Run** `uv run python -m pytest tests/unit/test_selections.py tests/unit/test_tools_access.py -v`.
- [ ] **Step 6: Commit** — `git commit -am "feat: a connection-keyed selection store with TTL and an hourly quota"`

---

### Task 2: Match a selection in IMAP

**Files:**
- Modify: `src/mailcow_mcp/mail/imap.py` (new `select()` beside `search()` L1005; reuse `_criteria` L647, `_sort` L780, `_summary` L941)
- Test: `tests/unit/test_mail_imap.py`

**Interfaces:**
- Produces: `ImapSession.select(self, query: SearchQuery, *, limit: int) -> SelectionResult` where `SelectionResult` (new dataclass in imap.py) = `mids: tuple[MessageId, ...]`, `unread: int`, `oldest: date`, `newest: date`, `senders: tuple[tuple[str, int], ...]` (top 10 by count), `uidvalidity: int`, `sample_new: tuple[MessageSummary, ...]` (5 newest), `sample_old: tuple[MessageSummary, ...]` (5 oldest). It issues the same server-side SORT as `search`, takes up to `limit` (≤ `MCP_BULK_MAX`) UIDs, and computes the stats itself. With full-text `body`, Dovecot over-matches; `select()` re-checks the header criteria locally so the set is exact (spec §2).
- Consumes: `SearchQuery` (imap.py L124), `_criteria`, `_sort`, `_summary`, `MAX_UID_LIST_BYTES` guard.

- [ ] **Step 1: Failing test** (fake IMAP `Server` in `test_mail_imap.py`): a folder of N messages, some unread; `select(query, limit=1000)` returns all matching ids, the right `unread`, period, and top senders; a `body` query that the fake over-matches is narrowed to the exact header match.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** `select()` and `SelectionResult`; cap at `limit`; raise `TooLarge` if the match exceeds `limit` (so the caller can tell the user to narrow it).
- [ ] **Step 4: Edge test** — empty match returns an empty selection (not an error); exactly-`limit` is allowed, `limit+1` raises.
- [ ] **Step 5: Run** `uv run python -m pytest tests/unit/test_mail_imap.py -k select -v`.
- [ ] **Step 6: Commit** — `git commit -am "feat: match a bounded selection with its statistics in IMAP"`

---

### Task 3: select_messages tool

**Files:**
- Modify: `src/mailcow_mcp/tools/selections.py` (the tool), `src/mailcow_mcp/tools/results.py` (`SelectionSummary` result), `src/mailcow_mcp/tools/server.py` (aggregate the new `TOOLS`)
- Test: `tests/unit/test_selections.py`

**Interfaces:**
- Produces: `select_messages(call, Select) -> Answer`, `Select(Arguments)` = the search criteria of `search_messages` **without** `limit`/`cursor`/body text retrieval (folder + sender/recipient/subject/body/since/before/unread/flagged). It calls `session.select(query, limit=settings.bulk_max)`, stores the `Selection`, and returns `results.SelectionSummary` = `name, count, unread, period_start, period_end, top_senders: list[tuple[str,int]], newest: list[Summary], oldest: list[Summary]`. `Permission.ORGANISE`, `_READ_ONLY` annotation (changes nothing). If selections are off (`MCP_BULK_MAX=0`) the tool is not offered.
- Consumes: `Selections` (Task 1), `ImapSession.select` (Task 2), `call.credentials.connection_id`.

- [ ] **Step 1: Failing test** over the MCP client (`McpSite`/`token` fixtures): `select_messages` on a seeded fake folder returns a name + the counts and samples; the selection is then retrievable from the store for that connection; a second `select_messages` makes a distinct name.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the tool + result; register in the module `TOOLS`; ensure `server.py` picks up `selections.TOOLS`.
- [ ] **Step 4: Off-switch test** — with `MCP_BULK_MAX=0`, `select_messages` is absent from the tool list.
- [ ] **Step 5: Run** `uv run python -m pytest tests/unit/test_selections.py -v`.
- [ ] **Step 6: Commit** — `git commit -am "feat: select_messages previews a bulk selection without changing anything"`

---

### Task 4: Bulk move/trash/flag over a selection, in blocks, with rest and undo

**Files:**
- Modify: `src/mailcow_mcp/tools/results.py` (`MessageRefs` max → `MCP_BULK_MAX`; `Changes.rest`/`Changes.undo`), `src/mailcow_mcp/tools/organise.py` (`SetFlags`/`MoveMessages`/`TrashMessages` accept a selection + source + expected count), `src/mailcow_mcp/mail/imap.py` (`MAX_ITEMS`; block-of-200 resume in `_organise` L1482), `src/mailcow_mcp/config.py` (`MCP_BULK_MAX`)
- Test: `tests/unit/test_tools_organise.py`, `tests/unit/test_mail_imap.py`, `tests/unit/test_config.py`

**Interfaces:**
- Produces:
  - `config.Settings.bulk_max: int` from `_number(env, "MCP_BULK_MAX", 50, minimum=0, maximum=1000)`. `0` disables selections (Task 3).
  - Each of `SetFlags`/`MoveMessages`/`TrashMessages` accepts **either** `ids: MessageRefs` **or** `selection: str` plus, when a selection, `folder: str` and `expected: int`. Validation: a selection must exist, be for `folder`, and have `expected` members, else `InvalidInput("selection_stale")` and nothing happens. Direct `ids` keep the ≤50 shape; a selection allows up to `bulk_max`.
  - `ImapSession._organise` processes in blocks of **200**; it records finished ids durably enough that a break leaves finished blocks done and recounts only the interrupted block against the source (extend the existing `_organise`/`_look_again`). Junk as source or target caps the op at **100** (`InvalidInput("too_many_for_junk")`).
  - `results.Changes` gains `rest: str | None` (a new selection of the not-yet-done remainder) and `undo: str | None` (a new selection naming exactly the changed messages, stored 24 h). The hourly 5,000 quota and the one-at-a-time lock come from `Selections.reserve` (Task 1).
- Consumes: `Selections` (store, reserve/release), `Selection`, the cut-off "uncertain" answer pattern in `organise._change` (L26-40).

- [ ] **Step 1: Failing tests** — (a) a selection move of 812 reports count 812, writes an `undo`; (b) wrong `expected` or wrong `folder` ⇒ nothing changes, `selection_stale`; (c) >100 into Junk ⇒ `too_many_for_junk`; (d) a simulated break after one 200-block leaves that block done and the rest in `rest` (mirror `test_change_goes_on_after_the_client_left`/`test_stopped_during_a_change`); (e) `set_flags(read=True)` over a selection, then `undo` re-marks exactly those unread again.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the config knob, the two-cap `MessageRefs`, the argument changes, the block-of-200 resume, and `rest`/`undo` (each a stored `Selection`). Reserve the hourly quota through `Selections.reserve`; release on completion.
- [ ] **Step 4: Quota test** — crossing 5,000/hour raises `too_many_this_hour`; a second concurrent selection-call for the mailbox is `busy`.
- [ ] **Step 5: Run full file** — `uv run python -m pytest tests/unit/test_tools_organise.py tests/unit/test_mail_imap.py tests/unit/test_config.py -v`.
- [ ] **Step 6: Commit** — `git commit -am "feat: bulk move, trash and flag over a selection with rest and undo"`

---

### Task 5: Labels (IMAP keywords)

**Files:**
- Modify: `src/mailcow_mcp/mail/imap.py` (keyword get/set beside `set_flags` L1546; expose folder-permitted keywords from `_examine` L773), `src/mailcow_mcp/tools/read.py` (`list_labels`, READ), `src/mailcow_mcp/tools/organise.py` (`set_labels`, ORGANISE), `src/mailcow_mcp/tools/results.py` (`Summary.labels`, `Labels` result)
- Test: `tests/unit/test_mail_imap.py`, `tests/unit/test_tools_read.py`, `tests/unit/test_tools_organise.py`

**Interfaces:**
- Produces:
  - `STANDARD_LABELS = ("important", "work", "personal", "to do", "later")` mapped to the keyword tokens SOGo/Thunderbird use (research the exact tokens — SOGo stores e.g. `$label1`…; confirm against a real SOGo in Task 10 and encode the mapping here). Reading/searching surfaces labels; `Summary.labels: list[str]`.
  - `ImapSession.labels(self, folder) -> tuple[str, ...]` (the folder's permitted keywords from PERMANENTFLAGS, minus system flags); `ImapSession.set_labels(self, ids, *, add, remove)` reusing `_organise`/`_look_again`, refusing any keyword that is neither standard nor already on the folder (`label_unknown`).
  - `list_labels(call, OneFolder) -> Answer` → `results.Labels{standard, present}`; `set_labels(call, SetLabels) -> Answer` where `SetLabels{ids|selection…, add: list[str], remove: list[str]}`. A renamed/opaque keyword the add-on cannot name is reported in `notes`.
- Consumes: `_summary` (L941, already lowercases all FLAGS), `_examine`/`self._opened`.

- [ ] **Step 1: Failing tests** — set a standard label and read it back on the `Summary`; adding a non-standard, not-present keyword is refused `label_unknown`; `list_labels` returns the five standard plus any the folder already has; search by label finds them.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**; surface `labels` on `Summary` in `_summary`.
- [ ] **Step 4: 26-keyword guard test** — a folder already at the keyword limit refuses a new standard label with a clear note (spec §3, 26 max).
- [ ] **Step 5: Run** the three files.
- [ ] **Step 6: Commit** — `git commit -am "feat: read and set the standard labels as IMAP keywords"`

---

### Task 6: Move into a shared folder with the shared right

**Files:**
- Modify: `src/mailcow_mcp/mail/imap.py` (a shared-target move path guarded by `allow_shared`; who-can-read check via namespace/ACL), `src/mailcow_mcp/tools/organise.py` (`move_messages` threads `call.grant.shared`; ids-only ≤50 for a shared target), `src/mailcow_mcp/tools/results.py` (the answer names the folder + warning)
- Test: `tests/unit/test_tools_organise.py`, `tests/unit/test_mail_imap.py`

**Interfaces:**
- Consumes: `Grant.shared` and the `_check_own`/`_check_sources` relaxation **already added on the critical-rights branch** (Part-1 Task 5). This task adds the *shared-target* specifics the mail-org spec §4.2 requires on top of that relaxation.
- Produces: with `grant.shared`, `move_messages` accepts a shared target, **ids only (never a selection), at most 50**. The add-on checks the user has insert+read rights on the target (via `namespace()`/`MYRIGHTS`); if not, `folder_right_missing`. The result names the full folder and adds a note that others may now read the messages. Without `grant.shared`, behaviour is unchanged (refused). Creating/renaming/deleting shared folders stays impossible.

- [ ] **Step 1: Failing tests** — with `shared`, a ≤50-id move into `Shared/bob@…/…` succeeds and the result names the folder + warning; a selection into a shared target is refused (ids only); without the right it is refused; no insert/read right ⇒ `folder_right_missing`.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement**; use `MYRIGHTS` (imapclient) for the target-rights check.
- [ ] **Step 4: Regression** — own-folder moves and the >50/selection caps for own folders are unaffected.
- [ ] **Step 5: Run** the two files.
- [ ] **Step 6: Commit** — `git commit -am "feat: move into a shared folder with the shared right, ids only"`

---

### Task 7: Large folders — doubling-period search and longer conversations

**Files:**
- Modify: `src/mailcow_mcp/mail/imap.py` (`search()` L1005 + `_criteria` L647: doubling SINCE/BEFORE windows with a 25 s deadline; `thread()` window to 10,000/20 s), `src/mailcow_mcp/tools/read.py` (partial-result fields; corrected descriptions), `src/mailcow_mcp/tools/results.py` (`Messages.reached_back: date | None`; `total` optional)
- Test: `tests/unit/test_mail_imap.py`, `tests/unit/test_tools_read.py`

**Interfaces:**
- Produces:
  - `search()` for sender/recipient/subject/body searches first scans the last 30 days, then windows that double (60, 120, …) until the match fills the page, the folder start is reached, or **25 s** pass; it returns the messages found so far, `reached_back` (the oldest date searched) and a `next_cursor` to continue; `total` is set **only** when the whole folder was searched. `results.Messages.total` becomes `int | None` (output-field change — update callers/tests).
  - `thread()` steps outward in 1,000-message chunks up to **10,000** or **20 s**, setting `incomplete` when it stops early.
  - Tool descriptions corrected: full-text search matches sender/subject only by word beginnings (`voice` does not find "Invoice").
- Consumes: `_sort`/`_criteria`/`_position_after`, the deadline/room guards (`_DeadlineReader`, `COMMAND_TIMEOUT`).

- [ ] **Step 1: Failing tests** — a fake folder large enough that a full scan would exceed the deadline returns a partial page with `reached_back` set and `total is None`; a small folder returns everything with `total` set; a search with no match never returns an empty-but-final page prematurely (mirror `test_failed_search_is_never_an_empty_result`); `thread()` in a >10,000 folder is `incomplete`.
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the doubling windows (inject the clock as `test_mail_imap.py` does) and the optional `total`.
- [ ] **Step 4: Cursor-resume test** — following `next_cursor` continues older than `reached_back` without gaps or repeats.
- [ ] **Step 5: Run** the two files (watch for callers that assume `total` is always an int).
- [ ] **Step 6: Commit** — `git commit -am "feat: return partial search results from large folders with a cursor"`

---

### Task 8: Recognise main passwords by probing Sieve and POP3

**Files:**
- Modify: `src/mailcow_mcp/signin/method.py` (`verify` L91: `ask_sieve`/`ask_pop3` when filters not ticked; new `pop3_main_password` reason), `src/mailcow_mcp/signin/templates.py` (strings + the always-on note), `src/mailcow_mcp/signin/page.py` (`match reason` L207-224)
- Test: `tests/unit/test_signin_method.py`, `tests/unit/test_signin_templates.py`, `tests/unit/test_signin_page.py`

**Interfaces:**
- Consumes: the existing `pop3.login_refused` (pop3.py L69-90) and `AppPasswordMethod._ask_pop3` (method.py L176-191); `sieve.login_refused`.
- Produces: when **filters are not ticked**, `verify` asks **both** Sieve and POP3 (today `ask_pop3 = filters and need_app_password`; change so POP3 is also asked without filters). If POP3 accepts (a main password, or an app password that may use POP3), the sign-in is refused with a new reason **`pop3_main_password`** whose message tells the user to use an app password that does not allow POP3 (or to tick filters). The gap remains only if **both** Sieve and POP3 are off for the mailbox. Existing connections are unaffected (this is sign-in only). The sign-in page always carries a line that a main password cannot be recognised in every case.
- `Reason`/`FailureReason` (method.py L30-51) gains `pop3_main_password`; `page.py` maps it; `templates.py` gets EN+DE strings and the always-on note.

- [ ] **Step 1: Failing tests** — without filters, an app password that opens POP3 is refused `pop3_main_password`; a main password that opens Sieve is still `main_password`; when both Sieve and POP3 are off, a main password gets through (the documented residual gap); with filters ticked, behaviour is unchanged. (Extend the fakes in `test_signin_method.py`: `test_sieve_and_pop3`, `test_unclear_pop3_without_filters`.)
- [ ] **Step 2: Run, verify fail.**
- [ ] **Step 3: Implement** the probe-condition change + the new reason + strings + the always-on note.
- [ ] **Step 4: Ban test note** — add a unit assertion that the extra POP3 probe is a single attempt; the "does not count towards a ban" property is verified live in Task 10.
- [ ] **Step 5: Run** the three files.
- [ ] **Step 6: Commit** — `git commit -am "feat: probe POP3 as well as Sieve to catch a main password without filters"`

---

### Task 9: Documentation, changelog, logs

**Files:**
- Modify: `README.md` (selections and the bulk flow; labels; shared-folder moves with the right; the corrected full-text search note; the POP3 main-password refusal and how to fix it), `docs/logs.md` (any new events/fields: a bulk-change event with counts, never ids), `CHANGELOG.md` (the 0.6 section — append under the critical-rights entry; do not bump the version), `docs/roadmap.md` (move the mail-organisation items to done/0.6)
- Test: `tests/unit/test_docs.py`, `tests/integration/test_ci.py`

**Interfaces:** none. Do **not** touch the README contacts line ~683 (the critical-rights branch owns that fix). Keep the version unchanged.

- [ ] **Step 1** Write the README + logs + CHANGELOG + roadmap edits.
- [ ] **Step 2** `uv run python -m pytest tests/unit/test_docs.py tests/integration/test_ci.py -v`; fix link/consistency assertions.
- [ ] **Step 3: Commit** — `git commit -am "docs: bulk selections, labels, shared moves and the POP3 check"`

---

### Task 10: Real-mailcow integration tests (spec §9)

**Files:**
- Modify/Create: `tests/integration/test_organise.py` (new, `mark.mailcow`), `tests/integration/test_imap.py`, `tests/integration/test_folders.py`, `tests/integration/test_signin_pop3.py` (new)
- Harness: `tests/mailcow/stack.sh`, `MCPTEST_FORWARDING`, seeded mailboxes/app passwords; `sogo` marker + `books.share` for shared-folder/label checks

**Interfaces:** drives the real add-on against a live mailcow, following `test_imap.py`/`test_folders.py`/`test_signin_method.py` precedents and the helpers in `tests/integration/helpers.py` (`find`, `append`, `api`, `app_passwords`, `dovecot_log`).

- [ ] **Step 1 (bulk, §9):** seed 1,000 messages; `select_messages` then `move_messages`/`set_flags` of 200 and 1,000, with and without full-text search; 100 into Junk; deliver mail meanwhile and assert finished blocks are certain and nothing is repeated; assert `undo` restores exactly.
- [ ] **Step 2 (shared, §9):** with a SOGo/Dovecot-shared folder (`books.share` pattern or an IMAP ACL), assert who-can-read detection and that a ≤50-id move with `mail:shared` names the folder; without the right it is refused.
- [ ] **Step 3 (large search, §9):** build 20,000 and 100,000-message folders (or the largest the harness allows) and assert first page, a rare sender, and no-match all return within the deadline with a cursor and no empty-final result.
- [ ] **Step 4 (POP3 ban, §9):** assert the extra POP3 sign-in probe does not add a ban line (check `netfilter`/`dovecot` as `test_e2e`/`dovecot_log` do).
- [ ] **Step 5 (labels, §9):** set a standard label via the add-on, read it in a real SOGo (and confirm the keyword token mapping from Task 5); confirm a renamed label is reported as unseen.
- [ ] **Step 6: Commit** — `git commit -am "test: organise many mails against a real mailcow"`

---

## Notes for the executor

- **Build on the critical-rights branch.** `Grant.shared`, `MCP_ALLOW_SHARED`, and the imap shared-folder relaxation come from there; Task 6 assumes them. Branch off `feat/critical-rights` (or rebase onto `main` once it has merged).
- **Model selection:** Tasks 1, 2, 4, 7, 8 (store, IMAP engine, resume, doubling search, sign-in logic) are judgment work — standard/most-capable. Tasks 3, 5, 9 are mechanical-to-standard. Task 10 is standard (integration).
- **Ordering:** 1 → 2 → 3 → 4 (store, match, tool, bulk) is a hard chain. 5, 6, 7, 8 are independent of each other but 6 needs the critical-rights branch. 9–10 last.
- **Measure before building (spec §9):** Tasks 2/4/7/10 carry the measurements the spec demands up front — do not tune limits by guess; confirm against the test mailcow.
- **Release:** no version bump or publish here; the 0.6 bump + full `release.sh` + publish happen once, after all 0.6 sub-projects merge.
