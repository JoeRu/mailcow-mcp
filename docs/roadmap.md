# Roadmap

Plans, not promises. There are no dates.

## Next

1. **0.4.0:** the gate, a second container between the add-on and mailcow ([design](superpowers/specs/2026-12-26-gate-design.md)). Done.
2. **0.5.0:** contacts, read only ([design](superpowers/specs/2026-12-26-contacts-design.md)). Done.
3. **0.6.0:** critical rights that the user can switch on, among them moving into and out of shared folders, and taking over the filters of the webmail (SOGo) ([design](superpowers/specs/2026-12-26-sogo-rules-design.md)). Built, not released yet. Writing contacts in the user's own address books, with boxes of its own for existing e-mail addresses and deleting ([design](superpowers/specs/2026-12-29-contacts-write-design.md)). Also built. Organising many mails, listed under "Version 2" below ([design](superpowers/specs/2026-12-26-mail-organisation-design.md)). Also built. The calendar, reading and writing ([design](superpowers/specs/2026-12-26-calendar-design.md)). Also built, but not yet tried through the real gate. Inviting people to appointments is not built, and may come after 0.6.0.

## Later

- Inviting people to appointments, as a critical right, if tests show that it can be kept safe: SOGo sends mail to participants by itself
- Contacts and calendars with `NGINX_USE_PROXY_PROTOCOL=y`
- Harden the TLS connection and worker-thread boundary: when the server drops a
  connection and a write to it fails, the OpenSSL error state is thread-local, so
  the next read on another, already-open pooled connection handled by the same
  reused worker thread can fail once with that error. It self-heals on a retry
  (a fresh connection is unaffected) and never loses or duplicates mail, but a
  dropped connection should not make an unrelated request fail at all

## Version 2: organising mail

Done for 0.6.0 (not released yet):

- Moving and marking many messages at once, up to 1,000 through a [selection](../README.md#many-messages-at-once), with a way back
- [Labels](../README.md#labels): the standard ones and those that a folder has already
- Recognising more main passwords, by trying POP3 as well as Sieve. A main password still gets in if both are disabled for the mailbox, and with **Manage filters** if POP3 is disabled
- Large folders: a slow search returns what it has found, and conversations are searched among more messages
- Moving mail into and out of shared folders, as a right that is off by default
- Filters together with those of the webmail (SOGo): the AI's script takes over SOGo's rules, after the user has decided ([README](../README.md#taking-over-your-webmail-filters)). The webmail does not show the rules of the AI

## A network of its own

Settled with 0.4.0: [the gate](../README.md#architecture), a second container, is the add-on's only way out ([design](superpowers/specs/2026-12-26-gate-design.md)). Known rest: whoever takes over the add-on can fill the gate's log with invented hosts, until old lines are gone. Installations [without the gate](../README.md#switching-to-the-gate) are as open as before. The add-on's pages get a fixed content policy later (0.5.0).

## Not planned

- Sign-in with the mailcow account instead of an app password
- Mails of more than 50 MB. Share large files in another way.
- Limits of its own for sign-ins and requests. That is the job of netfilter, CrowdSec or a web application firewall.
