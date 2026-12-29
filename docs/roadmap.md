# Roadmap

Plans, not promises. There are no dates.

## Next

1. **0.4.0:** the gate, a second container between the add-on and mailcow ([design](superpowers/specs/2026-12-26-gate-design.md)). Done.
2. **0.5.0:** contacts, read only ([design](superpowers/specs/2026-12-26-contacts-design.md)). Done.
3. **0.6.0:** critical rights that the user can switch on, among them moving into and out of shared folders, and taking over the filters of the webmail (SOGo) ([design](superpowers/specs/2026-12-26-sogo-rules-design.md)). Built, not released yet. Writing contacts in the user's own address books, with boxes of its own for existing e-mail addresses and deleting ([design](superpowers/specs/2026-12-29-contacts-write-design.md)). Done, built, not released yet. Also planned: what is listed under "Version 2" below ([draft](superpowers/specs/2026-12-26-mail-organisation-design.md)), and the calendar, reading and writing ([draft](superpowers/specs/2026-12-26-calendar-design.md)).

## Later

- Contacts with `NGINX_USE_PROXY_PROTOCOL=y`

## Version 2: organising mail (high priority)

- Moving and marking many messages at once, not only 50 per call
- Labels
- Recognising main passwords also if Sieve or POP3 is disabled for a mailbox
- Faster search and conversations in large folders

Done for 0.6.0:

- Moving mail into and out of shared folders, as a right that is off by default
- Filters together with those of the webmail (SOGo): the AI's script takes over SOGo's rules, after the user has decided ([README](../README.md#taking-over-your-webmail-filters)). The webmail does not show the rules of the AI

## A network of its own

Settled with 0.4.0: [the gate](../README.md#architecture), a second container, is the add-on's only way out ([design](superpowers/specs/2026-12-26-gate-design.md)). Known rest: whoever takes over the add-on can fill the gate's log with invented hosts, until old lines are gone. Installations [without the gate](../README.md#switching-to-the-gate) are as open as before. The add-on's pages get a fixed content policy later (0.5.0).

## Not planned

- Sign-in with the mailcow account instead of an app password
- Mails of more than 50 MB. Share large files in another way.
- Limits of its own for sign-ins and requests. That is the job of netfilter, CrowdSec or a web application firewall.
