# Roadmap

Plans, not promises. There are no dates.

## Next

1. **0.4.0:** the gate, a second container between the add-on and mailcow ([design](superpowers/specs/2026-12-26-gate-design.md)). Done.
2. **0.5.0, one large release:** what is listed under "Version 2" below, critical rights that the user can switch on ([design](superpowers/specs/2026-12-26-sogo-rules-design.md)), contacts, read only ([design](superpowers/specs/2026-12-26-contacts-design.md)), and the calendar, reading and writing ([draft](superpowers/specs/2026-12-26-calendar-design.md)). For the mail features there is a [draft](superpowers/specs/2026-12-26-mail-organisation-design.md), too. Contacts, read only, are built, but not released yet.

## Later

- Adding contacts, with a permission and a design of its own. An address in an existing contact should never be replaced: a hostile mail could redirect all later mail to somebody else.
- Contacts with `NGINX_USE_PROXY_PROTOCOL=y`

## Version 2: organising mail (high priority)

- Moving mail into shared folders, as a right that is off by default. Version 0.1 refuses it, because a hostile mail could make the AI give messages to another person. The same right is to allow moving mail out of shared folders, which 0.4.0 refuses, because it would be gone for everybody who uses the folder.
- Moving and marking many messages at once, not only 50 per call
- Labels
- Filters together with those of the webmail (SOGo). Only one script can be active, and SOGo shows only its own rules. Wanted: ideally one place with all rules, which the user can edit in the webmail. There is a [design](superpowers/specs/2026-12-26-sogo-rules-design.md): the AI's script comes first and takes over SOGo's rules, after the user has decided. What is known:
  - SOGo keeps its rules in its database and only writes the script `sogo` from them (read in the source of 5.12.14). So rules that somebody else writes into this script do not appear in the webmail, and are lost when the user next saves any setting there.
  - An app password opens only SOGo's calendar and contacts, not its settings (read in mailcow's `sogo-auth.php`). So the add-on cannot enter rules in SOGo.
  - A script of the AI can start with `include :personal :optional "sogo";`. Then SOGo's rules, with forwardings, run first and stay editable in the webmail, and the add-on still refuses `redirect` in its own text. Tried with `sieve-test`, not yet with real mail and a real SOGo. The webmail does not show the rules of the AI.
  - If SOGo can express a rule, the AI can describe it for the user to enter there.
- Recognising main passwords also if Sieve or POP3 is disabled for a mailbox
- Faster search and conversations in large folders

## A network of its own

Settled with 0.4.0: [the gate](../README.md#architecture), a second container, is the add-on's only way out ([design](superpowers/specs/2026-12-26-gate-design.md)). Known rest: whoever takes over the add-on can fill the gate's log with invented hosts, until old lines are gone. Installations [without the gate](../README.md#switching-to-the-gate) are as open as before. The add-on's pages get a fixed content policy later (0.5.0).

## Not planned

- Sign-in with the mailcow account instead of an app password
- Mails of more than 50 MB. Share large files in another way.
- Limits of its own for sign-ins and requests. That is the job of netfilter, CrowdSec or a web application firewall.
