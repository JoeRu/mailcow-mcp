# Roadmap

Plans, not promises. There are no dates.

## Version 2: organising mail (high priority)

- Moving mail into shared folders, if the user has agreed to that folder explicitly. Version 0.1 refuses it, because a hostile mail could make the AI give messages to another person.
- Moving and marking many messages at once, not only 50 per call
- Labels
- Filters together with those of the webmail (SOGo). Only one script can be active, and SOGo shows only its own rules. Wanted: ideally one place with all rules, which the user can edit in the webmail. There is a [draft](superpowers/specs/2026-12-26-sogo-rules-design.md): the AI's script comes first and takes over SOGo's rules, after the user has decided. What is known:
  - SOGo keeps its rules in its database and only writes the script `sogo` from them (read in the source of 5.12.14). So rules that somebody else writes into this script do not appear in the webmail, and are lost when the user next saves any setting there.
  - An app password opens only SOGo's calendar and contacts, not its settings (read in mailcow's `sogo-auth.php`). So the add-on cannot enter rules in SOGo.
  - A script of the AI can start with `include :personal :optional "sogo";`. Then SOGo's rules, with forwardings, run first and stay editable in the webmail, and the add-on still refuses `redirect` in its own text. Tried with `sieve-test`, not yet with real mail and a real SOGo. The webmail does not show the rules of the AI.
  - If SOGo can express a rule, the AI can describe it for the user to enter there.
- A limit for filters that look for many long terms in many headers at once
- Recognising main passwords also if Sieve or POP3 is disabled for a mailbox
- Faster search and conversations in large folders

## Open question: a network of its own

The container is in mailcow's network. Whoever takes it over also reaches services there that ask for no password: dockerapi, PHP-FPM and Postfix, and probably SOGo, which believes a header that names the user (read in mailcow's settings, not tried). A separate network with only nginx, Dovecot and Postfix would limit the damage. But containers of mailcow would have to join it, and Postfix must not trust it. Nothing is decided. Until then, [the logs](logs.md) can show a break-in, but not rule one out.

## Later

- Sign-in with the mailcow account instead of an app password
- Calendar
- Contacts

## Not planned

- Mails of more than 50 MB. Share large files in another way.
- Limits of its own for sign-ins and requests. That is the job of netfilter, CrowdSec or a web application firewall.
