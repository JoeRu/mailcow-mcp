# Roadmap

Plans, not promises. There are no dates.

## Version 2: organising mail (high priority)

- Moving mail into shared folders, if the user has agreed to that folder explicitly. Version 0.1 refuses it, because a hostile mail could make the AI give messages to another person.
- Moving and marking many messages at once, not only 50 per call
- Labels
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
