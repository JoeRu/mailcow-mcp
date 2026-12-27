# Roadmap

Plans, not promises. There are no dates.

## Version 2: organising mail (high priority)

- Moving mail into shared folders, if the user has agreed to that folder explicitly. Version 0.1 refuses it, because a hostile mail could make the AI give messages to another person. The same right is to allow moving mail out of shared folders, which 0.4.0 refuses, because it would be gone for everybody who uses the folder.
- Moving and marking many messages at once, not only 50 per call
- Labels
- Filters together with a forwarding that exists already. Only one script can be active, and scripts with `redirect` are refused. So somebody who forwards mail in the webmail has to choose between that and filters made by the AI. Two ideas, nothing is decided:
  - Allow `redirect` only to addresses that the user has approved where the AI cannot change anything. The addresses in SOGo's own script could count as approved, because the add-on never writes that script.
  - Take over the rules of SOGo's script unchanged, and let the AI only add rules to them.
- Recognising main passwords also if Sieve or POP3 is disabled for a mailbox
- Faster search and conversations in large folders

## A network of its own

Settled with 0.4.0: [the gate](../README.md#architecture), a second container, is the add-on's only way out ([design](superpowers/specs/2026-12-26-gate-design.md)). Known rest: whoever takes over the add-on can fill the gate's log with invented hosts, until old lines are gone. Installations [without the gate](../README.md#switching-to-the-gate) are as open as before. The add-on's pages get a fixed content policy later (0.5.0).

## Later

- Sign-in with the mailcow account instead of an app password
- Calendar
- Contacts

## Not planned

- Mails of more than 50 MB. Share large files in another way.
- Limits of its own for sign-ins and requests. That is the job of netfilter, CrowdSec or a web application firewall.
