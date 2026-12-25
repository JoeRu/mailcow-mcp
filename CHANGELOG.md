# Changelog

## 0.3.0 - not released yet

- **Mail filters:** eight new tools list, read, check, store, activate, rename and delete the filters (Sieve) of a
  mailbox, and say what the server supports
- **They need a new permission, "Manage filters", which is not ticked by default.** Existing connections do not get
  it. To use it, create an app password with IMAP and Sieve, plus SMTP for sending, but without POP3. Then
  disconnect, connect again and tick the box
- **`MCP_ALLOW_FILTERS=false` switches filters off for the whole server. If you have installed the add-on before
  0.3.0, it has no effect until you add a line** under `environment:` of the service in
  `docker-compose.override.yml`: `MCP_ALLOW_FILTERS: ${MCP_ALLOW_FILTERS:-true}`. The line `started` in the log
  then shows `"allow_filters":false`. See "New settings" in the README
- **Filters keep working after the access has ended.** So the add-on refuses every script that forwards, rejects or
  deletes mail, and everything else that it does not know. Automatic replies need "Send" and `:days`.
  Regular expressions and searches in the text of mails are limited, because both can overload Dovecot
- A filter that moves mail with `fileinto` keeps mailcow from putting that mail into Junk, even if it is spam. The
  tools tell the AI to ask for `X-Spam-Flag` first
- **Only one script is active at a time. If the AI activates another one, everything that was set up in the webmail
  (SOGo) stops: filters, forwarding and the vacation message.** The script of the webmail can be read and
  activated again, but not changed. This was read in SOGo's source and not yet tried with a real SOGo
- With "Manage filters", main passwords are recognised with POP3 instead of Sieve. If POP3 is disabled for a mailbox,
  its main password is accepted
- The sign-in page explains more precisely what is wrong with an app password
- `list_folders` reports the inbox always as subscribed, as mail programs show it
- The README has a complete guide for updates
- New outcomes in the log: `filter_refused`, `script_exists`, `sieve_not_allowed`. New reasons of `signin_failed`:
  `sieve_not_allowed`, `sieve_not_ticked`. New fields: `filters`, `allow_filters`
- Still an early version, not production ready

## 0.2.0 - 2026-12-25

- **Folders:** five new tools create, rename, delete, subscribe to and unsubscribe from folders of the user's own.
  Deleting moves the folder to the trash with everything in it, so nothing is lost. Special and shared folders
  are refused. `list_folders` also says which folders are subscribed
- **The new tools belong to "Organise".** Connections that have this permission get them with the update,
  without a new sign-in. To prevent that, disconnect first, or set `MCP_MAX_PERMISSION=read`.
  *Corrected after the release:* the permission takes effect at once, but AI applications can keep the list
  of tools that they loaded before. First try to refresh the list in the application, or disconnect and connect
  again. If that does not help, delete the connector there and create it again: ChatGPT loaded the new tools only
  then. claude.ai loaded them over the existing connection, perhaps after its user had refreshed the list
- The button on the sign-in page names what is allowed, for example "Allow: read and organise"
- Still an early version, not production ready
- The guide for the pilot explains what caused questions in the first one
- New outcome in the log: `folder_exists`

## 0.1.0 - 2026-12-25

First version, for tests. Not production ready.

- An add-on for mailcow: one container, no change to files that mailcow tracks
- Sign-in with mailbox address and app password. Users choose Read, Organise or Send
- Ten tools: list folders, search and read mail, conversations, attachments, flags, move, trash, drafts,
  and send, reply and forward
- MCP 2026-07-28 and 2025-11-25. Clients identify themselves with a metadata document or register
  themselves
- Password guessing can be banned by mailcow's netfilter; optional files for CrowdSec
- A log with one JSON line for each event, without mail content or passwords
- Images for amd64 and arm64

Known limits are in the [README](https://github.com/JoeRu/mailcow-mcp#good-to-know).
