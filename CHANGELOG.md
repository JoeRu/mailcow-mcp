# Changelog

## 0.2.0 - 2026-12-25

- **Folders:** five new tools create, rename, delete, subscribe to and unsubscribe from folders of the user's own.
  Deleting moves the folder to the trash with everything in it, so nothing is lost. Special and shared folders
  are refused. `list_folders` also says which folders are subscribed
- **The new tools belong to "Organise".** Connections that have this permission get them with the update,
  without a new sign-in. To prevent that, disconnect first, or set `MCP_MAX_PERMISSION=read`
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
