# Changelog

## 0.1.0 - not released yet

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
