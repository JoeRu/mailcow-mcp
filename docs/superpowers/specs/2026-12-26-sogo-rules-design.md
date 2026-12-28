# Critical rights, and taking over SOGo's filter rules: design

- **Date:** 2026-12-26
- **Status:** approved 2026-12-26
- **Planned for:** the large release after the gate (0.4.0), see the [roadmap](../../roadmap.md)
- **Extends:** [filter rules (Sieve)](2026-12-25-sieve-filters-design.md). What it says applies here, too, unless stated otherwise

**Read** means found in the source of SOGo 5.12.14 or mailcow, but not tried. **Tried** names the way.

## 1. Purpose

Only one filter script of a mailbox can be active. SOGo, the webmail, writes its own with the name `sogo` and shows nothing else. If the AI activates a script, all rules from the webmail stop: sorting, forwarding and the automatic reply. Today the user cannot take them along, because the add-on refuses `redirect`.

**Decided by the user on 2026-12-26**

- If Sieve is allowed for the AI, its script comes before SOGo's
- The user is told so, ideally at the first use, and decides
- Existing rules of SOGo are migrated, so that the user keeps control over them
- The user is pointed to programs for using and checking Sieve
- Critical rights, first of all `redirect`, are off by default. The user can switch each on when authorising an application

**Success criteria**

1. No rule from the webmail stops without the AI application having been told, and having had to state a choice.
2. After the take-over, forwardings and automatic replies work as before.
3. Without the right for it, the AI cannot create a forwarding, nor change the address or the condition of one.
4. For mailboxes without rules in SOGo, nothing changes.

## 2. Why not in SOGo's own script

- SOGo keeps its rules in its database and writes the script from them, anew each time that the user saves any setting (read). Rules that somebody else writes into it are not visible in the webmail, and are lost with the next save.
- An app password opens only calendar, contacts and ActiveSync in SOGo, not the settings (read in `sogo-auth.php`). So the add-on cannot enter rules there.

**Considered: `include :personal :optional "sogo"`.** SOGo's script then runs first, and changes in the webmail keep working. Tried with `sieve-test` in the test mailcow. Not chosen, because the rules would stay in two places. It remains the way out if the take-over proves too fragile.

## 3. What the user sees

**On the sign-in page,** at "Manage filters": "Filters made by the application come before those of the webmail. Yours can be taken over." This is the only hint that the AI cannot leave out.

**When a script of the AI is to become active while `sogo` is active,** `activate_sieve_script` changes nothing at first. It answers with `decision_needed`:

- what stops: the number of SOGo's rules that the new script does not have, and whether there are forwardings or an automatic reply among them
- the choices: take over, switch off, or leave all as it is
- that the application must ask the user
- that changes in the webmail have no effect afterwards, and where to see and edit the script (section 7)

The second call has `sogo_rules`:

| Value | Meaning |
|---|---|
| `taken_over` | Accepted only if every rule of SOGo is in the new script |
| `switch_off` | The missing rules stop. The result names their number again |

As soon as the AI's script is active, the question does not come again. **The add-on cannot prove that the application really asked.** It can only demand the statement. Many applications also show each such call to the user.

**Later changes in the webmail:** SOGo stores them in its inactive script. `list_sieve_scripts` compares, and says how many of SOGo's rules the active script does not have. So the AI can offer to take them over. If the user presses SOGo's own button to take over, SOGo's script is active again and the AI's is off.

## 4. The take-over

A new tool, `take_over_sogo_rules`, with the name of the new script. It needs `mail:filters`.

- It copies the text of `sogo` unchanged into a new script and **does not activate it.** An existing name is refused.
- The AI then adds its rules with `put_sieve_script`, as today.
- `sogo` itself is never changed. So the way back is to activate it.
- Rules that are switched off in SOGo are not in its script (read), so they are not taken over. The answer says so.

**What cannot be taken over:** everything that uses `variables`. That is SOGo's notification to another address, and an automatic reply with `${subject}` in its subject (read). With variables, the server would replace parts of a text after our check. The tool then creates nothing. It names these parts, and the user can switch them off in the webmail or stay with SOGo. The same applies to a script that our parser cannot read.

## 5. The rule for forbidden commands

This section applies as long as the user has not ticked the right for the command (section 6).

Today, a script with a forbidden command is refused as a whole. In future, a **rule** with such a command is accepted **if exactly the same rule is in SOGo's script or in the script that is active now.** A rule is one `if` with all its `elsif` and `else`, or an unbroken series of commands outside of any `if`.

- **Exactly the same** means: the same words, texts and order. Only spaces, line ends and comments may differ. A different address, condition or a missing `keep` makes it another rule, and it is refused.
- **So the AI can never add a forwarding.** It cannot write SOGo's script, and into the active one it gets only what was there before.
- It can move such a rule, leave it out, or put others before it. Then a forwarding can stop, but none can begin.
- It applies to `redirect`, `discard`, `reject`, `fileinto :create`, an automatic reply without Send, folders that do not exist, and rules above the limit for terms in headers. **Never to `variables`, `encoded-character`, `include`** and other extensions that change the meaning of the rest.
- Each check reads both scripts anew. Nothing is stored in the add-on.

**A consequence:** a script that the user wrote with another program can now be changed by the AI while it is active, as long as the forbidden rules stay as they are. Until now it was refused.

**What remains possible:** the AI can bring back a forwarding that is in SOGo's script but not in the active one. It can do so today, by activating `sogo`. The result names each forwarding that begins or stops.

## 6. Critical rights

Each has a box of its own on the sign-in page, below the right that it belongs to. **None is ticked by default,** and each names its risk in one sentence. Existing connections never get one by an update.

| Scope | Box | Needs | What it allows |
|---|---|---|---|
| `mail:filters:forward` | Filters may forward mail to others | Manage filters | `redirect`, with and without `:copy` |
| `mail:filters:delete` | Filters may delete or reject mail | Manage filters | `discard`, `reject`, `ereject` |
| `mail:shared` | Move mail into shared folders | Organise | The present tools for moving, also into folders that other people can read |

**For administrators:** `MCP_ALLOW_FILTER_FORWARD`, `MCP_ALLOW_FILTER_DELETE` and `MCP_ALLOW_SHARED_FOLDERS`, all `true` by default. That only shows the box. With `false` it is missing, and existing connections lose the right.

**The risk of a forwarding is the largest.** A hostile mail can try to make the AI create one. It then sends future mail to a stranger, without the AI, and goes on after the app password was deleted. The box says so.

**Decided by the user on 2026-12-28: the allowed targets are set when the box is ticked.** Below the box, the user writes out the address or addresses a forwarding may go to. A `redirect` is accepted only to a listed address, written out literally. So a hostile mail can no longer send mail to an address the user did not approve: an attack would need the app password as well, and with the app password the attacker can set a forwarding in mailcow or SOGo directly, where the add-on cannot help anyway.

If the box is ticked, this remains:

- At least one target is required; a ticked box with no valid address has no effect, and the right is not granted. At most 10 forwardings in a script, each to a listed address.
- The listed targets belong to the connection, like the other rights. They are **never written to the log** and are set only on the sign-in page. A new target needs a new sign-in.
- Taking over an existing forwarding from SOGo does not need the right or a listed target: the identical-rule exception (section 5) accepts it because it is already in SOGo's own script, which only the user can write.
- The result of `put` and `activate` names each address that is new, and says if no copy stays in the mailbox. The tools are marked as destructive, so that applications ask first.
- The log has an event for each change that adds a forwarding, with the number, not the address.

**Not offered as a right,** because our check of a script would lose its meaning, or programs would run on the server: `variables`, `encoded-character`, `include`, `pipe`, `execute`, `addheader`, `deleteheader`. `notify` needs variables in SOGo's form and stays refused, too. Deleting mail for good with the mail tools stays impossible.

## 7. Programs for Sieve

README and the hint say how a user sees and edits the script without the AI:

- **See:** mailcow's page for users, "Show active user sieve filter"
- **Edit:** a mail program or editor with ManageSieve: server `MAILCOW_HOSTNAME`, port 4190, STARTTLS, with an app password that allows Sieve
- **Check:** `check_sieve_script` for the syntax. A test mail for the effect

The README names only programs that were tried with the test mailcow. Candidates are the project `thsmi/sieve` (add-on for Thunderbird, and an application of its own) and Roundcube's plugin `managesieve`. Whether they are still maintained is not checked yet.

## 8. Tests

- Unit tests: each kind of rule that SOGo writes, taken from its source; one changed character in address, condition or order; a missing `keep`; a series of commands made longer or shorter; comments and spaces; `variables` in every place; random changes of a taken-over rule
- All combinations of boxes, with and without the administrator's switches; old connections after the update
- In the test mailcow with a real SOGo: rules, forwarding and automatic reply made in the webmail, taken over, and tried with mail before and after; a later change in the webmail; SOGo's button; the way back
- End to end: a hostile mail that asks for a new forwarding, for another address in an existing one, and for the choice `switch_off`, with and without the critical rights

## 9. Risks

| Risk | Answer |
|---|---|
| The application states a choice without asking | The hint on the sign-in page, the marking as destructive, and the way back by activating `sogo` |
| The AI makes a mistake when it writes a long script anew | Rules with forbidden commands must be identical. For the others, the old text is returned, as today |
| SOGo writes its script differently in a later version | It is compared as text, not by a template. If the parser cannot read it, nothing is taken over |
| Rules in two places confuse the user | The hint, and the comparison in `list_sieve_scripts` |
| The user ticks everything without reading | Off by default, one sentence of risk for each, and the administrator can take a box away |

## 10. Decided in the review

| | Question | Decided |
|---|---|---|
| 1 | Are the three critical rights in section 6 the right ones? | Yes |
| 2 | May the AI leave out a taken-over forwarding without the right to forward? | Yes, and the result names it |
| 3 | May the AI forward to any address once the right is ticked? | No (added 2026-12-28). Only to the addresses the user listed when ticking the box. A ticked box with no address has no effect |
