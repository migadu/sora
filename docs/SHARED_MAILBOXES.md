# Sora Shared Mailboxes

A shared mailbox is a folder that several users of the same domain can open, for example a team
inbox. Sora implements sharing with a shared IMAP namespace (RFC 2342) and access control lists,
ACLs (RFC 4314): each shared folder lists who may do what with it. Sharing is supported and
**off by default**. This document covers how to turn it on, how shared folders are named and
created, the rights and the commands that manage them, the same-domain rule, and how sharing
affects flags, delivery, search and storage. It is for operators and for contributors.

## Contents

1. [How sharing works](#1-how-sharing-works)
2. [Turning sharing on](#2-turning-sharing-on)
3. [The shared namespace](#3-the-shared-namespace)
4. [Creating shared mailboxes](#4-creating-shared-mailboxes)
5. [Rights](#5-rights)
6. [Managing access](#6-managing-access)
7. [The same-domain rule and "anyone"](#7-the-same-domain-rule-and-anyone)
8. [What each command needs](#8-what-each-command-needs)
9. [Sharing and the rest of Sora](#9-sharing-and-the-rest-of-sora)
10. [Configuration reference](#10-configuration-reference)
11. [Code map](#11-code-map)

---

## 1. How sharing works

- Every shared mailbox has one **owner**, an account. Its messages are stored under that account.
- It lives in the **shared namespace**: its name starts with a prefix, `Shared/` by default, for
  example `Shared/Sales`. Every user who may see it sees it under that same name.
- Its **ACL** lists identifiers (a user's address, or `anyone`) and the rights each has, such as
  `lrs` (see, read, mark read).
- The owner always holds every right, whatever the ACL says.
- Users can be given rights only on mailboxes in the shared namespace, and only if they are in the
  owner's domain. Personal folders cannot be shared, and there is no "other users" namespace.

```mermaid
flowchart LR
    O[owner@example.com] -- owns, all rights --> M["Shared/Sales"]
    B[bob@example.com] -- "ACL: lrswi" --> M
    A["anyone (example.com)"] -- "ACL: lr" --> M
    X[eve@example.net] -. "refused: other domain" .-> M
```

---

## 2. Turning sharing on

```toml
[shared_mailboxes]
enabled = true
namespace_prefix = "Shared/"
```

Restart Sora after changing this section. A reload (`SIGHUP`) changes nothing; it logs
`Config reload: global settings changed but require restart to take effect` with the changed keys
in `fields` (for example `shared_mailboxes.enabled`).

With sharing on:

- `NAMESPACE` lists the prefix as the shared namespace.
- `CREATE` of a name under the prefix makes a shared mailbox (if allowed, see
  [section 4](#4-creating-shared-mailboxes)).
- The rules for the namespace root and for renames apply ([section 3](#3-the-shared-namespace)).

The IMAP `ACL` capability and the ACL commands are always there, whether or not sharing is on.
`MYRIGHTS` and `GETACL` also work on personal folders, where they report the owner with every right.

### Before you turn it on

The prefix is matched without regard to case. Folders users already have under it (`Shared`,
`shared/Old`, ...) fall inside the namespace without being shared. A personal folder named exactly
like the root (`Shared`) can no longer be selected, and personal folders under the prefix can be
renamed out of the namespace but not within it. Count them first (for the default prefix):

```sql
SELECT count(*), count(DISTINCT account_id) FROM mailboxes
 WHERE deleted_at IS NULL AND NOT COALESCE(is_shared, FALSE)
   AND (LOWER(name) = 'shared' OR LOWER(name) LIKE 'shared/%');
```

### Turning it off again

With `enabled = false` a node serves no mailbox to anyone but its owner. Every grant, to a user or
to `anyone`, counts for nothing there:

- `LIST`, `NOTIFY` and the User API omit other owners' shared mailboxes, and every command that
  names one (`SELECT`, `STATUS`, `APPEND`, `COPY`, `DELETE`, `MYRIGHTS`, ...) answers as for a
  mailbox that does not exist. Delivery and Sieve `fileinto` resolve names the same way.
- The owner keeps its shared mailboxes. They show as ordinary folders under the prefix, since
  `NAMESPACE` no longer lists it, and new folders under the prefix are personal folders.
- The mailboxes and their ACLs stay in the database. Turning sharing back on restores every grant
  as it was. `sora-admin acl` and the Admin API still list, grant and revoke them, so an operator
  can clean up before or after.

The setting is per node, but the mailboxes and grants are shared by every node, so **every node must
use the same setting**. Otherwise a user's folders change with the backend a connection lands on.
A node starting with sharing off logs a warning when another user or `anyone` holds a grant on a
shared mailbox:
`Shared mailboxes are granted to other users, but [shared_mailboxes] enabled = false: ...`.

---

## 3. The shared namespace

- The prefix is `namespace_prefix`, default `Shared/`. While sharing is on, Sora refuses to start
  with a prefix that is not a mailbox name followed by `/` (an empty one, `Shared` or `Shared//`),
  or with `INBOX/` in any letter case.
- A name is in the namespace when it starts with the prefix, or equals the prefix without its
  trailing `/` (the root, `Shared`). Case does not matter. A folder such as `SharedNotes` is an
  ordinary personal folder.
- **The root is a container.** `CREATE Shared` is refused with
  `NO [CANNOT] Cannot create the shared namespace root directly...`, `SELECT Shared` and
  `EXAMINE Shared` with `NO [CANNOT] The shared namespace root cannot be selected...`, and
  `STATUS Shared` with `NO [CANNOT] The shared namespace root cannot be queried with STATUS`.
  Whenever `LIST` shows the root, it marks it `\Noselect`.
- **The root holds no messages.** `APPEND`, `COPY` and `MOVE` to it are refused with
  `NO [CANNOT] The shared namespace root holds no messages...`, whether or not it exists. Sieve
  `fileinto` of the root (also through the default script's `user+shared@` filing) and an Admin API
  delivery naming it as the target mailbox keep the message in INBOX, and Sieve `mailboxexists`
  reports it as missing.
- **Whether a mailbox is shared is fixed when it is created.** `RENAME` cannot move a mailbox into
  or out of the namespace: `NO [CANNOT] Mailboxes cannot be moved into or out of the shared namespace`.
  The rule covers every folder a rename moves, the folders below the renamed one included, so a
  rename is refused when any of them would cross the boundary. The one exception is a personal
  folder that already sat under the prefix: it may be renamed out.
- `ESEARCH` and `NOTIFY` treat a folder as personal by its name: the folders in the shared
  namespace, and its root, are never part of the `PERSONAL` set, even those the user owns. An
  `ESEARCH` that names a shared folder as a source can still search it, with the `r` right.
- A shared mailbox's owner domain is the domain of the owner's primary address when the mailbox is
  created.
- Names are unique per owner, so a user can see a folder of their own and a shared folder with the
  same name. Their own folder wins, in `LIST` and in every command.

---

## 4. Creating shared mailboxes

### By an administrator

```sh
sora-admin mailbox create --config /etc/sora/config.toml \
  --email owner@example.com --mailbox "Shared/Sales"
```

The account given with `--email` becomes the owner. This works whatever `allow_user_create` says,
as long as sharing is enabled in the config file you pass. Missing parent folders are created too.
See [ADMIN_CLI.md](ADMIN_CLI.md).

### By users over IMAP

With `allow_user_create = true`, a user can `CREATE Shared/Projects` and becomes its owner.

With `allow_user_create = false` (the default), a user's `CREATE` (or a `RENAME` that would create
a folder) of a new top-level shared folder is refused with
`NO [NOPERM] Only administrators can create shared mailboxes`.

Either way, a user who holds the create right (`k`) on an existing shared folder may create
folders below it. The new folder belongs to the owner of that hierarchy, not to the user who
created it.

### Other paths

- `sora-admin import maildir` imports a folder under the prefix into a shared mailbox the account
  owns, as `mailbox create` makes one, when sharing is enabled in the config file you pass. The
  messages of a folder named like the namespace root are not imported. See
  [IMPORT_EXPORT.md](IMPORT_EXPORT.md).
- The User API does not create shared folders: `POST /user/mailboxes` with a name in the shared
  namespace, the root included, is refused with `403`.
- `sora-admin messages restore` and the Admin API restore recreate a deleted folder under the
  prefix as a shared mailbox of the account, as `mailbox create` makes one, when sharing is
  enabled. It gets owner-only rights, even under a shared parent: one entry, the owner's primary
  address with `default_rights`, as below for a folder with no shared parent. The ACL entries it
  had are not restored either. Grant other users access again with `sora-admin acl grant`.
- Sieve `fileinto :create` never creates a folder in the shared namespace.

### The initial ACL

- A new shared folder **under a shared parent** copies the parent's ACL entries at that moment.
  Later changes to the parent do not flow down. A folder recreated by a restore does not: the
  parent may grant users that the deleted folder no longer did, and the restore brings its
  messages back.
- A new shared folder **with no shared parent** gets one entry: the creator's primary address with
  `default_rights` (default `lrswipkxtea`). Because the creator is also the owner, and the owner
  always holds every right, this entry does not limit anyone. Grant rights to other users
  explicitly.

---

## 5. Rights

| Right | Name | Allows |
|---|---|---|
| `l` | lookup | Seeing the folder in `LIST`. |
| `r` | read | `SELECT`, `EXAMINE`, `STATUS`, `FETCH`, `SEARCH`, `GETMETADATA`; copying messages out. |
| `s` | seen | Setting and clearing `\Seen`, including the implicit `\Seen` a `FETCH` sets. |
| `w` | write | Setting and clearing every flag and keyword except `\Seen` and `\Deleted`; `SETMETADATA` of `/shared` entries. |
| `i` | insert | `APPEND`, `COPY` and `MOVE` into the folder; Sieve `fileinto` into it. |
| `p` | post | Stored and shown, but Sora does not use it: there is no address that delivers into a folder. |
| `k` | create | Creating folders below this one; also needed on the new parent when renaming into it. |
| `x` | delete | `DELETE` and `RENAME` of the folder. |
| `t` | delete messages | Setting and clearing `\Deleted`; with `e`, moving messages out. |
| `e` | expunge | `EXPUNGE`; with `t`, moving messages out. |
| `a` | administer | `GETACL`, `SETACL`, `DELETEACL`, `LISTRIGHTS`. |

- A user's effective rights are their own entry **plus** the `anyone` entry, if they are in the
  owner's domain. `MYRIGHTS` reports that union.
- Sora advertises `RIGHTS=kxte`.
- For older clients written for RFC 2086, `SETACL` accepts the obsolete rights `c` (meaning `k`
  and `x`) and `d` (meaning `t` and `e`), and answers to `GETACL`, `MYRIGHTS` and `LISTRIGHTS`
  include them where they apply.
- There are no negative rights. An identifier that starts with `-` is refused with `BAD`.

---

## 6. Managing access

### Over IMAP

Users manage access with the RFC 4314 commands. All of them except `MYRIGHTS` need the `a` right
on the folder (the owner has it).

```text
a1 SETACL "Shared/Sales" bob@example.com lrswi
a2 SETACL "Shared/Sales" bob@example.com +t
a3 GETACL "Shared/Sales"
a4 LISTRIGHTS "Shared/Sales" bob@example.com
a5 MYRIGHTS "Shared/Sales"
a6 DELETEACL "Shared/Sales" bob@example.com
```

- `SETACL` replaces the identifier's rights, or adds (`+`) or removes (`-`) the given ones.
- `DELETEACL` removes the entry. Removing an entry that is not there succeeds.
- The identifier may be any address of the user, an alias included. Sora stores the entry under
  the user's primary address, and `GETACL` lists it that way, so one user always has one entry.
- `GETACL` lists every entry and the owner, with every right.
- `LISTRIGHTS` for the owner reports every right as always granted. For anyone else who can be
  granted rights, it offers each right separately. It offers nothing for a user who cannot be
  granted rights (another domain, or `anyone` while it is disabled).
- A user with the `a` right can manage the ACL like the owner, including taking rights away from
  their own entry, `a` included. A user without `a` cannot change any entry, not even their own.

Answers that refuse a change:

| Situation | Answer |
|---|---|
| The folder is not in the shared namespace | `NO [CANNOT] Only mailboxes in the shared namespace can be shared` |
| The user is in another domain | `NO [CANNOT] Mailboxes can only be shared with users in the same domain` |
| The identifier is the owner | `NO [CANNOT] The mailbox owner always holds every right` |
| `anyone` while `allow_anyone_identifier = false` | `NO [CANNOT] Sharing with "anyone" is disabled on this server` |
| No such user in the owner's domain | `NO [NONEXISTENT] user '...' does not exist` |
| No such folder | `NO [NONEXISTENT] mailbox '...' does not exist` |
| The caller lacks `a` | `NO [NOPERM] You do not have permission to modify ACL for this mailbox` |
| An unknown right letter | `BAD [CLIENTBUG] The <x> right is not supported` |
| An uppercase right letter | `BAD [CLIENTBUG] Uppercase rights are not allowed` |
| An empty identifier, or one with control characters or a leading `-` | `BAD [CLIENTBUG] Invalid ACL identifier` |

Taking rights away always works, even from a user who could no longer be granted them (deleted, or
moved to another domain).

### With `sora-admin`

```sh
sora-admin acl grant --config /etc/sora/config.toml \
  --email owner@example.com --mailbox "Shared/Sales" --user bob@example.com --rights lrs
sora-admin acl list --config /etc/sora/config.toml \
  --email owner@example.com --mailbox "Shared/Sales"
sora-admin acl revoke --config /etc/sora/config.toml \
  --email owner@example.com --mailbox "Shared/Sales" --user bob@example.com
```

`--email` is the owner. `--identifier` and `--user` are the same flag; use `--identifier anyone`
for the domain-wide entry. `grant` replaces the user's rights. `revoke` fails when there is no
such entry. See [ADMIN_CLI.md](ADMIN_CLI.md).

### With the Admin API

| Request | Body or query | Effect |
|---|---|---|
| `POST /admin/mailboxes/acl/grant` | `{"owner": "...", "mailbox": "...", "identifier": "...", "rights": "..."}` | Replaces the identifier's rights. |
| `POST /admin/mailboxes/acl/revoke` | `{"owner": "...", "mailbox": "...", "identifier": "..."}` | Removes the entry. Succeeds when there is none. |
| `GET /admin/mailboxes/acl` | `?owner=...&mailbox=...` | `{"mailbox": "...", "owner": "...", "acls": [{"identifier": "...", "rights": "..."}]}` |

A refused change answers `400`; an owner, folder or user that does not exist answers `404`. Details
and authentication are in [ADMIN_API.md](ADMIN_API.md).

The admin tools follow the same rules as IMAP: shared namespace only, same domain, and the
`anyone` setting. They read that setting from the `[shared_mailboxes]` section of the config they
run with, whether or not that section has `enabled = true`.

---

## 7. The same-domain rule and "anyone"

Sharing never crosses domains:

- A user can be granted rights only if the domain of their **primary** address is the folder's
  owner domain. An alias in the owner's domain is not enough when the primary address is
  elsewhere.
- Sora checks the domain written in the identifier before it looks the address up, so a refusal
  never tells whether an address in another domain exists.

`anyone` is the RFC 4314 identifier for "every user". In Sora it means every user whose primary
address is in the owner's domain. Use it for folders the whole domain should see.

Granting rights to `anyone` needs `allow_anyone_identifier = true` (default `false`). With it off,
`SETACL ... anyone` is refused, the Admin API answers `400`, and `LISTRIGHTS` offers nothing for
`anyone`. Grants made while it was on keep working until you reduce or remove them, which is
always allowed.

---

## 8. What each command needs

| Command | Rights needed |
|---|---|
| `LIST` shows the folder | `l` |
| `SELECT`, `EXAMINE`, `STATUS` (also `LIST ... RETURN (STATUS)`) | `r` |
| `FETCH` that sets `\Seen` implicitly | `r`, and `s` for the flag to be set; without `s` the message stays unread |
| `STORE` | `s` for `\Seen`, `t` for `\Deleted`, `w` for every other flag. Flags the user may not change are left alone; the command fails only if none of the named flags may be changed. |
| `APPEND` into the folder | `i` |
| `COPY` into the folder | `i`. Flags the user could not set themselves are not copied. |
| `MOVE` | `i` on the destination, `t` and `e` on the source. Flags the user could not set in the destination themselves are not moved along. |
| `EXPUNGE` | `e` |
| `CREATE` below the folder | `k` on the nearest existing ancestor |
| `DELETE` | `x` |
| `RENAME` | `x` on the folder, `k` on the new parent |
| `GETMETADATA` | `r` |
| `SETMETADATA` | `w` for `/shared` entries, `l` for `/private` entries |
| `GETACL`, `SETACL`, `DELETEACL`, `LISTRIGHTS` | `a` |
| `MYRIGHTS` | none |

`SELECT` opens the folder read-only when the user holds none of `i`, `e`, `s`, `t` and `w`.
`PERMANENTFLAGS` lists only the flags the user may change. `EXAMINE` is always read-only and
answers `PERMANENTFLAGS ()`, whatever the rights.

A user with `l` but not `r` sees the folder in `LIST`. With `LIST ... RETURN (STATUS)` that
folder is marked `\Noselect` and gets no `STATUS` line (RFC 5819 section 2).

---

## 9. Sharing and the rest of Sora

### Flags are shared

Sora stores flags once per message, not once per user. When one user reads a message in a shared
folder, it is read for everyone; the same goes for `\Flagged`, `\Deleted` and keywords. The `s`,
`t` and `w` rights decide who may change them.

### Storage and statistics

A message in a shared folder belongs to the folder's owner. Its body is stored in S3 under the
owner's account, whoever appended, copied, moved or filed it there. It counts in the owner's
message counts, as shown by `sora-admin` and the Admin API. With `[quota]
enforce`, it is the owner's storage limit that a message put there must fit in
([CONFIGURATION.md](CONFIGURATION.md#820-account-quota-quota)).

A `COPY` or `MOVE` between folders of different owners (into a shared folder, out of one into
the user's own folders, or between the shared folders of two owners) hands each message to the
destination's owner. If any selected row is rekeyed, the command may carry at most 1,000
distinct source bodies, including legacy rows already owned by the destination; repeated
copies of one body count once. A larger one is refused with
`NO [LIMIT] COPY across accounts is limited to 1000 distinct message bodies`
(or `MOVE ...`) and copies or moves nothing; select fewer messages and repeat. The limit keeps one
command from filling PostgreSQL's lock table (see
[DATABASE.md](DATABASE.md#server-settings)). A `COPY` or `MOVE` between folders of the same owner
has no such limit.

When the owner's account is deleted and purged, the shared folders it owns are deleted with it,
messages included. Give shared folders an owner account that outlives any one person. Account
deletion is described in [STORAGE.md](STORAGE.md).

### Delivery and Sieve

A shared folder has no address of its own; LMTP always delivers to a user's account. A user's Sieve
script can file into a shared folder with `fileinto "Shared/Sales"` if the user has the `i` right.
Without it, the message goes to the user's own INBOX and Sora logs
`Sieve fileinto "<name>" is unavailable or has no insert right; keeping in INBOX`.
`fileinto :create` with an existing shared folder's name files into that folder, exactly as
without `:create` ([SIEVE.md](SIEVE.md#5-what-each-action-does)).

A message filed into another owner's folder is stored under the owner, so Sora also stages its
body for the owner's upload. If it cannot, the delivery fails with a temporary error and the MTA
retries it later; Sora never stores the message without a body to upload.

### Other interfaces

The User API applies the same rights as IMAP and answers `403` when they are missing, for example
when deleting a shared folder without `x` ([USER_API.md](USER_API.md)). `sora-admin mailbox delete`
of a shared folder named through a user other than the owner also needs that user's `x` right,
and it checks the right before `--purge` expunges anything ([ADMIN_CLI.md](ADMIN_CLI.md)).

### Search

Search in a shared folder works as in any folder for a user with `r`. Body search uses the owner's
full-text index, because the messages are the owner's. See [SEARCH.md](SEARCH.md).

### Spam training

Spam training follows the `\Junk` and `\Trash` special-use attributes, not folder names, so moves
into a shared folder such as `Shared/Junk` are not reported unless it carries `\Junk`
([RELAY.md](RELAY.md#7-spam-training)).

---

## 10. Configuration reference

### `[shared_mailboxes]`

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Turns sharing on. Off, a node serves every mailbox to its owner only ([Turning it off again](#turning-it-off-again)). Use the same value on every node. |
| `namespace_prefix` | string | `"Shared/"` | The prefix of the shared namespace: `Shared/` covers the root `Shared` and the names under `Shared/`. While sharing is on, it must be a mailbox name followed by `/`, and not `INBOX/` ([section 3](#3-the-shared-namespace)). |
| `allow_user_create` | bool | `false` | Lets users create top-level shared folders over IMAP. Off: only `sora-admin mailbox create` can. |
| `allow_anyone_identifier` | bool | `false` | Lets rights be granted to `anyone` (every user of the owner's domain). |
| `default_rights` | string | `"lrswipkxtea"` | Rights stored as the creator's entry on a new top-level shared folder. Has no practical effect, since the creator is the owner ([section 4](#4-creating-shared-mailboxes)). |

All keys are read at startup. Sora checks `namespace_prefix` at startup; it does not validate
`default_rights`.

```toml
[shared_mailboxes]
enabled = true
namespace_prefix = "Shared/"
allow_user_create = false
allow_anyone_identifier = false
```

---

## 11. Code map

| What | Where |
|---|---|
| `[shared_mailboxes]` and the namespace test (`InNamespace`) | [config/config.go](../config/config.go) |
| ACL storage, grant and revoke rules, the same-domain checks | [db/acl.go](../db/acl.go) |
| The `has_mailbox_right` SQL function | [db/migrations/000001_baseline.up.sql](../db/migrations/000001_baseline.up.sql) |
| Creating shared folders, ACL inheritance, `default_rights` | [db/mailbox.go](../db/mailbox.go) (`CreateMailbox`) |
| Which folders a user sees | [db/mailbox.go](../db/mailbox.go) (`GetMailboxes`, `GetMailboxByName`) |
| Serving other owners' mailboxes only with sharing on (`SetSharedMailboxAccess`) | [db/shared_access.go](../db/shared_access.go) |
| IMAP ACL commands | [server/imap/cmd_acl.go](../server/imap/cmd_acl.go) |
| Per-flag right checks | [server/imap/acl_flags.go](../server/imap/acl_flags.go) |
| `NAMESPACE`, `CREATE`, `RENAME`, `SELECT` rules | [server/imap/namespaces.go](../server/imap/namespaces.go), [server/imap/create.go](../server/imap/create.go), [server/imap/rename.go](../server/imap/rename.go), [server/imap/select.go](../server/imap/select.go) |
| The ACL service used by `sora-admin` and the Admin API | [server/aclservice/service.go](../server/aclservice/service.go) |
| `sora-admin acl` | [cmd/sora-admin/acl.go](../cmd/sora-admin/acl.go) |
| Admin API endpoints | [server/adminapi/acl.go](../server/adminapi/acl.go) |
| Delivery into shared folders | [server/lmtp/session.go](../server/lmtp/session.go) (`saveMessageToMailbox`), [server/delivery/delivery.go](../server/delivery/delivery.go) (`resolveOwnedTarget`) |
