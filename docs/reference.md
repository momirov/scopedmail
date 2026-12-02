# scopedmail reference

This is the full operator reference. It covers every config key, policy rule, command, and audit field. Start with the [README](../README.md) to install and set up scopedmail.

## How the boundary works

The agent never holds your mail credentials or an IMAP connection. It runs `scopedmail`, and scopedmail does the rest in this order:

1. Load and validate the config.
2. Open and lock the audit log. If that fails, the command stops before any connection.
3. Check the action against the policy. Most actions are checked against a mailbox. `send` is checked against every recipient. A denied action writes a `denied` record and exits with code 3. It never fetches credentials or connects.
4. For an action that changes mail or sends it, append a `started` record and sync it to disk. If that fails, the command stops before any connection.
5. Connect over TLS, authenticate, and run the action. Read actions select the mailbox read-only (`EXAMINE`) and fetch with `BODY.PEEK`, so reading does not mark mail as read.
6. Append the outcome record. The command prints its result only after that record is on disk.

`mailboxes` filters the server's folder list through the policy, so the agent does not learn the names of labels it cannot use.

## Configuration reference

scopedmail looks for the config in this order:

1. The `--config PATH` flag.
2. The `SCOPEDMAIL_CONFIG` environment variable.
3. `$XDG_CONFIG_HOME/scopedmail/config.toml`.
4. `~/.config/scopedmail/config.toml`.

When `--config` is given, scopedmail ignores `SCOPEDMAIL_CONFIG` and `XDG_CONFIG_HOME`. Each global flag (`--config`, `--account`) may appear once and may not be empty. A repeated or empty one is a usage error with exit code 2, so a wrapper or `sudoers` rule that pins `--config` cannot be overridden by a second one.

scopedmail refuses a config file or an audit log that the group or others can write, as `ssh` does. It also refuses unknown keys, so a misspelled key is an error and not a silent no-op.

```toml
default_account = "work"
audit_log = "~/.local/state/scopedmail/audit.jsonl"

[accounts.work]
host = "imap.gmail.com"
port = 993
username = "me@example.com"
auth = "password"
password_cmd = ["/usr/bin/security", "find-generic-password", "-s", "scopedmail", "-w"]
files_dir = "~/scopedmail-files"

[accounts.work.policy]
allow = ["Agent", "Receipts/*"]
deny = ["Receipts/Medical"]
actions = ["mailboxes", "search", "read", "attachment", "flag", "send"]
trash = "[Gmail]/Trash"
send_to = ["partner@example.com", "@example.org"]

[accounts.work.smtp]
port = 587
starttls = true
```

### Top-level keys

| Key | Required | Meaning |
| --- | --- | --- |
| `audit_log` | yes | Path of the audit log. Must be absolute or start with `~/`. scopedmail creates it, and its directory, when missing. |
| `default_account` | no | Account to use when `--account` is not given. With exactly one account, that account is the default. |

### `[accounts.NAME]`

| Key | Required | Meaning |
| --- | --- | --- |
| `host` | yes | Bare hostname of the IMAP server. |
| `username` | yes | Login name. |
| `auth` | yes | `"password"` or `"oauth2"`. |
| `port` | no | Defaults to 993, or to 143 when `starttls = true`. |
| `starttls` | no | `true` connects in plain text and upgrades with `STARTTLS`. The default is implicit TLS. There is no unencrypted mode. |
| `tls_ca_file` | no | PEM file that replaces the system roots, for a server with a private CA. A relative path is relative to the config file. scopedmail refuses a CA file that the group or others can write, and a config whose `files_dir` holds it, because whoever can replace this file can read the credentials in transit. |
| `password_cmd` | with `auth = "password"` | Command, as an argument list, that prints the password. The first element must be an absolute path. scopedmail runs it without a shell, trims the trailing newline, and gives it 30 seconds. The command gets only `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and `HOME`, set to the home directory of the user scopedmail runs as. |
| `password_env` | with `auth = "password"` | Environment variable that holds the password. Use exactly one of `password_cmd` and `password_env`. |
| `oauth2_token_cmd` | with `auth = "oauth2"` | Command that prints an access token. It follows the same rules as `password_cmd`. |
| `files_dir` | no | The one directory that agent-supplied file paths may name. Absolute, or starting with `~/`. Without it, every file flag is refused. See [File paths](#file-paths). |

A `password` key is an error. scopedmail does not store passwords in the config. TLS certificate checks cannot be turned off.

### `[accounts.NAME.policy]`

| Key | Default | Meaning |
| --- | --- | --- |
| `allow` | `[]` | Mailboxes the agent can use. An empty list denies every mailbox. |
| `deny` | `[]` | Mailboxes the agent can never use. Deny wins over allow. |
| `actions` | read-only set | Actions the agent can use. Omit the key for `attachment`, `mailboxes`, `read`, and `search`. Other values: `flag`, `copy`, `move`, `delete`, `append`, `create-mailbox`, and `send`. |
| `trash` | none | Mailbox that `delete` moves mail into. |
| `send_to` | `[]` | Addresses and `@domain` rules that `send` may reach. Required when `send` is enabled. |
| `max_recipients` | 10 | Most distinct To, Cc, and Bcc addresses in one `send`. Accepts 1 to 100. |
| `allow_keywords` | `false` | Lets `flag` and `append --flags` set or clear keywords other than `seen`, `flagged`, `answered`, and `draft`. Gmail can map a keyword to a label, so a keyword can create a label that `allow` does not name. |

### `[accounts.NAME.smtp]`

The table is optional with Gmail and required for any other server once `send` is enabled. `send` signs in with the account's `auth`, `password_cmd`, `password_env`, or `oauth2_token_cmd`, and trusts the account's `tls_ca_file`. TLS is always on.

| Key | Default | Meaning |
| --- | --- | --- |
| `host` | `smtp.gmail.com` when the IMAP `host` is `imap.gmail.com`, else required | Bare hostname of the SMTP server. |
| `port` | 465, or 587 when `starttls = true` | Submission port. |
| `starttls` | `false` | `true` connects in plain text and upgrades with `STARTTLS`. The default is implicit TLS. |

With `send` enabled, `username` must be a plain email address, because it is the From address of every message.

## Policy rules

- **Default deny.** A mailbox is usable only when an `allow` entry matches it and no `deny` entry does.
- **Patterns.** An entry is an exact name such as `Agent`, or `Prefix/*`. `Receipts/*` matches `Receipts/2026` and `Receipts/2026/March`, but not `Receipts` itself. List both to grant both. A bare `*` is a config error, so granting everything has to be spelled out.
- **Case.** `allow` matches exactly. `deny` ignores case and Unicode normalization, because Gmail resolves labels without regard to case, and a case-sensitive deny on `Receipts/Medical` would let `receipts/medical` through. A `deny` on `Clients/Café` also matches `clients/CAFÉ`, and `Café` written with a combining accent. `INBOX` is case-insensitive in both, as IMAP requires.
- **Gmail system folders.** Everything under `[Gmail]/` and `[Google Mail]/`, such as `[Gmail]/All Mail`, `[Gmail]/Sent Mail`, or `[Gmail]/Trash`, is denied unless `allow` names that folder exactly. A wildcard such as `[Gmail]/*` is a config error. Without this rule, an agent could read every message in the account through `[Gmail]/All Mail`.
- **Copy and move.** `copy` and `move` need both the source and the target allowed. Otherwise an agent could copy mail from an allowed label into any other label, or copy mail from a label it cannot read into one it can.
- **New mailboxes.** `create-mailbox` and `append` check their mailbox name against the policy like any other action. To let the agent create sub-labels, allow `Agent/*`.
- **Trash.** `trash` is a sink. `delete` moves mail into it without checking it against `allow`, because the agent only puts mail there. The agent cannot read or search the trash unless `allow` also names it.
- **Flags.** `flag` refuses `\Deleted`, `\Recent`, and any other name that starts with a backslash. Only `delete` can remove mail.
- **Keywords.** By default, `flag` and `append --flags` accept only `seen`, `flagged`, `answered`, and `draft`. Any other name is a keyword, and Gmail can map a keyword to a label of the same name, outside `allow`. A keyword is denied unless the policy sets `allow_keywords = true`.

## Sending mail

`send` is off by default. To turn it on, add `send` to `actions`, list the people the agent may write to in `send_to`, and, for any server but Gmail, add an `[accounts.NAME.smtp]` table. scopedmail refuses a config that enables `send` with an empty `send_to`.

```toml
[accounts.gmail]
host = "imap.gmail.com"
username = "you@gmail.com"
auth = "password"
password_cmd = ["/bin/cat", "/home/scopedmail/.secrets/gmail"]

[accounts.gmail.policy]
allow = ["Agent"]
actions = ["read", "send"]
send_to = ["bob@example.com", "@example.org"]
max_recipients = 5

# Only for a server that is not Gmail. With imap.gmail.com the defaults are
# smtp.gmail.com on port 465 (implicit TLS), or port 587 with starttls = true.
[accounts.gmail.smtp]
host = "smtp.example.net"
port = 587
starttls = true
```

### The command

```
send --to A[,B] [--cc ..] [--bcc ..] [--subject S]
     (--body S | --body-file F | stdin) [--html-file F] [--attach FILE]...
     [--reply-to -m MBOX UID]
```

`--to`, `--cc`, and `--bcc` take comma-separated addresses. The body comes from `--body`, from `--body-file`, or from standard input, and `--html-file` adds an HTML alternative. `--attach` is repeatable. The file flags take paths inside [`files_dir`](#file-paths). A message may be up to 25 MiB. A subject is required unless `--reply-to` is set.

With `--reply-to -m MBOX UID`, scopedmail reads the headers of that message to set `In-Reply-To` and `References`, and the subject defaults to `Re: ` plus the original subject. The mailbox must pass the read policy, so a reply cannot be used to learn about a message the agent cannot read.

The From address is always the account's `username`. The agent cannot set it or any other header. Bcc addresses go into the SMTP envelope and never into the message.

```console
$ scopedmail send --to "Bob Example <bob@example.com>" --cc carol@other.org --subject "Report" --body "Attached." --attach report.txt
{"message_id":"DN2ZQ03HMX88.1S6U9VINDHMZU@example.test","ok":true,"recipients":["bob@example.com","carol@other.org"]}
```

`recipients` lists each distinct address once, in To, Cc, Bcc order. The in-memory SMTP sink in `scripts/memserver` prints what it received:

```
--- smtp delivery: MAIL FROM:<agent@example.test> RCPT TO:[bob@example.com carol@other.org]
```

### Recipient rules

Every address in To, Cc, and Bcc must match `send_to`, or scopedmail sends nothing. It names the first address that failed.

- A rule is an exact address (`bob@example.com`) or a whole domain (`@example.org`).
- A domain rule matches that domain only. `@example.com` does not match `bob@sub.example.com`.
- Matching ignores case.
- An address must be plain ASCII, with an unquoted local part of letters, digits, dots, and `_-+'`. Quoted local parts, comments, IP literals, and non-ASCII characters are denied, because they are how an allowlist gets confused about the real domain.
- Display names are dropped. `"Bob Example <bob@example.com>"` is checked, and sent, as `bob@example.com`.
- The number of distinct addresses may not exceed `max_recipients`.

```console
$ scopedmail send --to eve@evil.test --subject "Hello" --body "hi"
{"error":{"code":"denied","message":"denied: send: recipient \"eve@evil.test\" is not in send_to"}}
$ scopedmail send --to bob@sub.example.com --subject "Hello" --body "hi"
{"error":{"code":"denied","message":"denied: send: recipient \"bob@sub.example.com\" is not in send_to"}}
$ scopedmail send --to "bøb@example.com" --subject "Hello" --body "hi"
{"error":{"code":"denied","message":"denied: send: recipient \"bøb@example.com\" is not a plain address: local part contains 'ø', which is not allowed"}}
$ scopedmail send --to bob@example.com --subject "Re: Quarterly report" --reply-to -m Private 1 --body "hi"
{"error":{"code":"denied","message":"denied: send: reply-to: mailbox \"Private\" is not in the allowlist"}}
```

With `max_recipients = 2`:

```console
$ scopedmail send --to a@example.com,b@example.com,c@example.com --subject "Hello" --body "hi"
{"error":{"code":"denied","message":"denied: send: 3 recipients exceeds max_recipients 2"}}
```

### What the audit log records

A `send` record never holds the text or the subject of the outgoing message. A denied send is recorded with its recipients, so you can see what the agent tried to reach. These `args` appear:

| Key | Meaning |
| --- | --- |
| `to`, `cc`, `bcc` | The addresses as parsed, comma-separated. Omitted when empty. |
| `subject_sha256` | SHA-256 of the subject, or of the `Re:` subject a reply built. |
| `attachments` | Each attachment as a quoted name and its size in bytes, comma-separated. |
| `message_id` | The Message-ID of the message that went out. Not set on a denial. |
| `sha256` | SHA-256 of the full message as submitted. Not set on a denial. |

A reply also sets `mailbox` and `uids` on the record. `count` is the number of recipients. An allowed send writes two records. The `started` record goes to disk before scopedmail connects, and it has every key except `message_id` and `sha256`. These are the records for the `send` above:

```json
{"seq":8,"time":"2026-11-23T23:48:10.50542Z","account":"demo","action":"send","args":{"attachments":"\"report.txt\":23","cc":"carol@other.org","subject_sha256":"b6ce788d9786917c9d19adaa0d904213365607c7f683d7277f508dcf142b4cc2","to":"bob@example.com"},"outcome":"started","prev":"831abd1bfd65be446f4bc624f76d64f9e306190f523ac9f49e2cda54a1b98101","hash":"2a35daf3aff42b9ea6c9b0a91aa50548d1d48b19dca6e4545c6046c0f9317452"}
{"seq":9,"time":"2026-11-23T23:48:10.516774Z","account":"demo","action":"send","args":{"attachments":"\"report.txt\":23","cc":"carol@other.org","message_id":"DN2ZQ03HMX88.1S6U9VINDHMZU@example.test","sha256":"b38cda5a89506482a0ebac10eed6de1b2613da285ca55db8b641035fe030610e","subject_sha256":"b6ce788d9786917c9d19adaa0d904213365607c7f683d7277f508dcf142b4cc2","to":"bob@example.com"},"outcome":"ok","count":2,"intent_seq":8,"prev":"e817de0b52b85039baa5d797c4fa29c97503ce07cd317131f97787b43b38f315","hash":"c0b67aac57249126e89a6a68a45452a5e61b857f28cbbb6f2057d3d48961d84d"}
```

`sha256` lets you prove later which message a record describes, if you keep a copy of what was sent.

## File paths

Some commands take a path from the agent: `append --file`, `attachment --out`, and `send --attach`, `--body-file`, and `--html-file`. An unchecked path would let an agent mail `~/.ssh/id_rsa` to an allowed recipient, or write a file anywhere the service user can write. The account key `files_dir` limits every such path to one directory.

- **Unset means off.** Without `files_dir`, scopedmail refuses every file flag with a denial that names the key. `policy` shows `"files_dir":null`. The commands that take no path keep working. This default fails closed. A setup that forgets the key cannot leak a file, and it costs one config line.
- **Relative paths** are relative to `files_dir`, not to the working directory. **Absolute paths** are accepted only when they lie inside `files_dir`.
- **Symlinks and `..` cannot escape.** scopedmail opens each path with Go's `os.Root`, so the open itself checks containment. A `..` that climbs out, an absolute path outside, a symlink to a file outside, a symlinked directory, and a symlink swapped in while the command runs are all refused. There is no gap between a check and the open.
- **Hard links are refused.** A hard link is not a path that leads out. It is a second name for the same file, so `os.Root` cannot tell a hard link to a secret from a file the agent made. scopedmail refuses to read any file with more than one link. On Linux, `fs.protected_hardlinks=1` (the default on most distributions) also stops the agent from linking a file it cannot write. On other systems, put `files_dir` on a separate file system from the service user's secrets, because a hard link cannot cross file systems.
- **Reads** go through one function for `send` and `append`. It accepts a regular file with one link only. It checks the open file, not the path, and it opens without blocking, so a FIFO swapped in during the command cannot hang it.
- **Writes** by `attachment` create a new file with mode 0600 and never replace an existing one. A symlink already at that name is an error. A failed download removes its partial file.
- **A refused path is audited.** The record has outcome `denied`, and the reason says what failed. The `file` or `out` argument holds the path as the agent gave it.
- **`files_dir` may not hold the config file or the audit log.** scopedmail refuses such a config at load, whether the overlap is direct or through a symlink.

```console
$ scopedmail policy
{"account":"demo","policy":{"allow":["Agent","Agent/*","INBOX"],"deny":[],"actions":["append","attachment","copy","create-mailbox","delete","flag","mailboxes","move","read","search","send"],"trash":"[Gmail]/Trash","send_to":["@example.com","carol@other.org"],"max_recipients":10},"files_dir":"/tmp/scopedmail-demo/files"}
$ scopedmail send --to bob@example.com --subject "Hello" --body "hi" --attach ../config.toml
{"error":{"code":"denied","message":"denied: send: file \"../config.toml\": resolves outside files_dir"}}
$ scopedmail send --to bob@example.com --subject "Hello" --body "hi" --attach /etc/passwd
{"error":{"code":"denied","message":"denied: send: file \"/etc/passwd\": outside files_dir"}}
$ scopedmail send --to bob@example.com --subject "Hello" --body "hi" --attach link-out
{"error":{"code":"denied","message":"denied: send: file \"link-out\": resolves outside files_dir"}}
$ scopedmail append -m Agent --file /etc/passwd
{"error":{"code":"denied","message":"denied: append: file \"/etc/passwd\": outside files_dir"}}
$ scopedmail attachment -m Agent 2 --part 2 --out ../planted.txt
{"error":{"code":"denied","message":"denied: attachment: file \"../planted.txt\": resolves outside files_dir"}}
```

Here `link-out` is a symlink inside `files_dir` that points to a file outside it. With the key unset:

```console
$ scopedmail attachment -m Agent 2 --part 2 --out report2.txt
{"error":{"code":"denied","message":"denied: attachment: file \"report2.txt\": file paths are off for this account; the operator must set files_dir"}}
```

## Gmail label semantics

Gmail exposes each label as an IMAP mailbox. One message can appear in several mailboxes at once. Plain IMAP commands therefore act on labels:

- `copy -m Agent --to Agent/Done 7` adds the `Agent/Done` label. The message keeps `Agent`.
- `move -m Agent --to Agent/Done 7` adds `Agent/Done` and removes `Agent`.
- An expunge in a label mailbox removes only that label. The message stays in **All Mail** and in its other labels. This is what `delete` does when no `trash` is configured.
- With `trash = "[Gmail]/Trash"`, `delete` moves the message to Gmail's trash, which removes it from every label. Gmail deletes it for good after 30 days.

The trash folder's name depends on the account language. Some accounts use `[Google Mail]/Bin`. Use the name your account shows.

These notes describe Gmail's documented IMAP behavior. The test suite runs against an in-memory IMAP server, not Gmail.

## Commands

```
scopedmail [--config PATH] [--account NAME] <command>
```

Every command prints JSON on stdout. Errors go to stderr as `{"error":{"code":"...","message":"..."}}`. `scopedmail help` prints the usage text.

The examples below ran against the in-memory server in `scripts/memserver`, with `allow = ["Agent", "Agent/*", "INBOX"]`, every action enabled, and `trash = "[Gmail]/Trash"`, unless the example says otherwise.

### Exit codes

| Code | Meaning | `error.code` values |
| --- | --- | --- |
| 0 | Success. | |
| 1 | An error in the config, the audit log, the connection, or the server. | `config`, `audit`, `audit_broken`, `error` |
| 2 | Usage error. scopedmail did not attempt the action and wrote no audit record. | `usage` |
| 3 | Denied by policy, including a file path outside `files_dir`. The denial is in the audit log. | `denied` |

### `mailboxes`

Lists allowed, selectable mailboxes with their message and unseen counts.

```console
$ scopedmail mailboxes
[{"name":"Agent","messages":2,"unseen":1},{"name":"Agent/Sub","messages":1,"unseen":1},{"name":"INBOX","messages":1,"unseen":1}]
```

### `search`

```
search -m MBOX [--from S] [--to S] [--subject S] [--body S] [--text S]
       [--since YYYY-MM-DD] [--before YYYY-MM-DD] [--seen | --unseen] [--flagged] [--limit N]
```

Returns the newest matches first. `--limit` defaults to 50 and accepts 1 to 1000. The server does the matching with IMAP `SEARCH`.

```console
$ scopedmail search -m Agent --unseen --limit 5
[{"uid":1,"message_id":"agent-1@example.test","date":"2026-03-01T12:00:00Z","from":["\"Alice\" <alice@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":[],"subject":"Agent hello","flags":[],"size":288}]
```

### `read`

```
read -m MBOX UID [--raw] [--html] [--keep-quotes]
```

Returns the headers, the plain-text body, and a list of attachments. `--html` adds the HTML body. A message with no plain-text part returns its HTML body without the flag. `--raw` returns the full message source in `raw` and skips body parsing. If the server returns no source for a message that has a size, `--raw` fails with an error and an audit record with outcome `error`, and not with an empty `raw`. `read` does not set `\Seen`.

`read` removes quoted reply history from the bodies unless you pass `--keep-quotes`. See [Quoted history in read](#quoted-history-in-read).

```console
$ scopedmail read -m Agent 2 --html
{"uid":2,"message_id":"agent-2@example.test","date":"2026-03-01T12:00:00Z","from":["\"Bob\" <bob@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":["\"Carol\" <carol@example.test>"],"subject":"Quarterly report","flags":["\\Seen"],"size":732,"text":"Report attached — see the file.","html":"<p>Report attached</p>","attachments":[{"part":"2","filename":"report.txt","type":"text/plain","size":32}]}
$ scopedmail read -m Agent 6 --raw
{"error":{"code":"error","message":"server returned no source for the 35 byte message"}}
```

A reply also carries `in_reply_to` when the message has that header. The second command read a message that was appended from a text file with no mail headers. The in-memory server returns no source for such a message.

### `attachment`

```
attachment -m MBOX UID --part P --out FILE
```

Writes one decoded body part to a new file at `FILE`, with mode 0600. `FILE` must resolve inside [`files_dir`](#file-paths), and a relative path is relative to it. Take `P` from the `attachments` list that `read` returns. scopedmail refuses to overwrite an existing file. `path` in the result is where the file landed.

```console
$ scopedmail attachment -m Agent 2 --part 2 --out report.txt
{"part":"2","path":"/tmp/scopedmail-demo/files/report.txt","bytes":24}
$ scopedmail attachment -m Agent 2 --part 2 --out report.txt
{"error":{"code":"error","message":"openat report.txt: file exists"}}
```

### `flag`

```
flag -m MBOX [--add F,...] [--remove F,...] UID...
```

`F` is `seen`, `flagged`, `answered`, `draft`, or, with `allow_keywords = true`, a keyword made of letters, digits, and `$_-.`. Without `allow_keywords`, a keyword is denied with exit code 3.

```console
$ scopedmail flag -m Agent --add flagged,seen 1
{"ok":true,"count":1}
$ scopedmail flag -m Agent --add '\Deleted' 1
{"error":{"code":"usage","message":"unsupported flag \"\\Deleted\""}}
```

### `copy` and `move`

```
copy -m MBOX --to MBOX UID...
move -m MBOX --to MBOX UID...
```

`dest_uids` lists the new UIDs in the target when the server reports them.

```console
$ scopedmail copy -m Agent --to Agent/Sub 1
{"ok":true,"count":1,"dest_uids":[2]}
$ scopedmail copy -m Agent --to Private 1
{"error":{"code":"denied","message":"denied: copy: target: mailbox \"Private\" is not in the allowlist"}}
$ scopedmail move -m Agent/Sub --to Agent 1
{"ok":true,"count":1,"dest_uids":[3]}
```

`move` uses IMAP `MOVE` when the server has it. Otherwise it copies, and after the copy succeeds it expunges exactly the moved UIDs with `UID EXPUNGE`. It refuses to run on a server that has neither `MOVE` nor `UIDPLUS`, because a plain `EXPUNGE` could remove other messages.

### `delete`

```
delete -m MBOX UID...
```

With `trash` set, `delete` moves the messages there, in the same way as `move`. Without `trash`, it marks them `\Deleted` and expunges exactly those UIDs. It requires `UIDPLUS` for that.

```console
$ scopedmail delete -m Agent 3
{"ok":true,"count":1}
```

### `append`

```
append -m MBOX --file MSG.eml [--flags draft,seen]
```

Uploads a message file, for example to save a draft or to import a message. The file must resolve inside [`files_dir`](#file-paths). `uid` appears when the server reports it.

```console
$ scopedmail append -m Agent --file reply.eml --flags seen
{"ok":true,"count":1,"uid":3}
```

### `create-mailbox`

```console
$ scopedmail create-mailbox Agent/Done
{"ok":true,"count":1}
$ scopedmail create-mailbox Notes
{"error":{"code":"denied","message":"denied: create-mailbox: mailbox \"Notes\" is not in the allowlist"}}
```

### `send`

Composes a message and submits it over SMTP. [Sending mail](#sending-mail) covers the config, the command, the recipient rules, and the audit record.

### `policy`

Prints the effective policy, so an agent can find out what it may do, and the `files_dir` it may use, or `null` when file paths are off. `send_to` and `max_recipients` appear only when `send` is enabled. `policy` does not connect and writes no audit record. This example uses the policy `allow = ["Agent", "Agent/*"]` with the default actions:

```console
$ scopedmail policy
{"account":"demo","policy":{"allow":["Agent","Agent/*"],"deny":[],"actions":["attachment","mailboxes","read","search"]},"files_dir":"/tmp/scopedmail-demo/files"}
```

### `audit verify` and `audit tail`

```
audit verify
audit tail [-n N]
```

Both read the audit log and write nothing to it. They are described under [The audit log](#the-audit-log).

### `version`

Prints the version. It does not read the config, so it works before setup. Include its output in bug reports.

```console
$ scopedmail version
{"version":"0.1.2"}
```

A release binary prints its release version. A `go install` build prints the module version.

## Quoted history in read

A reply carries the thread it answers below the new text, and an agent that reads the thread pays for that history again with each reply. `read` removes it by default, in the plain-text and the HTML body. `--raw` is never stripped.

### What it removes

- **Attribution lines and what follows.** A line such as `On Fri, Feb 27, 2026 at 9:12 AM Agent <agent@example.test> wrote:` cuts itself and everything after it, when the author wrote something above it. It recognizes English, German, French, Spanish, Italian, Dutch, Portuguese, and Serbian or Croatian forms. The line must hold a digit or an `@`, so prose that ends in "wrote:" stays.
- **Outlook headers.** Outlook's `-----Original Message-----` line, and its `From: ... Sent: ... To: ... Subject: ...` block in English, German, and French, cut themselves and everything after them to the end of the body.
- **`>` runs.** Each run of `>` lines that has a reply after it becomes one `[… N quoted lines removed]` line. A run at the end of the body is dropped.
- **Signatures.** The line `-- ` (dash, dash, space) and everything after it.
- **HTML quote markup** from Gmail, Outlook, Apple Mail, Thunderbird, and Yahoo. Outlook's markers cut everything after them. The others cut the quoted element.

### What it keeps

- A forwarded message and everything after its marker, such as `---------- Forwarded message ---------`.
- A message whose subject starts with `Fwd:`, `FW:`, `WG:`, `TR:`, `RV:`, or `ENC:`. Outlook marks a reply and a forward with the same header block, so for these subjects `read` strips nothing.
- Any message that stripping would leave empty.
- Any message with a text or HTML body over 2 MiB. Its output has `"quotes_skipped":"too large"` and no `quotes_removed`.
- Anything it does not recognize with confidence.

When it removes something, the output has `"quotes_removed":{"bytes":N,"lines":M}`, which counts the original text and html fields together. Without that field, nothing was removed. With `--keep-quotes`, the audit record for the read has the argument `keep_quotes=true`.

```console
$ scopedmail read -m Agent 3
{"uid":3,"message_id":"reply-1@example.test","date":"2026-03-02T15:04:00Z","from":["\"Alice\" <alice@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":[],"subject":"Re: Invoice export","flags":["\\Seen"],"size":472,"text":"Thursday works. Please keep the audit trail format.\r\n","attachments":[],"quotes_removed":{"bytes":187,"lines":4}}
$ scopedmail read -m Agent 3 --keep-quotes
{"uid":3,"message_id":"reply-1@example.test","date":"2026-03-02T15:04:00Z","from":["\"Alice\" <alice@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":[],"subject":"Re: Invoice export","flags":["\\Seen"],"size":472,"text":"Thursday works. Please keep the audit trail format.\r\n\r\nOn Fri, Feb 27, 2026 at 9:12 AM Agent <agent@example.test> wrote:\r\n> Can we ship the invoice export on Thursday?\r\n> The export runs nightly at 02:00 UTC.\r\n> Failures page the on-call.\r\n","attachments":[]}
$ scopedmail read -m Agent 5
{"uid":5,"message_id":"fwd-1@example.test","date":"2026-03-02T15:04:00Z","from":["\"Alice\" <alice@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":[],"subject":"Fwd: Invoice export","flags":["\\Seen"],"size":383,"text":"FYI, see below.\r\n\r\n-------- Forwarded message --------\r\nFrom: Bob <bob@example.test>\r\nSubject: Invoice export\r\n\r\nThe export runs nightly at 02:00 UTC.\r\n","attachments":[]}
```

### Where it can lose real content

Stripping is a heuristic, and it errs toward removing a marker's whole tail.

- **Inline replies under an Outlook header are lost.** Outlook does not prefix quoted lines with `>`, so scopedmail cannot tell the original from the answers typed between its lines. It cuts from the header to the end of the body. In this message, the answers are below the header:

  ```console
  $ scopedmail read -m Agent 4
  {"uid":4,"message_id":"outlook-1@example.test","date":"2026-03-02T15:04:00Z","from":["\"Alice\" <alice@example.test>"],"to":["\"Agent\" <agent@example.test>"],"cc":[],"subject":"RE: Launch checklist","flags":["\\Seen"],"size":537,"text":"Answers are inline, below each question.\r\n","attachments":[],"quotes_removed":{"bytes":259,"lines":12}}
  ```

  `--keep-quotes` returns "Yes, Thursday works." and "Not yet. Dana owns that." along with the rest.
- **An attribution line with no `>` lines after it** cuts the rest of the body, even when the text after it is new.
- **A `-- ` line** drops everything after it, including text a sender typed below the signature.
- **A forward from Outlook with an edited subject looks like a reply.** The `Fwd:` guard keys on the subject prefix. If the sender removed `FW:`, scopedmail cuts the forwarded text from the Outlook header on. A Gmail-style `Forwarded message` line in the body protects it either way.

`--keep-quotes` is the escape hatch. `quotes_removed` tells the agent that something was cut, so an agent that expects more text can read the message again with `--keep-quotes`. The flag is the agent's to use. The operator has no config key that turns stripping off.

## The audit log

The audit log is a JSON Lines file with mode 0600. A read or a denied action appends one record after the outcome is known. An allowed action that changes mail or sends it appends two records. The first has outcome `started` and is on disk before scopedmail connects. The second holds the outcome and names the first in `intent_seq`. A record never contains message bodies or credentials.

```json
{"seq":4,"time":"2026-11-23T21:53:48.020779Z","account":"demo","action":"search","mailbox":"Private","args":{"limit":"50"},"outcome":"denied","reason":"mailbox \"Private\" is not in the allowlist","prev":"ff8eb7ff828edd6cdeccd7936558381c5594154f49fdeb532eea2a8fd39bc887","hash":"1d7918635640079c631cd1843fd5ecf8281e54f72187583d1ed964fbc4a8854a"}
```

| Field | Meaning |
| --- | --- |
| `seq` | Position in the log, starting at 1. |
| `time` | UTC time of the append. |
| `account` | Account name from the config. |
| `action` | The action attempted. |
| `mailbox`, `target` | Source and target mailbox, when the action has them. |
| `uids` | Message UIDs, when the action takes them. |
| `args` | Search criteria, flags, attachment part and output path, and similar arguments. For `send`, see [what the audit log records](#what-the-audit-log-records). |
| `outcome` | `ok`, `denied`, `error`, or `started`. |
| `reason` | Why the action was denied or failed. |
| `count` | Number of results or messages affected. Omitted when zero. |
| `intent_seq` | On an outcome record, the `seq` of its `started` record. Omitted on every other record. |
| `prev` | SHA-256, in hex, of the previous line as stored. Empty for `seq` 1. |
| `hash` | SHA-256 of `prev` followed by this record's JSON with `hash` set to `""`. |

Each record commits to the one before it. Changing, removing, or reordering a record breaks the chain at that point. An exclusive `flock` covers reading the last record and writing the next, so agents that run scopedmail in parallel keep the chain in order. scopedmail refuses to append to a log whose last line is incomplete or unreadable.

`audit verify` checks the whole chain and prints the record count, the hash of the newest record, and the `seq` of each `started` record that has no outcome:

```console
$ scopedmail audit verify
{"head":"3dcc897fab01d249d38944b787ce9ba75d9fbf603cbb169cb1744f63f519a83b","ok":true,"records":1,"unfinished":[1]}
```

An unfinished record means scopedmail stopped between the two records, for example because it was killed or the disk filled. The action may or may not have reached the server. The chain is still valid, so `audit verify` reports `ok`. Check the server for the action that the unfinished record names. `audit tail` prints the unfinished record with its outcome `started`.

On Linux, macOS, and the BSDs, scopedmail raises its soft file size limit (`ulimit -f`) to the hard limit when it opens the log. `sudo` passes the caller's limits on, so without this step an agent could set the limit to the log's current size and make every append fail. If the hard limit is less than 1 MiB past the end of the log, scopedmail refuses to run. `audit verify` and `audit tail` do not write, so they work under any limit.

When the chain is broken, `audit verify` names the first bad record and exits with code 1:

```console
$ scopedmail audit verify
{"error":{"code":"audit_broken","message":"audit chain broken at seq 2: hash does not match record contents"}}
```

`audit tail -n N` verifies the chain the same way, then prints the last N records of the selected account, oldest first. N defaults to 10. The account is the one `--account` or `default_account` selects, the same as for every other command. Accounts can share one log, so an agent that runs through a wrapper pinned to one account cannot read what another account did. `audit verify` checks every account's records and prints only the totals above. As the operator, read the log file itself to see every account.

### Pin the head hash

A hash chain cannot show that records were cut from the end. After someone removes the last records, the remaining log is still a valid, shorter chain, and `audit verify` passes. To catch that, save the `head` value from `audit verify` somewhere the agent cannot write, such as another machine or a log the agent's user cannot reach. Later, check that the saved hash still appears in the log:

```sh
grep -c '"hash":"3dcc897fab01d249d38944b787ce9ba75d9fbf603cbb169cb1744f63f519a83b"' ~/.local/state/scopedmail/audit.jsonl
```

A count of 0 means the record is gone.

