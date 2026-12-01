# matrixc

A terminal (curses) client for Matrix, built for a self-hosted Synapse server.
It supports text chat, rooms, direct messages, invitations, end-to-end
encryption, and sending and receiving files.

When someone sends you an attachment, matrixc downloads it (decrypting it if
the room is encrypted) and then asks you to **[K]eep** or **[D]elete** it.

```
 Rooms                  │ Family [E2EE]  4 members — weekend plans
  1 Family            2 │ ─────────────── Friday, November 27, 2026 ───────────────
  2 bob                 │ 15:10 bob: Hi! Sending you the notes now.
  3 Work                │ 15:10 bob: [file #1] notes.pdf (21 KB) — saved to ~/Downloads/matrixc/notes.pdf
                        │ 15:11 alice: thanks!
 @alice:example.com │ connected                                       bob is typing…
> _
```

## Install

Requires Python 3.10 or newer.

```bash
cd ~/Code/matrixc
./install.sh
```

This creates a private Python environment in `.venv/`, installs
[matrix-nio](https://github.com/matrix-nio/matrix-nio) with encryption support,
and links `matrixc` into `~/.local/bin`.

## First run

```bash
matrixc
```

You will be asked for the homeserver URL, username, password, and a name for
this session. The session is saved, so after that `matrixc` starts straight
into your rooms.

**Self-signed certificate:** if your server uses a self-signed certificate, the
first run will fail with a certificate error. Point matrixc at the certificate
so it trusts exactly that certificate:

```bash
matrixc --ca-file ~/Code/docker-matrix/data/tls/matrix.crt
```

`--insecure` also works, but it turns off certificate checking completely, so
prefer `--ca-file`. Both settings are remembered.

## Using it

Type a message and press Enter. Commands start with `/`. Press **F1** for the
full list.

| Keys | |
|---|---|
| Tab / Shift-Tab | next / previous room |
| Alt-1 … Alt-9 | jump to a room by number |
| PgUp / PgDn | scroll; older messages load automatically |
| Up / Down | previous messages you typed |
| Ctrl-C | quit |

| Rooms | |
|---|---|
| `/join #room:server` | join a room |
| `/create Name [--public] [--unencrypted]` | create a room (private and encrypted by default) |
| `/dm @user:server` | start an encrypted direct chat |
| `/invite @user:server` | invite someone to the current room |
| `/accept`, `/decline` | answer an invitation (invitations show in green with `+`) |
| `/leave` | leave the current room |
| `/room N` or `/room name` | switch rooms |
| `/topic …`, `/name …`, `/members`, `/kick @user` | room management |

| Messages | |
|---|---|
| `/me waves` | action message |
| `/reply text` | reply to the last message from someone else |
| `/react 👍` | react to the last message from someone else |
| `/edit text` | change your last message |
| `/delete` | delete your last message |
| `/nick Name` | change your display name |

`/reply`, `/react` and `/delete` also accept `^N` to pick the Nth most recent
message, for example `/reply ^3 sounds good`.

### Files

* **Sending:** `/upload ~/Documents/report.pdf`. The file is encrypted
  automatically in encrypted rooms.
* **Receiving:** new attachments from other people are downloaded to
  `~/Downloads/matrixc/`. The status bar then asks **[K]eep or [D]elete?**.
  If several arrive at once, they are asked about one at a time.
* Each attachment is offered **once**. Files sent while matrixc was closed are
  offered the next time you start it. Files you already answered are never
  downloaded again, and nothing from before your first run is auto-downloaded.
* Older attachments show as `[file #N]`. Use `/download N` to fetch one.
* Change the folder with `/set download_dir ~/some/folder`.
* Received files are saved readable only by you. File names from senders are
  cleaned up, so a name like `../../.bashrc` cannot write outside the download
  folder.

## Encryption

matrixc creates its own encryption keys for its session. Encrypted rooms (shown
as `[E2EE]`) work with Element and other clients.

### Verifying this session (emoji)

New sessions show as "unverified" in Element until you verify them. matrixc
supports Element's emoji verification:

1. **From Element:** open Settings → Sessions, select the matrixc session, and
   click **Verify session**. Or **from matrixc:** type `/verify`, and accept
   the request in Element.
2. In matrixc, press **Y** to accept the request (when Element started it).
3. matrixc shows seven emoji (and three numbers). Check they are the same,
   in the same order, as on Element. If they are, press **Y** in matrixc and
   click **They match** in Element. If anything differs, press **N**.

Afterwards Element signs the matrixc session with your cross-signing key, so it
shows as verified everywhere, including for people who have verified you.
Element's session is also marked trusted in matrixc. `/verify-cancel` stops a
verification in progress. `/verify DEVICEID` targets one specific session.

### Reading older messages (key backup)

A new session doesn't have the keys for messages sent before it existed. Those
show as `** can't decrypt yet … **`. matrixc gets the keys from your
server-side **key backup**, the same one Element uses:

* **Automatically after verifying:** once you verify matrixc with Element
  (above), matrixc asks Element for the backup key and restores your message
  keys. Element must be open at the time.
* **With your Security Key:** type `/restore-keys` and enter your Security Key
  or Security Phrase (the one Element gave you when you set up encryption).
  This works even if no other session is online.

The backup key is then saved with this session's encryption keys. From then on:
* old messages decrypt as soon as you scroll to them;
* keys you're missing for new messages are fetched from the backup;
* the keys for messages *you* send from matrixc are added to the backup, so your
  other sessions can read them too.

Key backup has to be turned on in Element (Settings → Security & Privacy). It
is on by default when you set up a Security Key.

Verification of *other people* happens in a direct chat in Element, which
matrixc does not support. Use `/devices` and `/trust` for other people instead.

### Other encryption features

* **Manual trust:** `/devices` lists everyone's devices with their fingerprints.
  Compare a fingerprint with the one shown on that person's device, then
  `/trust @user:server DEVICEID`. `/mydevice` shows this session's fingerprint.
  By default messages are also encrypted to devices you haven't verified, like
  most clients do. Set `/set send_to_unverified false` to refuse that.
* **Key files:** without key backup, you can export keys from Element
  (Settings → Security & Privacy → Export E2E room keys) and load them with
  `/import-keys ~/element-keys.txt`. `/export-keys FILE` does the reverse.

## Settings

`/set` shows all settings, and `/set option value` changes one. They are saved
in `~/.config/matrixc/config.json`.

| Setting | Default | |
|---|---|---|
| `download_dir` | `~/Downloads/matrixc` | where attachments are saved |
| `send_to_unverified` | `true` | encrypt to devices you haven't verified |
| `bell` | `true` | beep on mentions and direct messages |
| `show_membership_events` | `true` | show joins and leaves |
| `send_typing` / `send_read_receipts` | `true` | let others see typing / read status |
| `timeline_limit` | `40` | messages loaded per room / per history page |
| `clock_24h` | `true` | 24-hour times |

## Files on disk

| Path | Contents |
|---|---|
| `~/.config/matrixc/credentials.json` | login session (access token), owner-only |
| `~/.config/matrixc/config.json` | settings |
| `~/.local/share/matrixc/store/` | encryption keys, the key-backup key, and the list of handled attachments, owner-only |
| `~/.local/state/matrixc/matrixc.log` | error log (`--debug` for more detail) |

## Your session

matrixc remembers your session, so just run `matrixc` each time. It stays
logged in and verified across restarts; there is nothing to re-verify.

| Situation | What to do |
|---|---|
| Normal start | `matrixc` |
| The server asks for your password again (e.g. you changed it) | `matrixc --login`: re-enter your password and **keep the same session**, still verified |
| You want a completely fresh session | `matrixc --new-session` (verify it again afterwards) |
| You're done with this session for good | `/logout confirm` or `matrixc --logout`. This ends the session on the server and deletes its keys; a new one must be verified |

If the session was signed out from another client (for example under
Element → Settings → Sessions), `matrixc --login` notices and sets up new keys
under the same session ID; that one needs verifying again.

**Moving to another computer:** copy `~/.config/matrixc/` and
`~/.local/share/matrixc/` to the same places on the new computer. The session
comes along, still verified. Don't run the same session on two computers at
once; use `--new-session` on the second one instead.
