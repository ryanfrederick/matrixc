"""Matrix protocol side: sync, encryption, rooms, messages and attachments."""

import asyncio
import json
import logging
import mimetypes
import os
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import nio
from nio.crypto.attachments import decrypt_attachment

from .textutil import human_size, sanitize

log = logging.getLogger("matrixc")

MEGOLM = {"algorithm": "m.megolm.v1.aes-sha2"}
ENCRYPTION_STATE = {"type": "m.room.encryption", "state_key": "", "content": MEGOLM}

FILE_MSGTYPES = {"image": "m.image", "video": "m.video", "audio": "m.audio"}


@dataclass
class Msg:
    event_id: str | None
    sender: str
    ts: int                       # milliseconds since epoch
    kind: str                     # text emote notice file info error undecryptable
    body: str
    reply_to: str | None = None
    edited: bool = False
    edit_ts: int = 0
    reactions: dict = field(default_factory=dict)   # key -> set(sender)
    attachment: dict | None = None
    highlight: bool = False
    pending: bool = False
    tx_id: str | None = None
    unverified: bool = False
    from_history: bool = False    # loaded by paging back (never auto-downloaded)


class RoomState:
    def __init__(self, room_id: str):
        self.room_id = room_id
        self.msgs: list[Msg] = []
        self.by_id: dict[str, Msg] = {}
        self.prev_batch: str | None = None
        self.history_done = False
        self.loading = False
        self.unread = 0
        self.highlight = False
        self.scroll = 0                      # lines scrolled up from the bottom
        self.attachments: dict[int, Msg] = {}
        self.next_attachment = 1
        self.read_up_to: str | None = None
        self.undecrypted: list[tuple[Msg, nio.MegolmEvent, bool]] = []
        self.last_ts = 0

    def add(self, msg: Msg, front: bool = False) -> None:
        if msg.event_id:
            self.by_id[msg.event_id] = msg
        if msg.attachment is not None:
            n = self.next_attachment
            self.next_attachment += 1
            msg.attachment["num"] = n
            self.attachments[n] = msg
        if front:
            self.msgs.insert(0, msg)
            return
        # keep the timeline in time order (server events can arrive after local notices)
        i = len(self.msgs)
        while i > 0 and self.msgs[i - 1].ts > msg.ts:
            i -= 1
        self.msgs.insert(i, msg)
        self.last_ts = max(self.last_ts, msg.ts)


class Backend:
    def __init__(self, cfg: dict, creds: dict, ui, store_dir: Path):
        self.cfg = cfg
        self.ui = ui
        self.user_id = creds["user_id"]
        self.device_id = creds["device_id"]
        # Defaults for max_limit_exceeded / max_timeouts = retry forever, honouring
        # the server's retry-after on HTTP 429 (rate limiting).
        client_cfg = nio.AsyncClientConfig(store_sync_tokens=False, encryption_enabled=True)
        from .config import ssl_setting
        self.client = nio.AsyncClient(
            creds["homeserver"], self.user_id, self.device_id,
            store_path=str(store_dir), config=client_cfg, ssl=ssl_setting(cfg),
        )
        self.client.restore_login(self.user_id, self.device_id, creds["access_token"])
        # nio's own SAS code is not interoperable with current clients; ours replaces it.
        if self.client.olm is not None:
            self.client.olm.handle_key_verification = lambda event: None
        self.rooms: dict[str, RoomState] = {}
        self.initial_done = False
        self.stopping = False
        self._requested_keys: set[str] = set()
        self._tasks: set[asyncio.Task] = set()
        self._handled_file = Path(store_dir) / "handled_attachments.json"
        self._handled_since, self._handled = self._load_handled()

        c = self.client
        c.add_event_callback(self._on_event, nio.Event)
        c.add_event_callback(self._on_invite, nio.InviteMemberEvent)
        c.add_ephemeral_callback(self._on_typing, nio.TypingNoticeEvent)
        c.add_to_device_callback(self._on_room_key, (nio.RoomKeyEvent, nio.ForwardedRoomKeyEvent))
        from .verification import VerificationManager
        self.verifier = VerificationManager(self.client, ui, self.user_id, self.device_id, self.spawn,
                                            on_verified=self.on_device_verified)
        c.add_to_device_callback(self.verifier.on_to_device,
                                 (nio.ToDeviceEvent, nio.BadEvent, nio.UnknownBadEvent))
        from .backup import KeyBackup
        self.backup = KeyBackup(self, store_dir)
        self._upload_task = None
        # nio drops decrypted Olm messages it doesn't know; catch the secrets we asked for.
        if self.client.olm is not None:
            orig_handle = self.client.olm._handle_olm_event

            def handle_olm_event(sender, sender_key, payload):
                if payload.get("type") == "m.secret.send":
                    self.backup.on_secret_send(sender, sender_key, payload)
                    return None
                return orig_handle(sender, sender_key, payload)
            self.client.olm._handle_olm_event = handle_olm_event
        c.add_response_callback(self._on_sync, nio.SyncResponse)
        c.add_response_callback(self._on_sync_error, nio.SyncError)

    # ── helpers ────────────────────────────────────────────────────────────
    def spawn(self, coro) -> asyncio.Task:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._task_done)
        return task

    def _task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and task.exception():
            exc = task.exception()
            log.error("background task failed", exc_info=exc)
            self.ui.notice(f"Error: {exc}", error=True)

    def state(self, room_id: str) -> RoomState:
        st = self.rooms.get(room_id)
        if st is None:
            st = self.rooms[room_id] = RoomState(room_id)
        return st

    def name_of(self, room, user_id: str) -> str:
        name = None
        if room is not None:
            try:
                name = room.user_name(user_id)
            except Exception:
                name = None
        return sanitize(name or user_id, keep_newlines=False)

    def my_name(self) -> str:
        return self.user_id.split(":")[0].lstrip("@")

    def is_mention(self, room, body: str) -> bool:
        low = body.lower()
        names = {self.user_id.lower(), self.my_name().lower()}
        if room is not None:
            dn = room.user_name(self.user_id)
            if dn:
                names.add(dn.lower())
        return any(n and n in low for n in names)

    # ── sync loop ──────────────────────────────────────────────────────────
    async def run(self) -> None:
        sync_filter = {
            "room": {
                "timeline": {"limit": int(self.cfg.get("timeline_limit", 40))},
                "state": {"lazy_load_members": False},
            }
        }
        backoff = 2
        while not self.stopping:
            try:
                self.ui.set_connection("syncing…")
                await self.client.sync_forever(
                    timeout=30000, sync_filter=sync_filter, full_state=True,
                    set_presence="online",
                )
            except asyncio.CancelledError:
                raise
            except Exception as e:  # network down, TLS problems, etc.
                log.warning("sync failed", exc_info=True)
                self.ui.set_connection(f"offline: {type(e).__name__} — retrying in {backoff}s")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)
            else:
                backoff = 2

    async def close(self) -> None:
        self.stopping = True
        for t in list(self._tasks):
            t.cancel()
        try:
            await self.client.close()
        except Exception:
            pass

    async def _on_sync(self, resp: nio.SyncResponse) -> None:
        for room_id, info in resp.rooms.join.items():
            st = self.state(room_id)
            if st.prev_batch is None and not st.history_done:
                st.prev_batch = info.timeline.prev_batch
                if not info.timeline.limited and not self.initial_done:
                    st.history_done = info.timeline.prev_batch is None
        for room_id in resp.rooms.leave:
            self.rooms.pop(room_id, None)
        if not self.initial_done:
            self.initial_done = True
            for room_id, room in self.client.rooms.items():
                st = self.state(room_id)
                st.unread = room.unread_notifications or 0
                st.highlight = bool(room.unread_highlights)
            self.ui.on_initial_sync()
            if self.backup.has_key:
                self.spawn(self._startup_backup())
        self.ui.set_connection("connected")
        self.ui.refresh()

    async def _startup_backup(self) -> None:
        await self.backup.restore_all(quiet=True)
        await self.backup.upload_new_sessions()

    def schedule_backup_upload(self) -> None:
        if not self.backup.has_key or (self._upload_task and not self._upload_task.done()):
            return

        async def later():
            await asyncio.sleep(5)
            await self.backup.upload_new_sessions()
        self._upload_task = self.spawn(later())

    async def on_device_verified(self, user_id: str, device_id: str) -> None:
        """Called after an emoji verification succeeds."""
        if user_id != self.user_id:
            return
        # Our own session now trusts us: ask it for the backup key and missing room keys.
        if not self.backup.has_key:
            await self.backup.request_from_other_sessions()
        olm = self.client.olm
        seen = set()
        for st in self.rooms.values():
            for _msg, ev, _live in st.undecrypted:
                if ev.session_id in seen:
                    continue
                seen.add(ev.session_id)
                req = olm.outgoing_key_requests.pop(ev.session_id, None)
                if req is not None:
                    try:
                        olm.store.remove_outgoing_key_request(req)
                    except Exception:
                        pass
                self.spawn(self._request_key(ev))

    async def _on_sync_error(self, resp: nio.SyncError) -> None:
        self.ui.set_connection(f"sync error: {resp.message}")
        if resp.status_code in ("M_UNKNOWN_TOKEN",):
            self.ui.notice("The server no longer accepts this login. Quit and run: matrixc --login "
                           "(this keeps your session and its verification).", error=True)

    # ── incoming events ────────────────────────────────────────────────────
    async def _on_invite(self, room, event) -> None:
        if getattr(event, "state_key", None) == self.user_id and event.membership == "invite":
            self.ui.notice(f"Invitation to {sanitize(room.display_name)} from "
                           f"{event.sender} — Tab to it, then /accept or /decline")
            self.ui.refresh()

    async def _on_event(self, room, event) -> None:
        live = self.initial_done
        st = self.state(room.room_id)
        msg = self.event_to_msg(room, event, st, live)
        if msg is None:
            self.ui.refresh()
            return
        # Local echo: replace our pending message instead of showing it twice.
        tx = event.source.get("unsigned", {}).get("transaction_id")
        if tx:
            for m in reversed(st.msgs):
                if m.tx_id == tx:
                    m.event_id, m.pending, m.ts = msg.event_id, False, msg.ts
                    if m.event_id:
                        st.by_id[m.event_id] = m
                    self.ui.refresh()
                    return
        if msg.event_id and msg.event_id in st.by_id:
            return
        st.add(msg)
        self.ui.on_new_message(room.room_id, msg, live)
        self._maybe_auto_download(room.room_id, msg)

    # ── automatic attachment download ──────────────────────────────────────
    # Every attachment someone else sends is downloaded once — including ones
    # that arrived while matrixc was closed — and never again after a restart.
    def _load_handled(self) -> tuple[int, set[str]]:
        try:
            data = json.loads(self._handled_file.read_text())
            return int(data["since"]), set(data["ids"])
        except (OSError, ValueError, KeyError, TypeError):
            since = int(time.time() * 1000)     # first run: ignore older backlog
            self._save_handled(since, set())
            return since, set()

    def _save_handled(self, since: int, ids: set[str]) -> None:
        tmp = self._handled_file.with_suffix(".tmp")
        tmp.touch(mode=0o600)
        tmp.write_text(json.dumps({"since": since, "ids": sorted(ids)[-5000:]}))
        os.replace(tmp, self._handled_file)

    def _maybe_auto_download(self, room_id: str, msg: Msg) -> None:
        if (msg.attachment is None or msg.sender == self.user_id or not msg.event_id
                or msg.event_id in self._handled or msg.ts < self._handled_since):
            return
        self._handled.add(msg.event_id)
        self._save_handled(self._handled_since, self._handled)
        log.debug("auto-download %s in %s", msg.event_id, room_id)
        self.spawn(self.download_attachment(room_id, msg, ask=True))

    async def _on_typing(self, room, event) -> None:
        self.ui.refresh()

    async def _on_room_key(self, event) -> None:
        """A room key arrived: retry messages we could not decrypt."""
        await self.retry_undecrypted()

    async def retry_undecrypted(self) -> int:
        """Try again to decrypt every message we could not read. Returns how many worked."""
        fixed = 0
        for room_id, st in self.rooms.items():
            still = []
            for msg, ev, live in st.undecrypted:
                try:
                    dec = self.client.decrypt_event(ev)
                except Exception:
                    still.append((msg, ev, live))
                    continue
                fixed += 1
                room = self.client.rooms.get(room_id)
                new = self.event_to_msg(room, dec, st, live=False)
                if new is None:
                    msg.kind, msg.body = "info", "(decrypted: no displayable content)"
                    continue
                for attr in ("kind", "body", "reply_to", "attachment", "highlight", "unverified"):
                    setattr(msg, attr, getattr(new, attr))
                if msg.attachment is not None:
                    n = st.next_attachment
                    st.next_attachment += 1
                    msg.attachment["num"] = n
                    st.attachments[n] = msg
                    if not getattr(msg, "from_history", False):
                        self._maybe_auto_download(room_id, msg)
            st.undecrypted = still
        self.ui.refresh()
        return fixed

    def event_to_msg(self, room, ev, st: RoomState, live: bool) -> Msg | None:
        """Convert a nio event to a timeline Msg (or apply it to an existing one)."""
        src = getattr(ev, "source", {}) or {}
        content = src.get("content", {}) or {}
        rel = content.get("m.relates_to") or {}
        sender = getattr(ev, "sender", "") or ""
        ts = getattr(ev, "server_timestamp", 0) or int(time.time() * 1000)
        eid = getattr(ev, "event_id", None)
        who = self.name_of(room, sender)

        def info(text):
            return Msg(eid, sender, ts, "info", sanitize(text))

        # Edits replace the text of the original message.
        if rel.get("rel_type") == "m.replace" and isinstance(ev, (nio.RoomMessageText, nio.RoomMessageEmote,
                                                                  nio.RoomMessageNotice)):
            target = st.by_id.get(rel.get("event_id"))
            new = content.get("m.new_content") or {}
            if target is not None and target.sender == sender and ts >= target.edit_ts:
                target.body = sanitize(new.get("body", target.body))
                target.edited, target.edit_ts = True, ts
            return None

        if isinstance(ev, (nio.RoomMessageText, nio.RoomMessageEmote, nio.RoomMessageNotice)):
            kind = {nio.RoomMessageText: "text", nio.RoomMessageEmote: "emote",
                    nio.RoomMessageNotice: "notice"}[type(ev)]
            body = ev.body or ""
            reply_to = (rel.get("m.in_reply_to") or {}).get("event_id")
            if reply_to:
                body = _strip_reply_fallback(body)
            m = Msg(eid, sender, ts, kind, sanitize(body), reply_to=reply_to)
            m.highlight = sender != self.user_id and self.is_mention(room, body)
            m.unverified = bool(getattr(ev, "decrypted", False) and not getattr(ev, "verified", True))
            return m

        if isinstance(ev, (nio.RoomMessageMedia, nio.RoomEncryptedMedia)):
            inf = content.get("info") or {}
            name = content.get("filename") or ev.body or "attachment"
            att = {
                "event": ev,
                "name": sanitize(name, keep_newlines=False),
                "size": inf.get("size"),
                "mimetype": getattr(ev, "mimetype", None) or inf.get("mimetype"),
                "encrypted": isinstance(ev, nio.RoomEncryptedMedia),
                "path": None,
            }
            label = {"m.image": "image", "m.video": "video", "m.audio": "audio"}.get(
                content.get("msgtype"), "file")
            att["label"] = label
            return Msg(eid, sender, ts, "file", att["name"], attachment=att)

        if isinstance(ev, nio.StickerEvent):
            return info(f"{who} sent a sticker: {ev.body}")

        if isinstance(ev, nio.MegolmEvent):
            hint = "/restore-keys" if not self.backup.has_key else "checking key backup"
            m = Msg(eid, sender, ts, "undecryptable",
                    f"** can't decrypt yet: this session doesn't have the key ({hint}) **")
            st.undecrypted.append((m, ev, live))
            self.backup.want_session(st.room_id, ev.session_id)
            if (ev.session_id not in self._requested_keys
                    and ev.session_id not in self.client.outgoing_key_requests):
                self._requested_keys.add(ev.session_id)
                self.spawn(self._request_key(ev))
            return m

        if isinstance(ev, nio.RedactionEvent):
            target = st.by_id.get(ev.redacts)
            if target is not None:
                target.kind, target.body, target.attachment = "info", "(message deleted)", None
            for msgs in st.msgs:          # remove a redacted reaction
                for key, users in list(msgs.reactions.items()):
                    if isinstance(users, dict) and ev.redacts in users.values():
                        for u, rid in list(users.items()):
                            if rid == ev.redacts:
                                del users[u]
                        if not users:
                            del msgs.reactions[key]
            return None

        if isinstance(ev, nio.ReactionEvent):
            target = st.by_id.get(ev.reacts_to)
            if target is not None:
                target.reactions.setdefault(sanitize(ev.key, False), {})[sender] = eid
            return None

        if isinstance(ev, nio.RoomMemberEvent):
            if not self.cfg.get("show_membership_events", True):
                return None
            target = ev.state_key
            tname = sanitize((ev.content or {}).get("displayname") or target, False)
            prev = ev.prev_membership
            mem = ev.membership
            if mem == "join" and prev == "join":
                old = (ev.prev_content or {}).get("displayname")
                new = (ev.content or {}).get("displayname")
                if old != new:
                    return info(f"{old or target} is now known as {new or target}")
                return None
            text = {
                "join": f"{tname} joined",
                "invite": f"{who} invited {tname}",
                "leave": f"{tname} left" if sender == target else f"{who} removed {tname}",
                "ban": f"{who} banned {tname}",
            }.get(mem)
            if mem == "leave" and prev == "invite" and sender == target:
                text = f"{tname} declined the invitation"
            return info(text) if text else None

        if isinstance(ev, nio.RoomNameEvent):
            return info(f"{who} renamed the room to “{ev.name}”")
        if isinstance(ev, nio.RoomTopicEvent):
            return info(f"{who} set the topic: {ev.topic}")
        if isinstance(ev, nio.RoomEncryptionEvent):
            return info(f"{who} turned on end-to-end encryption")
        if isinstance(ev, nio.RoomMessageUnknown):
            body = content.get("body")
            return info(f"{who}: {body}") if body else None
        return None

    async def _request_key(self, ev) -> None:
        try:
            await self.client.request_room_key(ev)
        except Exception:
            log.info("room key request failed", exc_info=True)

    # ── history ────────────────────────────────────────────────────────────
    async def load_history(self, room_id: str) -> None:
        st = self.state(room_id)
        if st.loading or st.history_done or not st.prev_batch:
            if not st.prev_batch:
                st.history_done = True
            return
        st.loading = True
        self.ui.refresh()
        try:
            resp = await self.client.room_messages(
                room_id, start=st.prev_batch, limit=int(self.cfg.get("timeline_limit", 40)))
            if isinstance(resp, nio.RoomMessagesError):
                self.ui.notice(f"Could not load history: {resp.message}", room_id, error=True)
                return
            room = self.client.rooms.get(room_id)
            older = []
            for ev in reversed(resp.chunk):                 # oldest first
                eid = getattr(ev, "event_id", None)
                if eid and eid in st.by_id:
                    continue
                m = self.event_to_msg(room, ev, st, live=False)
                if m is not None:
                    m.from_history = True
                    older.append(m)
            for m in reversed(older):
                st.add(m, front=True)
            st.prev_batch = resp.end
            if not resp.chunk or not resp.end:
                st.history_done = True
        finally:
            st.loading = False
            self.ui.refresh()

    # ── sending ────────────────────────────────────────────────────────────
    async def _send(self, room_id: str, content: dict, echo: Msg | None = None) -> bool:
        tx = str(uuid.uuid4())
        if echo is not None:
            echo.tx_id = tx
            self.state(room_id).add(echo)
            self.ui.refresh()
        try:
            resp = await self.client.room_send(
                room_id, "m.room.message", content, tx_id=tx,
                ignore_unverified_devices=bool(self.cfg.get("send_to_unverified", True)),
            )
        except nio.OlmUnverifiedDeviceError as e:
            self._send_failed(room_id, echo, "this room has devices you have not verified "
                                             f"({e}). Use /devices and /trust, or /trustall.")
            return False
        except Exception as e:
            log.error("send failed", exc_info=True)
            self._send_failed(room_id, echo, str(e) or type(e).__name__)
            return False
        if not isinstance(resp, nio.RoomSendResponse):
            self._send_failed(room_id, echo, getattr(resp, "message", str(resp)))
            return False
        if echo is not None and echo.pending:
            echo.event_id, echo.pending = resp.event_id, False
            self.state(room_id).by_id[resp.event_id] = echo
        self.schedule_backup_upload()
        self.ui.refresh()
        return True

    def _send_failed(self, room_id: str, echo: Msg | None, why: str) -> None:
        if echo is not None:
            echo.pending = False
            echo.kind = "error"
            echo.body = f"(not sent) {echo.body}"
        self.ui.notice(f"Message not sent: {why}", room_id, error=True)

    def _echo(self, kind: str, body: str, attachment=None) -> Msg:
        return Msg(None, self.user_id, int(time.time() * 1000), kind, sanitize(body),
                   pending=True, attachment=attachment)

    async def send_text(self, room_id: str, text: str, emote: bool = False) -> None:
        content = {"msgtype": "m.emote" if emote else "m.text", "body": text}
        await self._send(room_id, content, self._echo("emote" if emote else "text", text))

    async def send_file(self, room_id: str, path: str) -> None:
        p = Path(os.path.expanduser(path))
        if not p.is_file():
            self.ui.notice(f"No such file: {p}", room_id, error=True)
            return
        room = self.client.rooms.get(room_id)
        encrypt = bool(room and room.encrypted)
        mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
        size = p.stat().st_size
        self.ui.notice(f"Uploading {p.name} ({human_size(size)}){' encrypted' if encrypt else ''}…",
                       room_id, transient=True)
        with open(p, "rb") as f:
            resp, keys = await self.client.upload(
                f, content_type=mime, filename=p.name, encrypt=encrypt, filesize=size)
        if not isinstance(resp, nio.UploadResponse):
            self.ui.notice(f"Upload failed: {getattr(resp, 'message', resp)}", room_id, error=True)
            return
        msgtype = FILE_MSGTYPES.get(mime.split("/")[0], "m.file")
        content = {
            "msgtype": msgtype,
            "body": p.name,
            "filename": p.name,
            "info": {"mimetype": mime, "size": size},
        }
        if encrypt:
            content["file"] = {"url": resp.content_uri, "mimetype": mime, **keys}
        else:
            content["url"] = resp.content_uri
        echo = self._echo("file", p.name, attachment={
            "event": None, "name": p.name, "size": size, "mimetype": mime,
            "encrypted": encrypt, "label": msgtype[2:], "path": str(p), "sent": True})
        await self._send(room_id, content, echo)

    async def send_typing(self, room_id: str, typing: bool) -> None:
        try:
            await self.client.room_typing(room_id, typing, timeout=8000)
        except Exception:
            log.debug("typing notice failed", exc_info=True)

    async def mark_read(self, room_id: str) -> None:
        st = self.state(room_id)
        last = next((m.event_id for m in reversed(st.msgs) if m.event_id and not m.pending), None)
        if not last or last == st.read_up_to:
            return
        st.read_up_to = last
        try:
            await self.client.room_read_markers(room_id, fully_read_event=last, read_event=last)
        except Exception:
            log.debug("read marker failed", exc_info=True)

    # ── attachments ────────────────────────────────────────────────────────
    async def download_attachment(self, room_id: str, msg: Msg, ask: bool) -> None:
        att = msg.attachment
        ev = att.get("event") if att else None
        if ev is None:
            self.ui.notice("That attachment cannot be downloaded.", room_id, error=True)
            return
        self.ui.notice(f"Downloading {att['name']}"
                       f"{' (' + human_size(att['size']) + ')' if att.get('size') else ''}…",
                       room_id, transient=True)
        resp = await self.client.download(mxc=ev.url)
        if isinstance(resp, nio.DownloadError):
            self.ui.notice(f"Download of {att['name']} failed: {resp.message}", room_id, error=True)
            return
        data = resp.body
        if isinstance(ev, nio.RoomEncryptedMedia):
            try:
                data = decrypt_attachment(data, ev.key["k"], ev.hashes["sha256"], ev.iv)
            except Exception as e:
                self.ui.notice(f"Could not decrypt {att['name']} (file may be corrupted "
                               f"or tampered with): {e}", room_id, error=True)
                return
        path = save_unique(Path(os.path.expanduser(self.cfg["download_dir"])),
                           safe_filename(att["name"], att.get("mimetype")), data)
        att["path"] = str(path)
        self.ui.refresh()
        if ask:
            self.ui.ask_keep_or_delete(room_id, msg, path, len(data))
        else:
            self.ui.notice(f"Saved {path}", room_id)

    # ── room management ────────────────────────────────────────────────────
    async def _check(self, resp, what: str, room_id=None) -> bool:
        if hasattr(resp, "status_code") and resp.__class__.__name__.endswith("Error"):
            self.ui.notice(f"{what} failed: {resp.message}", room_id, error=True)
            return False
        return True

    async def join(self, room: str, label: str | None = None) -> str | None:
        resp = await self.client.join(room)
        if await self._check(resp, f"Joining {label or room}"):
            self.ui.notice(f"Joined {label or room}", transient=True)
            return resp.room_id
        return None

    async def leave(self, room_id: str) -> None:
        resp = await self.client.room_leave(room_id)
        if await self._check(resp, "Leaving", room_id):
            self.rooms.pop(room_id, None)
            try:
                await self.client.room_forget(room_id)
            except Exception:
                pass
            self.ui.on_room_left(room_id)

    async def create_room(self, name: str, public: bool, encrypted: bool) -> str | None:
        resp = await self.client.room_create(
            name=name,
            visibility=nio.RoomVisibility.public if public else nio.RoomVisibility.private,
            preset=nio.RoomPreset.public_chat if public else nio.RoomPreset.private_chat,
            initial_state=[ENCRYPTION_STATE] if encrypted else [],
        )
        if await self._check(resp, "Creating room"):
            self.ui.notice(f"Created room “{name}”{' (encrypted)' if encrypted else ''}")
            return resp.room_id
        return None

    async def create_dm(self, user_id: str) -> str | None:
        resp = await self.client.room_create(
            is_direct=True, invite=[user_id], preset=nio.RoomPreset.trusted_private_chat,
            initial_state=[ENCRYPTION_STATE],
        )
        if await self._check(resp, f"Starting a chat with {user_id}"):
            self.ui.notice(f"Started an encrypted chat with {user_id}")
            return resp.room_id
        return None

    async def invite(self, room_id: str, user_id: str) -> None:
        resp = await self.client.room_invite(room_id, user_id)
        if await self._check(resp, f"Inviting {user_id}", room_id):
            self.ui.notice(f"Invited {user_id}", room_id)

    async def kick(self, room_id: str, user_id: str, reason: str | None) -> None:
        resp = await self.client.room_kick(room_id, user_id, reason)
        await self._check(resp, f"Removing {user_id}", room_id)

    async def set_state(self, room_id: str, etype: str, content: dict, what: str) -> None:
        resp = await self.client.room_put_state(room_id, etype, content)
        await self._check(resp, what, room_id)

    async def set_displayname(self, name: str) -> None:
        resp = await self.client.set_displayname(name)
        if await self._check(resp, "Changing display name"):
            self.ui.notice(f"Display name set to {name}")

    async def redact(self, room_id: str, event_id: str) -> None:
        resp = await self.client.room_redact(room_id, event_id)
        await self._check(resp, "Deleting message", room_id)

    async def react(self, room_id: str, event_id: str, key: str) -> None:
        content = {"m.relates_to": {"rel_type": "m.annotation", "event_id": event_id, "key": key}}
        try:
            resp = await self.client.room_send(room_id, "m.reaction", content,
                                               ignore_unverified_devices=True)
        except Exception as e:
            self.ui.notice(f"Reaction failed: {e}", room_id, error=True)
            return
        await self._check(resp, "Reaction", room_id)

    async def send_reply(self, room_id: str, target: Msg, text: str) -> None:
        quoted = "\n".join("> " + ln for ln in target.body.splitlines()[:3])
        body = f"> <{target.sender}> {quoted[2:]}\n\n{text}" if quoted else text
        content = {"msgtype": "m.text", "body": body,
                   "m.relates_to": {"m.in_reply_to": {"event_id": target.event_id}}}
        echo = self._echo("text", text)
        echo.reply_to = target.event_id
        await self._send(room_id, content, echo)

    async def send_edit(self, room_id: str, target: Msg, text: str) -> None:
        content = {
            "msgtype": "m.text",
            "body": f"* {text}",
            "m.new_content": {"msgtype": "m.text", "body": text},
            "m.relates_to": {"rel_type": "m.replace", "event_id": target.event_id},
        }
        if await self._send(room_id, content):
            target.body, target.edited = sanitize(text), True
            self.ui.refresh()

    # ── encryption / devices ───────────────────────────────────────────────
    def own_fingerprint(self) -> str:
        try:
            return self.client.olm.account.identity_keys["ed25519"]
        except Exception:
            return "(encryption not ready yet)"

    def devices_of(self, user_id: str) -> list:
        try:
            return [d for d in self.client.device_store.active_user_devices(user_id)]
        except Exception:
            return []

    def find_device(self, user_id: str, device_id: str):
        for d in self.devices_of(user_id):
            if d.device_id == device_id:
                return d
        return None

    async def refresh_devices(self, user_id: str) -> None:
        try:
            if self.client.olm and user_id not in self.client.olm.users_for_key_query:
                self.client.olm.users_for_key_query.add(user_id)
            await self.client.keys_query()
        except Exception:
            log.debug("keys_query failed", exc_info=True)

    async def export_keys(self, path: str, passphrase: str) -> None:
        await self.client.export_keys(os.path.expanduser(path), passphrase)
        self.ui.notice(f"Room keys exported to {path}")

    async def import_keys(self, path: str, passphrase: str) -> None:
        try:
            await self.client.import_keys(os.path.expanduser(path), passphrase)
        except Exception as e:
            self.ui.notice(f"Key import failed: {e}", error=True)
            return
        self.ui.notice(f"Room keys imported from {path}. Retrying undecryptable messages…")
        await self._on_room_key(None)


def _strip_reply_fallback(body: str) -> str:
    lines = body.split("\n")
    i = 0
    while i < len(lines) and lines[i].startswith(">"):
        i += 1
    if i and i < len(lines) and lines[i] == "":
        i += 1
    return "\n".join(lines[i:]) if i else body


def safe_filename(name: str, mimetype: str | None = None) -> str:
    """Turn an untrusted sender-supplied name into a harmless local filename."""
    name = sanitize(name or "", keep_newlines=False).replace("\\", "/")
    name = name.rsplit("/", 1)[-1].strip().lstrip(".")
    for bad in '<>:"|?*':
        name = name.replace(bad, "_")
    if not name:
        name = "attachment"
    stem, ext = os.path.splitext(name)
    if not ext and mimetype:
        ext = mimetypes.guess_extension(mimetype.split(";")[0].strip()) or ""
    stem = stem[:150] or "attachment"
    return stem + ext[:16]


def save_unique(folder: Path, name: str, data: bytes) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    stem, ext = os.path.splitext(name)
    for i in range(1000):
        path = folder / (name if i == 0 else f"{stem} ({i}){ext}")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return path
    raise OSError(f"Too many files named {name} in {folder}")
