"""Curses user interface: room list, timeline, status bar, input and commands."""

import asyncio
import collections
import curses
import logging
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

import nio

from . import config
from .backend import Backend, Msg, RoomState
from .editor import LineEditor
from .textutil import (fingerprint, human_size, pad, sanitize, str_width,
                       truncate, wrap)

log = logging.getLogger("matrixc")

HELP = """\
MATRIXC — KEYS
  Tab / Shift-Tab      next / previous room        Alt-1 … Alt-9   jump to room 1-9
  PgUp / PgDn          scroll (older messages load automatically)
  Up / Down            input history               Ctrl-L          redraw screen
  Ctrl-A/E/U/K/W       start / end / clear left / clear right / delete word
  F1                   this help                   Ctrl-C or /quit exit

ROOMS
  /join #room:server        join a room by alias or !id
  /create Name [--public] [--unencrypted]
                            create a room (private and encrypted by default)
  /dm @user:server          start an encrypted direct chat
  /invite @user:server      invite someone to this room
  /accept  /decline         answer the invitation you are viewing
  /leave                    leave this room
  /room N | name            switch to room number N or a name
  /topic text   /name text  set the room topic / room name
  /members                  list the people in this room
  /kick @user [reason]      remove someone from the room

MESSAGES
  text                      send a message  (start with // to send a leading /)
  /me waves                 send an action
  /reply [^N] text          reply to the last message (or the Nth most recent)
  /react [^N] emoji         react to the last message (or the Nth most recent)
  /edit text                change your last message
  /delete [^N]              delete your last message (or the Nth most recent)
  /history                  load older messages
  /nick Name                change your display name

FILES
  /upload ~/path/file.pdf   send a file (encrypted in encrypted rooms)
  /download N               download attachment number N  (shown as [file #N])
  Received attachments are downloaded automatically, then you are asked to
  [K]eep or [D]elete them. Download folder: /set download_dir ~/Downloads/matrixc

ENCRYPTION
  /verify                   verify this session with emoji, using your other
                            session (e.g. Element). Or accept the request when
                            Element asks ("Verify session"): press Y, compare
                            the emoji, press Y if they match.
  /verify DEVICE            verify with one specific session of yours
  /verify-cancel            stop a verification in progress
  /restore-keys             read older messages: get keys from your server-side key
                            backup. Happens automatically after /verify; or enter
                            your Security Key / Phrase when asked.
  /devices [@user]          list devices and their fingerprints
  /trust @user DEVICE       mark a device verified by hand (compare fingerprints first!)
  /untrust @user DEVICE     remove verification
  /blacklist @user DEVICE   never send keys to this device
  /trustall [@user]         trust every current device (of a user, or this room)
  /mydevice                 show this session's ID and fingerprint
  /export-keys FILE         save room keys to a file (encrypted with a passphrase)
  /import-keys FILE         load room keys exported from Element or another client

OTHER
  /set [option value]       show or change settings (saved to config.json)
  /logout confirm           permanently end this session (a new one must be verified)
"""

NICK_COLORS = [curses.COLOR_CYAN, curses.COLOR_GREEN, curses.COLOR_MAGENTA,
               curses.COLOR_YELLOW, curses.COLOR_BLUE, curses.COLOR_RED]


class UI:
    def __init__(self, stdscr, cfg: dict, creds: dict):
        self.scr = stdscr
        self.cfg = cfg
        self.creds = creds
        self.editor = LineEditor()
        self.backend = Backend(cfg, creds, self, config.STORE_DIR)
        self.current: str | None = None
        self.pending_switch: str | None = None
        self.system = RoomState("")              # messages shown when no room is open
        self.prompts: collections.deque = collections.deque()   # attachment decisions
        self.secret_future: asyncio.Future | None = None
        self.secret_label = ""
        self.overlay: list[tuple[str, int]] | None = None
        self.overlay_title = ""
        self.overlay_scroll = 0
        self.flash: tuple[str, bool, float] | None = None
        self.connection = "starting…"
        self.quit_event = asyncio.Event()
        self._draw_scheduled = False
        self._typing_sent = 0.0
        self.show_sidebar = True
        self.colors: dict[str, int] = {}

    # ── lifecycle ──────────────────────────────────────────────────────────
    async def main(self) -> None:
        self._init_curses()
        loop = asyncio.get_running_loop()
        loop.add_reader(sys.stdin.fileno(), self._on_stdin)
        loop.add_signal_handler(signal.SIGINT, self.quit)
        loop.add_signal_handler(signal.SIGTERM, self.quit)
        sync_task = asyncio.ensure_future(self.backend.run())
        self.notice("Connecting… Press F1 for help.")
        self.draw()
        try:
            await self.quit_event.wait()
        finally:
            loop.remove_reader(sys.stdin.fileno())
            sync_task.cancel()
            try:
                await sync_task
            except BaseException:
                pass
            await self.backend.close()

    def quit(self) -> None:
        self.quit_event.set()

    def _init_curses(self) -> None:
        curses.curs_set(1)
        self.scr.nodelay(True)
        self.scr.keypad(True)
        if curses.has_colors():
            curses.start_color()
            try:
                curses.use_default_colors()
                bg = -1
            except curses.error:
                bg = curses.COLOR_BLACK
            pairs = {
                "header": (curses.COLOR_WHITE, curses.COLOR_BLUE),
                "status": (curses.COLOR_BLACK, curses.COLOR_CYAN),
                "prompt": (curses.COLOR_BLACK, curses.COLOR_YELLOW),
                "error": (curses.COLOR_RED, bg),
                "info": (curses.COLOR_CYAN, bg),
                "hl": (curses.COLOR_YELLOW, bg),
                "invite": (curses.COLOR_GREEN, bg),
                "statuserr": (curses.COLOR_WHITE, curses.COLOR_RED),
            }
            n = 1
            for name, (fg, b) in pairs.items():
                curses.init_pair(n, fg, b)
                self.colors[name] = curses.color_pair(n)
                n += 1
            for i, fg in enumerate(NICK_COLORS):
                curses.init_pair(n, fg, bg)
                self.colors[f"nick{i}"] = curses.color_pair(n)
                n += 1

    def c(self, name: str) -> int:
        return self.colors.get(name, 0)

    # ── callbacks used by the backend ──────────────────────────────────────
    def refresh(self) -> None:
        if not self._draw_scheduled:
            self._draw_scheduled = True
            asyncio.get_running_loop().call_soon(self._scheduled_draw)

    def _scheduled_draw(self) -> None:
        self._draw_scheduled = False
        self.draw()

    def set_connection(self, text: str) -> None:
        self.connection = text
        self.refresh()

    def notice(self, text: str, room_id: str | None = None, error: bool = False,
               transient: bool = False) -> None:
        """Show a message in the status bar; unless transient, also log it in the timeline."""
        text = sanitize(text)
        if not transient:
            target = room_id if room_id is not None else self.current
            st = self.backend.state(target) if target else self.system
            st.add(Msg(None, "", int(time.time() * 1000), "error" if error else "info", text))
        self.flash = (text, error, time.monotonic())
        try:
            asyncio.get_running_loop().call_later(8, self.refresh)
        except RuntimeError:
            pass
        self.refresh()

    def on_initial_sync(self) -> None:
        rooms = self.room_list()
        if self.current is None and rooms:
            self.switch_to(rooms[0][0].room_id)
        if not rooms:
            self.notice("You are not in any rooms yet. Try /join #room:server or /dm @user:server")
        self.refresh()

    def on_new_message(self, room_id: str, msg: Msg, live: bool) -> None:
        if live and msg.sender != self.backend.user_id and msg.kind not in ("info",):
            st = self.backend.state(room_id)
            if room_id != self.current:
                st.unread += 1
                st.highlight = st.highlight or msg.highlight
            elif self.cfg.get("send_read_receipts", True):
                self.backend.spawn(self.backend.mark_read(room_id))
            room = self.backend.client.rooms.get(room_id)
            is_dm = room is not None and room.member_count <= 2
            if self.cfg.get("bell", True) and (msg.highlight or (is_dm and room_id != self.current)):
                curses.beep()
        self.refresh()

    def on_room_left(self, room_id: str) -> None:
        if self.current == room_id:
            self.current = None
            rooms = self.room_list()
            if rooms:
                self.switch_to(rooms[0][0].room_id)
        self.refresh()

    def ask_keep_or_delete(self, room_id: str, msg: Msg, path: Path, size: int) -> None:
        msg.attachment["status"] = "waiting"
        self.prompts.append({"kind": "file", "room_id": room_id, "msg": msg, "path": path, "size": size})
        curses.beep()
        self.refresh()

    # ── verification callbacks ─────────────────────────────────────────────
    def verification_request(self, v) -> None:
        self.prompts.appendleft({"kind": "verify_request", "v": v})
        curses.beep()
        self.refresh()

    def verification_show_sas(self, v) -> None:
        self.prompts = collections.deque(p for p in self.prompts if p.get("v") is not v)
        self.prompts.appendleft({"kind": "sas", "v": v})
        self.overlay = None
        curses.beep()
        self.refresh()

    def verification_changed(self, v) -> None:
        def stale(p):
            if p.get("v") is not v:
                return False
            if not v.active:
                return True
            return (p["kind"] == "verify_request" and v.state != "requested"
                    or p["kind"] == "sas" and v.state != "keys")
        self.prompts = collections.deque(p for p in self.prompts if not stale(p))
        self.refresh()

    def _device_label(self, user_id: str, device_id: str | None) -> str:
        dev = self.backend.find_device(user_id, device_id) if device_id else None
        name = sanitize(dev.display_name, False) if dev is not None and dev.display_name else ""
        who = "your session" if user_id == self.backend.user_id else user_id
        return f"{who} {device_id or ''}{' (' + name + ')' if name else ''}".strip()

    async def ask_secret(self, label: str) -> str | None:
        if self.secret_future is not None:
            self.notice("Already waiting for a passphrase.", error=True)
            return None
        self.secret_future = asyncio.get_running_loop().create_future()
        self.secret_label = label
        self.editor.clear()
        self.editor.mask = True
        self.refresh()
        try:
            return await self.secret_future
        finally:
            self.secret_future = None
            self.editor.mask = False
            self.editor.clear()
            self.refresh()

    # ── rooms ──────────────────────────────────────────────────────────────
    def room_list(self) -> list[tuple[object, bool]]:
        c = self.backend.client
        key = lambda r: sanitize(r.display_name, False).lower()  # noqa: E731
        inv = sorted(c.invited_rooms.values(), key=key)
        joined = sorted(c.rooms.values(), key=key)
        return [(r, True) for r in inv] + [(r, False) for r in joined]

    def current_room(self):
        c = self.backend.client
        if self.current in c.rooms:
            return c.rooms[self.current], False
        if self.current in c.invited_rooms:
            return c.invited_rooms[self.current], True
        return None, False

    def switch_to(self, room_id: str) -> None:
        if self.current and self.current != room_id:
            self._stop_typing()
        self.current = room_id
        st = self.backend.state(room_id)
        st.unread = 0
        st.highlight = False
        st.scroll = 0
        if room_id in self.backend.client.rooms:
            if self.cfg.get("send_read_receipts", True):
                self.backend.spawn(self.backend.mark_read(room_id))
            if len(st.msgs) < 15 and not st.history_done:
                self.backend.spawn(self.backend.load_history(room_id))
        self.refresh()

    def cycle_room(self, step: int) -> None:
        rooms = self.room_list()
        if not rooms:
            return
        ids = [r.room_id for r, _ in rooms]
        i = ids.index(self.current) if self.current in ids else -1
        self.switch_to(ids[(i + step) % len(ids)])

    def room_by_number(self, n: int) -> None:
        rooms = self.room_list()
        if 1 <= n <= len(rooms):
            self.switch_to(rooms[n - 1][0].room_id)

    # ── input ──────────────────────────────────────────────────────────────
    def _on_stdin(self) -> None:
        while True:
            try:
                key = self.scr.get_wch()
            except curses.error:
                break
            try:
                self.handle_key(key)
            except Exception as e:
                log.exception("key handling failed")
                self.notice(f"Error: {e}", error=True)
        self.draw()

    def handle_key(self, key) -> None:
        if key == curses.KEY_RESIZE:
            curses.update_lines_cols()
            self.scr.clear()
            return
        if self.overlay is not None:
            if key in (curses.KEY_PPAGE, curses.KEY_UP):
                self.overlay_scroll = max(0, self.overlay_scroll - (10 if key == curses.KEY_PPAGE else 1))
            elif key in (curses.KEY_NPAGE, curses.KEY_DOWN):
                self.overlay_scroll += 10 if key == curses.KEY_NPAGE else 1
            else:
                self.overlay = None
            return
        if key == "\x1b":
            try:
                nxt = self.scr.get_wch()
            except curses.error:
                nxt = None
            if nxt is None:
                if self.secret_future is not None and not self.secret_future.done():
                    self.secret_future.set_result(None)
                return
            if isinstance(nxt, str) and nxt.isdigit():
                self.room_by_number(int(nxt) or 10)
            return
        if key in (curses.KEY_PPAGE, curses.KEY_NPAGE):
            self.scroll(key == curses.KEY_PPAGE)
            return
        if key == "\t":
            self.cycle_room(1)
            return
        if key == curses.KEY_BTAB:
            self.cycle_room(-1)
            return
        if key == "\x0c":
            self.scr.clear()
            return
        if key == curses.KEY_F1:
            self.show_overlay("Help", HELP)
            return
        if self.prompts:
            self.answer_prompt(key)
            return
        result = self.editor.handle(key)
        if result == "submit":
            self.submit()
        elif result == "changed":
            self._maybe_typing()

    def answer_prompt(self, key) -> None:
        p = self.prompts[0]
        k = key.lower() if isinstance(key, str) else None
        if p["kind"] in ("verify_request", "sas"):
            if k not in ("y", "n"):
                curses.beep()
                return
            self.prompts.popleft()
            v, vm = p["v"], self.backend.verifier
            if p["kind"] == "verify_request":
                if k == "y":
                    self.backend.spawn(vm.accept_request(v))
                else:
                    self.backend.spawn(vm.cancel(v, "m.user", "Declined", notify=False))
                    self.flash = ("Verification declined", False, time.monotonic())
            else:
                self.backend.spawn(vm.confirm(v, k == "y"))
            return
        if k not in ("k", "d"):
            curses.beep()
            return
        self.prompts.popleft()
        room_id, msg, path = p["room_id"], p["msg"], p["path"]
        if key.lower() == "d":
            try:
                os.remove(path)
                msg.attachment["status"] = "deleted"
                msg.attachment["path"] = None
                self.flash = (f"Deleted {path.name}", False, time.monotonic())
            except FileNotFoundError:
                msg.attachment["status"] = "deleted"
            except OSError as e:
                msg.attachment["status"] = "kept"
                self.notice(f"Could not delete {path}: {e}", room_id, error=True)
        else:
            msg.attachment["status"] = "kept"
            self.flash = (f"Kept {path}", False, time.monotonic())

    def scroll(self, up: bool) -> None:
        if not self.current:
            return
        st = self.backend.state(self.current)
        page = max(1, self._msg_height() - 2)
        st.scroll = st.scroll + page if up else max(0, st.scroll - page)
        if st.scroll == 0 and self.cfg.get("send_read_receipts", True):
            self.backend.spawn(self.backend.mark_read(self.current))

    def _maybe_typing(self) -> None:
        if not self.cfg.get("send_typing", True) or self.current not in self.backend.client.rooms:
            return
        text = self.editor.text
        if not text or text.startswith("/") or self.editor.mask:
            self._stop_typing()
            return
        now = time.monotonic()
        if now - self._typing_sent > 5:
            self._typing_sent = now
            self.backend.spawn(self.backend.send_typing(self.current, True))

    def _stop_typing(self) -> None:
        if self._typing_sent and self.current in self.backend.client.rooms:
            self.backend.spawn(self.backend.send_typing(self.current, False))
        self._typing_sent = 0.0

    def submit(self) -> None:
        if self.secret_future is not None:
            line = self.editor.submit()
            if not self.secret_future.done():
                self.secret_future.set_result(line)
            return
        line = self.editor.submit()
        if not line.strip():
            return
        self._stop_typing()
        if line.startswith("/") and not line.startswith("//"):
            self.backend.spawn(self.command(line))
            return
        if line.startswith("//"):
            line = line[1:]
        room_id = self._joined_room()
        if room_id:
            self.backend.state(room_id).scroll = 0
            self.backend.spawn(self.backend.send_text(room_id, line))

    def _joined_room(self) -> str | None:
        if self.current in self.backend.client.rooms:
            return self.current
        if self.current in self.backend.client.invited_rooms:
            self.notice("Accept the invitation first: /accept", error=True)
        else:
            self.notice("Open a room first (Tab, /room N, /join).", error=True)
        return None

    # ── commands ───────────────────────────────────────────────────────────
    async def command(self, line: str) -> None:
        name, _, rest = line[1:].partition(" ")
        name, rest = name.lower(), rest.strip()
        handler = getattr(self, "cmd_" + name.replace("-", "_"), None)
        aliases = {"j": "join", "part": "leave", "r": "room", "go": "room", "query": "dm",
                   "msg": "dm", "exit": "quit", "q": "quit", "who": "members", "names": "members",
                   "redact": "delete", "more": "history", "fingerprint": "mydevice",
                   "send": "upload", "h": "help", "?": "help"}
        if handler is None and name in aliases:
            handler = getattr(self, "cmd_" + aliases[name])
        if handler is None:
            self.notice(f"Unknown command /{name}. Press F1 or type /help.", error=True)
            return
        await handler(rest)
        self.refresh()

    async def cmd_help(self, rest):
        self.show_overlay("Help", HELP)

    async def cmd_quit(self, rest):
        self.quit()

    async def cmd_join(self, rest):
        if not rest:
            return self.notice("Usage: /join #room:server", error=True)
        room_id = await self.backend.join(rest.split()[0])
        if room_id:
            self.pending_switch = room_id

    async def cmd_leave(self, rest):
        room_id = self._joined_room()
        if room_id:
            await self.backend.leave(room_id)

    async def cmd_create(self, rest):
        words = rest.split()
        public = "--public" in words
        encrypted = "--unencrypted" not in words and "--plain" not in words
        name = " ".join(w for w in words if not w.startswith("--"))
        if not name:
            return self.notice("Usage: /create Room Name [--public] [--unencrypted]", error=True)
        room_id = await self.backend.create_room(name, public, encrypted)
        if room_id:
            self.pending_switch = room_id

    async def cmd_dm(self, rest):
        user = rest.split()[0] if rest else ""
        if not user.startswith("@") or ":" not in user:
            return self.notice("Usage: /dm @user:server", error=True)
        room_id = await self.backend.create_dm(user)
        if room_id:
            self.pending_switch = room_id

    async def cmd_invite(self, rest):
        room_id = self._joined_room()
        if room_id and rest:
            await self.backend.invite(room_id, rest.split()[0])
        elif room_id:
            self.notice("Usage: /invite @user:server", error=True)

    async def cmd_kick(self, rest):
        room_id = self._joined_room()
        if not room_id or not rest:
            return self.notice("Usage: /kick @user:server [reason]", error=True) if room_id else None
        user, _, reason = rest.partition(" ")
        await self.backend.kick(room_id, user, reason or None)

    async def cmd_accept(self, rest):
        room, invited = self.current_room()
        if not invited:
            return self.notice("Select an invitation first (shown in green with +).", error=True)
        room_id = await self.backend.join(room.room_id, sanitize(room.display_name, False))
        if room_id:
            self.pending_switch = room_id

    async def cmd_decline(self, rest):
        room, invited = self.current_room()
        if not invited:
            return self.notice("Select an invitation first (shown in green with +).", error=True)
        await self.backend.client.room_leave(room.room_id)
        self.current = None
        self.on_room_left(room.room_id)

    async def cmd_room(self, rest):
        if rest.isdigit():
            return self.room_by_number(int(rest))
        rooms = self.room_list()
        for r, _ in rooms:
            if rest and rest.lower() in sanitize(r.display_name, False).lower():
                return self.switch_to(r.room_id)
        self.notice(f"No room matching “{rest}”. Use the number from the room list.", error=True)

    async def cmd_rooms(self, rest):
        lines = []
        for i, (r, inv) in enumerate(self.room_list(), 1):
            flag = "invite" if inv else ("encrypted" if r.encrypted else "not encrypted")
            lines.append(f"{i:>3}  {sanitize(r.display_name, False)}  ({flag})  {r.room_id}")
        self.show_overlay("Rooms", "\n".join(lines) or "No rooms.")

    async def cmd_topic(self, rest):
        room_id = self._joined_room()
        if room_id:
            await self.backend.set_state(room_id, "m.room.topic", {"topic": rest}, "Setting topic")

    async def cmd_name(self, rest):
        room_id = self._joined_room()
        if room_id and rest:
            await self.backend.set_state(room_id, "m.room.name", {"name": rest}, "Renaming room")

    async def cmd_nick(self, rest):
        if rest:
            await self.backend.set_displayname(rest)

    async def cmd_me(self, rest):
        room_id = self._joined_room()
        if room_id and rest:
            await self.backend.send_text(room_id, rest, emote=True)

    async def cmd_upload(self, rest):
        room_id = self._joined_room()
        path = rest.strip().strip("'\"")
        if room_id and path:
            await self.backend.send_file(room_id, path)
        elif room_id:
            self.notice("Usage: /upload ~/path/to/file", error=True)

    async def cmd_download(self, rest):
        room_id = self._joined_room()
        if not room_id:
            return
        st = self.backend.state(room_id)
        try:
            msg = st.attachments[int(rest.lstrip("#"))]
        except (ValueError, KeyError):
            return self.notice("Usage: /download N   (N is the number in [file #N])", error=True)
        await self.backend.download_attachment(room_id, msg, ask=True)

    async def cmd_history(self, rest):
        room_id = self._joined_room()
        if room_id:
            await self.backend.load_history(room_id)

    async def cmd_members(self, rest):
        room, _ = self.current_room()
        if room is None:
            return
        lines = []
        for uid, user in sorted(room.users.items(), key=lambda kv: (kv[1].display_name or kv[0]).lower()):
            pl = room.power_levels.get_user_level(uid) if hasattr(room, "power_levels") else 0
            role = " (admin)" if pl >= 100 else " (moderator)" if pl >= 50 else ""
            lines.append(f"  {sanitize(user.display_name or uid, False)}  {uid}{role}")
        invited = getattr(room, "invited_users", {}) or {}
        if invited:
            lines.append("")
            lines.append("Invited:")
            lines += [f"  {uid}" for uid in invited]
        self.show_overlay(f"Members of {sanitize(room.display_name, False)} ({len(room.users)})",
                          "\n".join(lines))

    # reply / react / edit / delete target selection
    def _target(self, rest: str, mine: bool | None):
        room_id = self._joined_room()
        if not room_id:
            return None, None, rest
        st = self.backend.state(room_id)
        n = None
        if rest.startswith("^"):
            num, _, rest = rest[1:].partition(" ")
            if not num.isdigit():
                self.notice("Use ^N where N is a number, e.g. /reply ^2 hello", error=True)
                return None, None, rest
            n = int(num)
        candidates = [m for m in reversed(st.msgs)
                      if m.event_id and not m.pending and m.kind in ("text", "emote", "notice", "file")]
        if n is not None:
            target = candidates[n - 1] if 0 < n <= len(candidates) else None
        else:
            me = self.backend.user_id
            target = next((m for m in candidates if (m.sender == me) == mine), None) \
                if mine is not None else (candidates[0] if candidates else None)
        if target is None:
            self.notice("No matching message found.", error=True)
        return room_id, target, rest.strip()

    async def cmd_reply(self, rest):
        room_id, target, text = self._target(rest, mine=False)
        if target and text:
            await self.backend.send_reply(room_id, target, text)

    async def cmd_react(self, rest):
        room_id, target, key = self._target(rest, mine=False)
        if target and key:
            await self.backend.react(room_id, target.event_id, key.split()[0])

    async def cmd_edit(self, rest):
        room_id, target, text = self._target(rest, mine=True)
        if target and text:
            if target.sender != self.backend.user_id or target.kind != "text":
                return self.notice("You can only edit your own text messages.", error=True)
            await self.backend.send_edit(room_id, target, text)

    async def cmd_delete(self, rest):
        room_id, target, _ = self._target(rest, mine=True)
        if target:
            await self.backend.redact(room_id, target.event_id)

    # encryption
    async def cmd_mydevice(self, rest):
        b = self.backend
        self.show_overlay("This session", "\n".join([
            f"User:         {b.user_id}",
            f"Session ID:   {b.device_id}",
            f"Fingerprint:  {fingerprint(b.own_fingerprint())}",
            "",
            "To verify this session from another client, compare the session ID and",
            "fingerprint above with what that client shows for this session.",
        ]))

    async def cmd_devices(self, rest):
        b = self.backend
        if rest:
            users = [rest.split()[0]]
            await b.refresh_devices(users[0])
        else:
            room, _ = self.current_room()
            users = sorted(room.users) if room is not None else [b.user_id]
        lines = []
        for uid in users:
            devs = b.devices_of(uid)
            lines.append(uid)
            if uid == b.user_id:
                lines.append(f"  this session  {b.device_id:<12}  {fingerprint(b.own_fingerprint())}")
            for d in devs:
                if uid == b.user_id and d.device_id == b.device_id:
                    continue
                status = "verified" if d.verified else "BLACKLISTED" if d.blacklisted else "unverified"
                dn = sanitize(d.display_name or "", False)
                lines.append(f"  {status:<12}  {d.device_id:<12}  {fingerprint(d.ed25519)}  {dn}")
            if not devs and uid != b.user_id:
                lines.append("  (no devices known — they may not have encryption set up)")
            lines.append("")
        lines.append("Verify: compare the fingerprint with the one shown on that device, then")
        lines.append("        /trust @user:server DEVICEID")
        self.show_overlay("Devices", "\n".join(lines))

    def _device_args(self, rest):
        parts = rest.split()
        if len(parts) != 2:
            self.notice("Usage: /trust @user:server DEVICEID", error=True)
            return None
        dev = self.backend.find_device(parts[0], parts[1])
        if dev is None:
            self.notice(f"Unknown device {parts[1]} for {parts[0]}. See /devices {parts[0]}", error=True)
        return dev

    async def cmd_verify(self, rest):
        b = self.backend
        parts = rest.split()
        if parts and parts[0].startswith("@"):
            user, devices = parts[0], parts[1:]
        else:
            user, devices = b.user_id, parts
        await b.refresh_devices(user)
        if not devices:
            devices = [d.device_id for d in b.devices_of(user)
                       if d.device_id != b.device_id and not d.blacklisted]
        else:
            unknown = [d for d in devices if b.find_device(user, d) is None]
            if unknown:
                return self.notice(f"Unknown device {', '.join(unknown)} for {user}. See /devices {user}",
                                   error=True)
        if user != b.user_id:
            self.notice("Note: Element verifies other people through a direct chat, which matrixc "
                        "does not support; this only works if their client accepts device requests.")
        await b.verifier.request(user, devices)

    async def cmd_restore_keys(self, rest):
        bk = self.backend.backup
        if bk.has_key and not rest:
            self.notice("Downloading message keys from your key backup…", transient=True)
            await bk.restore_all()
            await bk.upload_new_sessions()
            return
        secret = rest.strip() or await self.ask_secret(
            "Security Key or Security Phrase (leave empty to ask your other sessions): ")
        if secret is None:
            return self.notice("Cancelled.")
        if not secret.strip():
            await bk.request_from_other_sessions()
            return self.notice("Asked your other sessions for the backup key. This works once this "
                               "session is verified (/verify) and one of them is online.")
        self.notice("Checking the Security Key…", transient=True)
        try:
            await bk.unlock_with_security_key(secret)
        except Exception as e:
            log.exception("restore failed")
            self.notice(f"Restoring keys failed: {e}", error=True)

    async def cmd_verify_cancel(self, rest):
        v = self.backend.verifier.active()
        if v is None:
            return self.notice("No verification in progress.")
        await self.backend.verifier.cancel(v)

    async def cmd_trust(self, rest):
        dev = self._device_args(rest)
        if dev:
            self.backend.client.verify_device(dev)
            self.notice(f"Verified {dev.user_id} {dev.device_id}")

    async def cmd_untrust(self, rest):
        dev = self._device_args(rest)
        if dev:
            self.backend.client.unverify_device(dev)
            self.backend.client.unblacklist_device(dev)
            self.notice(f"{dev.user_id} {dev.device_id} is now unverified")

    async def cmd_blacklist(self, rest):
        dev = self._device_args(rest)
        if dev:
            self.backend.client.blacklist_device(dev)
            self.notice(f"Blacklisted {dev.user_id} {dev.device_id}: it will no longer get room keys")

    async def cmd_trustall(self, rest):
        b = self.backend
        if rest:
            users = [rest.split()[0]]
            await b.refresh_devices(users[0])
        else:
            room, _ = self.current_room()
            if room is None:
                return
            users = list(room.users)
        n = 0
        for uid in users:
            for d in b.devices_of(uid):
                if not d.verified and not d.blacklisted and d.device_id != b.device_id:
                    b.client.verify_device(d)
                    n += 1
        self.notice(f"Trusted {n} device(s) without checking fingerprints.")

    async def cmd_export_keys(self, rest):
        if not rest:
            return self.notice("Usage: /export-keys ~/matrix-keys.txt", error=True)
        pw = await self.ask_secret("New passphrase for the key file (Esc cancels): ")
        if not pw:
            return self.notice("Export cancelled.")
        pw2 = await self.ask_secret("Type the passphrase again: ")
        if pw != pw2:
            return self.notice("Passphrases did not match. Export cancelled.", error=True)
        await self.backend.export_keys(rest.strip("'\""), pw)

    async def cmd_import_keys(self, rest):
        path = os.path.expanduser(rest.strip("'\""))
        if not rest or not os.path.isfile(path):
            return self.notice("Usage: /import-keys ~/element-keys.txt", error=True)
        pw = await self.ask_secret("Passphrase for the key file (Esc cancels): ")
        if not pw:
            return self.notice("Import cancelled.")
        await self.backend.import_keys(path, pw)

    async def cmd_set(self, rest):
        if not rest:
            lines = [f"  {k:<24} {v}" for k, v in sorted(self.cfg.items())]
            lines += ["", "Change with: /set option value   (true/false for on/off options)"]
            return self.show_overlay("Settings", "\n".join(lines))
        key, _, value = rest.partition(" ")
        if key not in config.DEFAULTS:
            return self.notice(f"Unknown setting {key}. Type /set to list settings.", error=True)
        default = config.DEFAULTS[key]
        value = value.strip()
        if isinstance(default, bool):
            if value.lower() not in ("true", "false", "on", "off", "yes", "no"):
                return self.notice(f"{key} must be true or false", error=True)
            new = value.lower() in ("true", "on", "yes")
        elif isinstance(default, int):
            if not value.isdigit():
                return self.notice(f"{key} must be a number", error=True)
            new = int(value)
        else:
            new = value or None
        self.cfg[key] = new
        config.save_config(self.cfg)
        note = " (takes effect after restart)" if key in ("homeserver", "ssl_verify", "ca_file") else ""
        self.notice(f"{key} = {new}{note}")

    async def cmd_logout(self, rest):
        if rest.strip().lower() != "confirm":
            return self.notice("/logout permanently ends this session: the server forgets it and a new "
                               "session must be verified again. To continue, type: /logout confirm   "
                               "(to just re-enter your password later, use matrixc --login)", error=True)
        resp = await self.backend.client.logout()
        if isinstance(resp, nio.LogoutError):
            self.notice(f"Logout failed: {resp.message}", error=True)
            return
        config.delete_credentials()
        self.quit()

    # ── drawing ────────────────────────────────────────────────────────────
    def show_overlay(self, title: str, text: str) -> None:
        self.overlay_title = title
        self.overlay = [(sanitize(ln, False), 0) for ln in text.split("\n")]
        self.overlay_scroll = 0
        self.refresh()

    def put(self, y: int, x: int, text: str, attr: int = 0, width: int | None = None) -> int:
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return x
        maxw = (w - x) if width is None else min(width, w - x)
        if y == h - 1:
            maxw = min(maxw, w - x - 1)     # never write the bottom-right cell
        text = truncate(text, maxw, "")
        try:
            self.scr.addstr(y, x, text, attr)
        except curses.error:
            pass
        return x + str_width(text)

    def _sidebar_width(self) -> int:
        _, w = self.scr.getmaxyx()
        if w < 70 or not self.show_sidebar:
            return 0
        return min(30, max(18, w // 5))

    def _msg_height(self) -> int:
        h, _ = self.scr.getmaxyx()
        return max(1, h - 3)

    def draw(self) -> None:
        if self.pending_switch and self.pending_switch in self.backend.client.rooms:
            room_id, self.pending_switch = self.pending_switch, None
            self.switch_to(room_id)
        if self.current is None or (self.current not in self.backend.client.rooms
                                    and self.current not in self.backend.client.invited_rooms):
            rooms = self.room_list()
            if rooms and self.backend.initial_done:
                self.current = None
                self.switch_to(rooms[0][0].room_id)
        try:
            self.scr.erase()
            h, w = self.scr.getmaxyx()
            if h < 6 or w < 30:
                self.put(0, 0, "Window too small")
                self.scr.refresh()
                return
            sw = self._sidebar_width()
            if sw:
                self.draw_sidebar(sw, h - 2)
            mx = sw + 1 if sw else 0
            mw = w - mx
            if self.prompts and self.prompts[0]["kind"] == "sas":
                self.draw_sas(self.prompts[0]["v"], mx, mw, h - 2)
            elif self.overlay is not None:
                self.draw_overlay(mx, mw, h - 2)
            else:
                self.draw_header(mx, mw)
                self.draw_messages(mx, mw, 1, h - 3)
            self.draw_status(h - 2, w)
            self.draw_input(h - 1, w)
            self.scr.refresh()
        except curses.error:
            log.debug("draw failed", exc_info=True)

    def draw_sidebar(self, sw: int, height: int) -> None:
        self.put(0, 0, pad(" Rooms", sw), self.c("header") | curses.A_BOLD)
        for y in range(0, height):
            self.put(y, sw, "│", curses.A_DIM)
        rooms = self.room_list()
        y = 1
        for i, (room, invited) in enumerate(rooms, 1):
            if y >= height:
                break
            st = self.backend.state(room.room_id)
            name = sanitize(room.display_name, False)
            badge = ""
            if invited:
                badge = " +"
            elif st.unread:
                badge = f" {st.unread}"
            label = f"{i:>2} {name}"
            line = pad(label, sw - str_width(badge)) + badge
            attr = 0
            if invited:
                attr = self.c("invite") | curses.A_BOLD
            elif st.highlight:
                attr = self.c("hl") | curses.A_BOLD
            elif st.unread:
                attr = curses.A_BOLD
            if room.room_id == self.current:
                attr |= curses.A_REVERSE
            self.put(y, 0, line, attr, sw)
            y += 1

    def draw_header(self, x: int, w: int) -> None:
        room, invited = self.current_room()
        if room is None:
            text = " matrixc"
        elif invited:
            text = f" Invitation: {sanitize(room.display_name, False)}"
        else:
            enc = " [E2EE]" if room.encrypted else " [not encrypted]"
            topic = sanitize(room.topic or "", False)
            text = (f" {sanitize(room.display_name, False)}{enc}  {room.member_count} members"
                    + (f" — {topic}" if topic else ""))
        if not self._sidebar_width() and room is not None:
            ids = [r.room_id for r, _ in self.room_list()]
            if self.current in ids:
                text = f" [{ids.index(self.current) + 1}/{len(ids)}]" + text
        self.put(0, x, pad(text, w), self.c("header") | curses.A_BOLD)

    def draw_messages(self, x: int, w: int, top: int, height: int) -> None:
        room, invited = self.current_room()
        if invited:
            inviter = getattr(room, "inviter", None) or "someone"
            lines = [
                f"You have been invited to {sanitize(room.display_name, False)} by {inviter}.",
                "",
                "Type /accept to join, or /decline to refuse.",
            ]
            for i, ln in enumerate(lines):
                self.put(top + 1 + i, x + 2, ln, self.c("invite") if i == 0 else 0)
            return
        st = self.backend.state(self.current) if room is not None else self.system
        rendered = self.render_room(room, st, w - 1)
        max_scroll = max(0, len(rendered) - height)
        st.scroll = min(st.scroll, max_scroll)
        end = len(rendered) - st.scroll
        start = max(0, end - height)
        if room is not None and start == 0 and not st.history_done and not st.loading \
                and self.backend.initial_done:
            self.backend.spawn(self.backend.load_history(st.room_id))
        visible = rendered[start:end]
        y = top + height - len(visible) if st.scroll == 0 else top
        if st.loading and start == 0:
            self.put(top, x + 1, "loading older messages…", curses.A_DIM)
        for segs in visible:
            cx = x + 1
            for text, attr in segs:
                cx = self.put(y, cx, text, attr, x + w - cx)
            y += 1
        if st.scroll:
            label = f" ↓ {st.scroll} more lines below — PgDn "
            self.put(top + height - 1, x + max(0, w - str_width(label) - 1), label, self.c("status"))

    def nick_attr(self, user_id: str) -> int:
        if user_id == self.backend.user_id:
            return curses.A_BOLD
        return self.c(f"nick{sum(map(ord, user_id)) % len(NICK_COLORS)}") | curses.A_BOLD

    def render_room(self, room, st: RoomState, width: int) -> list[list[tuple[str, int]]]:
        out: list[list[tuple[str, int]]] = []
        last_day = None
        fmt = "%H:%M" if self.cfg.get("clock_24h", True) else "%I:%M"
        dim = curses.A_DIM
        for m in st.msgs:
            dt = datetime.fromtimestamp(m.ts / 1000)
            day = dt.date()
            if day != last_day:
                label = f" {dt.strftime('%A, %B')} {dt.day}, {dt.year} "
                side = max(0, (width - str_width(label)) // 2)
                out.append([("─" * side + label + "─" * side, dim)])
                last_day = day
            t = dt.strftime(fmt) + " "
            indent = " " * str_width(t)
            body_w = max(10, width - str_width(t))
            who = self.backend.name_of(room, m.sender) if m.sender else ""
            who = truncate(who, 20)

            if m.reply_to:
                orig = st.by_id.get(m.reply_to)
                excerpt = (f"{self.backend.name_of(room, orig.sender)}: {orig.body}" if orig
                           else "an earlier message")
                out.append([(indent, 0), (truncate("↳ reply to " + excerpt.replace("\n", " "), body_w), dim)])

            if m.kind in ("info", "error"):
                attr = self.c("error") if m.kind == "error" else self.c("info")
                for i, ln in enumerate(wrap(m.body, body_w)):
                    out.append([(t if i == 0 else indent, dim), (("-- " if i == 0 else "   ") + ln, attr)])
                continue

            if m.kind == "file":
                a = m.attachment or {}
                num = a.get("num")
                desc = f"[{a.get('label', 'file')} #{num}] {a.get('name', m.body)}"
                if a.get("size"):
                    desc += f" ({human_size(a['size'])})"
                status = a.get("status")
                if a.get("sent"):
                    desc += " — sent"
                elif status == "deleted":
                    desc += " — downloaded, then deleted"
                elif status in ("kept", "waiting") and a.get("path"):
                    desc += f" — saved to {a['path']}" + ("  (keep or delete?)" if status == "waiting" else "")
                elif not a.get("path"):
                    desc += f" — /download {num}"
                body, battr = desc, self.c("info")
            elif m.kind == "undecryptable":
                body, battr = m.body, self.c("error") | dim
            elif m.kind == "notice":
                body, battr = m.body, dim
            else:
                body, battr = m.body, (self.c("hl") | curses.A_BOLD) if m.highlight else 0

            if m.kind == "emote":
                text = f"* {who} {body}"
                nick_span = (2, 2 + len(who))
            else:
                text = f"{who}: {body}"
                nick_span = (0, len(who))
            suffix = ""
            if m.edited:
                suffix += " (edited)"
            if m.pending:
                suffix += " (sending…)"
            lines = wrap(text + suffix, body_w)
            for i, ln in enumerate(lines):
                segs = [(t if i == 0 else indent, dim)]
                if i == 0 and nick_span[1] <= len(ln):
                    segs.append((ln[:nick_span[0]], battr))
                    segs.append((ln[nick_span[0]:nick_span[1]], self.nick_attr(m.sender)))
                    segs.append((ln[nick_span[1]:], battr))
                else:
                    segs.append((ln, battr))
                out.append(segs)
            if m.reactions:
                react = "  ".join(f"{k} {len(v)}" for k, v in m.reactions.items() if v)
                if react:
                    out.append([(indent + "  ", 0), (truncate(react, body_w - 2), dim)])
        return out

    def draw_sas(self, v, x: int, w: int, height: int) -> None:
        self.put(0, x, pad(" Verify session", w), self.c("header") | curses.A_BOLD)
        y = 2
        self.put(y, x + 2, f"Verifying {self._device_label(v.their_user, v.their_device)}", curses.A_BOLD)
        y += 2
        if "emoji" in v.sas_methods:
            self.put(y, x + 2, "Compare these emoji with the ones shown on the other device:")
            y += 2
            cells = v.emoji()
            cw = max(10, min(16, (w - 4) // 7))
            per_row = max(1, (w - 4) // cw)
            for start in range(0, len(cells), per_row):
                row = cells[start:start + per_row]
                for i, (em, name) in enumerate(row):
                    cx = x + 2 + i * cw
                    self.put(y, cx + max(0, (cw - 2) // 2), em)
                    self.put(y + 1, cx + max(0, (cw - str_width(name)) // 2), name, curses.A_BOLD)
                y += 3
        if "decimal" in v.sas_methods:
            nums = "  ".join(str(n) for n in v.decimals())
            label = "Or compare these numbers:" if "emoji" in v.sas_methods else \
                "Compare these numbers with the other device:"
            self.put(y, x + 2, f"{label}  {nums}", curses.A_DIM if "emoji" in v.sas_methods else 0)
            y += 2
        y += 1
        self.put(y, x + 2, "If they are the same, press Y.", self.c("invite") | curses.A_BOLD)
        self.put(y + 1, x + 2, "If anything is different, press N — someone may be intercepting.",
                 self.c("error") | curses.A_BOLD)

    def draw_overlay(self, x: int, w: int, height: int) -> None:
        self.put(0, x, pad(f" {self.overlay_title}", w), self.c("header") | curses.A_BOLD)
        lines = []
        for text, attr in self.overlay:
            for ln in wrap(text, w - 2):
                lines.append((ln, attr))
        body_h = height - 2
        self.overlay_scroll = max(0, min(self.overlay_scroll, len(lines) - body_h))
        for i, (ln, attr) in enumerate(lines[self.overlay_scroll:self.overlay_scroll + body_h]):
            self.put(1 + i, x + 1, ln, attr)
        more = " PgUp/PgDn to scroll — " if len(lines) > body_h else " "
        self.put(height - 1, x, pad(more + "press any key to close", w), self.c("status"))

    def draw_status(self, y: int, w: int) -> None:
        if self.prompts:
            p = self.prompts[0]
            more = f" (+{len(self.prompts) - 1} more)" if len(self.prompts) > 1 else ""
            if p["kind"] == "file":
                room = self.backend.client.rooms.get(p["room_id"])
                who = self.backend.name_of(room, p["msg"].sender)
                rname = sanitize(room.display_name, False) if room else "?"
                path = p["path"]
                text = (f" Attachment from {who} in {rname}: {path.name} ({human_size(p['size'])}) "
                        f"saved to {path.parent}  —  [K]eep or [D]elete?{more} ")
            elif p["kind"] == "verify_request":
                v = p["v"]
                text = (f" {self._device_label(v.their_user, v.their_device)} wants to verify "
                        f"this session  —  accept? [Y]es / [N]o{more} ")
            else:
                text = f" Do the emoji match the other device?  [Y]es / [N]o{more} "
            self.put(y, 0, pad(text, w), self.c("prompt") | curses.A_BOLD)
            return
        left = f" {self.backend.user_id} │ {self.connection} "
        right = ""
        room, invited = self.current_room()
        if room is not None and not invited:
            typing = [u for u in (room.typing_users or []) if u != self.backend.user_id]
            if typing:
                names = ", ".join(self.backend.name_of(room, u) for u in typing[:3])
                right = f" {names} {'is' if len(typing) == 1 else 'are'} typing… "
        attr = self.c("status")
        if self.flash and time.monotonic() - self.flash[2] < 8:
            right = f" {self.flash[0]} "
            if self.flash[1]:
                attr = self.c("statuserr")
        right = truncate(right, max(0, w - str_width(left) - 1))
        self.put(y, 0, pad(left, w - str_width(right)) + right, attr)

    def draw_input(self, y: int, w: int) -> None:
        if self.secret_future is not None:
            label = self.secret_label
        elif self.prompts and self.prompts[0]["kind"] == "file":
            label = "Press K to keep or D to delete the attachment: "
        elif self.prompts:
            label = "Press Y for yes or N for no: "
        else:
            label = "> "
        lw = str_width(label)
        text, cur = self.editor.render(max(1, w - lw - 1))
        self.put(y, 0, label, curses.A_BOLD)
        self.put(y, lw, text)
        try:
            self.scr.move(y, min(w - 2, lw + cur))
        except curses.error:
            pass
