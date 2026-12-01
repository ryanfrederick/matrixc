"""Server-side key backup (m.megolm_backup.v1.curve25519-aes-sha2) and secret sharing.

How matrixc gets the backup decryption key, like Element does for a new session:
  * after this session is verified, it asks your other (verified) sessions for
    the secret "m.megolm_backup.v1" (m.secret.request -> m.secret.send), or
  * you enter your Security Key / Security Phrase (/restore-keys), which unlocks
    the copy kept in your account's encrypted secret storage (SSSS).

With the key it downloads and decrypts the room keys in the backup so old
messages become readable, fetches keys for undecryptable messages as they
appear, and uploads the keys of messages matrixc sends so your other sessions
can read them later.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import time
import urllib.parse
import uuid
from pathlib import Path

import nio
import vodozemac
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from nio.crypto.olm_machine import Olm

log = logging.getLogger("matrixc.backup")

BACKUP_ALGORITHM = "m.megolm_backup.v1.curve25519-aes-sha2"
BACKUP_SECRET = "m.megolm_backup.v1"
SSSS_ALGORITHM = "m.secret_storage.v1.aes-hmac-sha2"
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class BackupError(Exception):
    pass


def b64decode(s: str) -> bytes:
    s = s.strip()
    return base64.b64decode(s + "=" * (-len(s) % 4))


def b64encode(b: bytes) -> str:
    return base64.b64encode(b).decode().rstrip("=")


def decode_recovery_key(text: str) -> bytes:
    """Decode an Element Security Key ("EsT1 abcd …") to its 32 raw bytes."""
    s = "".join(text.split())
    n = 0
    for ch in s:
        i = B58_ALPHABET.find(ch)
        if i < 0:
            raise BackupError("that is not a valid Security Key")
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) != 35 or raw[:2] != b"\x8b\x01":
        raise BackupError("that is not a valid Security Key")
    parity = 0
    for b in raw[:-1]:
        parity ^= b
    if parity != raw[-1]:
        raise BackupError("the Security Key has a typo (checksum failed)")
    return raw[2:34]


def _ssss_keys(key: bytes, name: str) -> tuple[bytes, bytes]:
    out = HKDF(key, 64, b"\x00" * 32, SHA256, context=name.encode())
    return out[:32], out[32:]


def ssss_encrypt(key: bytes, name: str, plaintext: bytes, iv: bytes) -> tuple[str, str]:
    aes_key, mac_key = _ssss_keys(key, name)
    ct = AES.new(aes_key, AES.MODE_CTR, initial_value=iv, nonce=b"").encrypt(plaintext)
    return b64encode(ct), b64encode(hmac.new(mac_key, ct, hashlib.sha256).digest())


def ssss_decrypt(key: bytes, name: str, enc: dict) -> bytes:
    aes_key, mac_key = _ssss_keys(key, name)
    ct = b64decode(enc["ciphertext"])
    mac = hmac.new(mac_key, ct, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, b64decode(enc["mac"])):
        raise BackupError("wrong Security Key or Security Phrase")
    return AES.new(aes_key, AES.MODE_CTR, initial_value=b64decode(enc["iv"]), nonce=b"").decrypt(ct)


class KeyBackup:
    def __init__(self, backend, store_dir: Path):
        self.b = backend
        self.client: nio.AsyncClient = backend.client
        self.ui = backend.ui
        self.key_file = Path(store_dir) / "backup_key.json"
        self.uploaded_file = Path(store_dir) / "backup_uploaded.json"
        self.private_key: bytes | None = None
        self.version: str | None = None          # backup version the key belongs to
        self.pending_requests: dict[str, float] = {}   # request_id -> time
        self.uploaded: set[str] = set()
        self._fetch_queue: set[tuple[str, str]] = set()
        self._fetch_task: asyncio.Task | None = None
        self._lock = asyncio.Lock()
        self._load()

    # ── persistence ────────────────────────────────────────────────────────
    def _load(self) -> None:
        try:
            data = json.loads(self.key_file.read_text())
            self.private_key = b64decode(data["key"])
            self.version = data.get("version")
        except (OSError, ValueError, KeyError):
            pass
        try:
            data = json.loads(self.uploaded_file.read_text())
            if data.get("version") == self.version:
                self.uploaded = set(data.get("ids", []))
        except (OSError, ValueError):
            pass

    def _save_key(self) -> None:
        tmp = self.key_file.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"key": b64encode(self.private_key), "version": self.version}, f)
        os.replace(tmp, self.key_file)

    def _save_uploaded(self) -> None:
        tmp = self.uploaded_file.with_suffix(".tmp")
        tmp.touch(mode=0o600)
        tmp.write_text(json.dumps({"version": self.version, "ids": sorted(self.uploaded)}))
        os.replace(tmp, self.uploaded_file)

    @property
    def has_key(self) -> bool:
        return self.private_key is not None

    # ── HTTP ───────────────────────────────────────────────────────────────
    async def _api(self, method: str, path: str, body=None):
        headers = {"Authorization": f"Bearer {self.client.access_token}",
                   "Content-Type": "application/json"}
        data = json.dumps(body) if body is not None else None
        resp = await self.client.send(method, path, data, headers)
        try:
            payload = await resp.json(content_type=None)
        except Exception:
            payload = {}
        if resp.status == 404:
            return None
        if resp.status >= 400:
            raise BackupError(f"{method} {path.split('?')[0]} failed: "
                              f"{payload.get('error', resp.status)}")
        return payload

    async def _backup_info(self) -> dict | None:
        info = await self._api("GET", "/_matrix/client/v3/room_keys/version")
        if not info or info.get("algorithm") != BACKUP_ALGORITHM:
            return None
        return info

    def _public_key_of(self, private: bytes) -> str:
        dec = vodozemac.PkDecryption.from_key(vodozemac.Curve25519SecretKey.from_bytes(private))
        return dec.public_key.to_base64().rstrip("=")

    async def _accept_key(self, private: bytes, source: str) -> bool:
        """Check the key matches the server's current backup, then save it."""
        info = await self._backup_info()
        if info is None:
            self.ui.notice("Your account has no key backup on the server. Turn on key backup "
                           "in Element (Settings → Security & Privacy) first.", error=True)
            return False
        if self._public_key_of(private) != info["auth_data"]["public_key"].rstrip("="):
            self.ui.notice(f"The backup key from {source} does not match the server's current "
                           "backup (it may have been reset).", error=True)
            return False
        if self.version != info["version"]:
            self.uploaded = set()
        self.private_key, self.version = private, info["version"]
        self._save_key()
        self._save_uploaded()
        log.info("backup key accepted from %s (version %s)", source, self.version)
        return True

    # ── getting the key: from another session ──────────────────────────────
    async def request_from_other_sessions(self) -> None:
        """Ask our own other sessions for the backup key (they answer only if
        they trust this session, i.e. after verification)."""
        if self.has_key:
            return
        rid = str(uuid.uuid4())
        self.pending_requests[rid] = time.time()
        content = {"name": BACKUP_SECRET, "action": "request",
                   "requesting_device_id": self.b.device_id, "request_id": rid}
        msg = nio.ToDeviceMessage("m.secret.request", self.b.user_id, "*", content)
        await self.client.to_device(msg, tx_id=str(uuid.uuid4()))
        log.info("requested backup key from other sessions (%s)", rid)

    def on_secret_send(self, sender: str, sender_key: str, payload: dict) -> None:
        """Called (synchronously) by nio's Olm machine for decrypted m.secret.send."""
        content = payload.get("content") or {}
        rid, secret = content.get("request_id"), content.get("secret")
        if rid not in self.pending_requests or not secret:
            log.warning("ignoring unexpected secret from %s", sender)
            return
        dev = self.client.device_store.device_from_sender_key(sender, sender_key)
        if sender != self.b.user_id or dev is None or not dev.verified:
            log.warning("ignoring secret from untrusted sender %s %s", sender, sender_key)
            return
        del self.pending_requests[rid]
        self.b.spawn(self._got_secret(secret, dev, rid))

    async def _got_secret(self, secret: str, dev, rid: str) -> None:
        try:
            private = b64decode(secret)
        except ValueError:
            self.ui.notice("Received an invalid backup key.", error=True)
            return
        # tell our other sessions they can stop
        content = {"action": "request_cancellation", "requesting_device_id": self.b.device_id,
                   "request_id": rid}
        try:
            await self.client.to_device(nio.ToDeviceMessage(
                "m.secret.request", self.b.user_id, "*", content), tx_id=str(uuid.uuid4()))
        except Exception:
            pass
        if await self._accept_key(private, f"session {dev.device_id}"):
            self.ui.notice(f"Received the key-backup key from your session {dev.device_id}. "
                           "Restoring message keys…")
            await self.restore_all()
            await self.upload_new_sessions()

    # ── getting the key: Security Key / Security Phrase ────────────────────
    async def _account_data(self, etype: str) -> dict | None:
        uid = urllib.parse.quote(self.b.user_id)
        return await self._api("GET", f"/_matrix/client/v3/user/{uid}/account_data/{etype}")

    async def unlock_with_security_key(self, text: str) -> bool:
        default = await self._account_data("m.secret_storage.default_key")
        if not default or "key" not in default:
            self.ui.notice("Your account has no secret storage (Security Key) set up.", error=True)
            return False
        key_id = default["key"]
        key_info = await self._account_data(f"m.secret_storage.key.{key_id}") or {}
        if key_info.get("algorithm") != SSSS_ALGORITHM:
            self.ui.notice("Unsupported secret storage format.", error=True)
            return False
        try:
            key = decode_recovery_key(text)
        except BackupError as e:
            pp = key_info.get("passphrase")
            if not pp or pp.get("algorithm") != "m.pbkdf2":
                self.ui.notice(f"Could not use that: {e}", error=True)
                return False
            # Security Phrase: PBKDF2 with SHA-512, as the spec's m.pbkdf2 defines
            key = hashlib.pbkdf2_hmac("sha512", text.encode(), pp["salt"].encode(),
                                      pp["iterations"], pp.get("bits", 256) // 8)
        if "iv" in key_info and "mac" in key_info:      # check the key before using it
            _, mac = ssss_encrypt(key, "", b"\x00" * 32, b64decode(key_info["iv"]))
            if mac != key_info["mac"].rstrip("="):
                self.ui.notice("That Security Key / Phrase is not correct.", error=True)
                return False
        stored = await self._account_data(BACKUP_SECRET)
        enc = ((stored or {}).get("encrypted") or {}).get(key_id)
        if not enc:
            self.ui.notice("The key-backup key is not in your secret storage.", error=True)
            return False
        try:
            secret = ssss_decrypt(key, BACKUP_SECRET, enc).decode()
        except BackupError as e:
            self.ui.notice(str(e), error=True)
            return False
        if await self._accept_key(b64decode(secret), "your Security Key"):
            self.ui.notice("Security Key accepted. Restoring message keys…")
            await self.restore_all()
            await self.upload_new_sessions()
            return True
        return False

    # ── downloading keys ───────────────────────────────────────────────────
    def _decrypt_session(self, data: dict) -> dict:
        dec = vodozemac.PkDecryption.from_key(vodozemac.Curve25519SecretKey.from_bytes(self.private_key))
        sd = data["session_data"]
        msg = vodozemac.Message.from_base64(sd["ciphertext"], sd["mac"], sd["ephemeral"])
        return json.loads(dec.decrypt(msg))

    def _import(self, room_id: str, session_id: str, data: dict) -> bool:
        try:
            s = self._decrypt_session(data)
        except Exception as e:
            log.warning("could not decrypt backed-up session %s: %s", session_id, e)
            return False
        if s.get("algorithm") != "m.megolm.v1.aes-sha2":
            return False
        olm = self.client.olm
        existing = olm.inbound_group_store.get(room_id, s["sender_key"], session_id)
        session = Olm._import_group_session(
            s["session_key"], (s.get("sender_claimed_keys") or {}).get("ed25519", ""),
            s["sender_key"], room_id, list(s.get("forwarding_curve25519_key_chain") or []))
        if session is None or session.id != session_id:
            return False
        if existing is not None and existing.first_known_index <= session.first_known_index:
            return False
        olm.inbound_group_store._entries[room_id][s["sender_key"]][session.id] = session
        olm.save_inbound_group_session(session)
        self.uploaded.add(session_id)        # it is already in the backup
        return True

    async def restore_all(self, quiet: bool = False) -> int:
        if not self.has_key:
            return 0
        async with self._lock:
            try:
                info = await self._backup_info()
                if info is None or info["version"] != self.version:
                    self.ui.notice("The server's key backup changed. Run /restore-keys again.", error=True)
                    return 0
                data = await self._api("GET", f"/_matrix/client/v3/room_keys/keys?version={self.version}")
            except BackupError as e:
                self.ui.notice(f"Key backup: {e}", error=True)
                return 0
            n = 0
            for room_id, room in ((data or {}).get("rooms") or {}).items():
                for session_id, sdata in (room.get("sessions") or {}).items():
                    if self._import(room_id, session_id, sdata):
                        n += 1
                await asyncio.sleep(0)
            self._save_uploaded()
        await self.b.retry_undecrypted()
        left = sum(len(st.undecrypted) for st in self.b.rooms.values())
        if not quiet or n:
            text = f"Key backup connected ({n} key(s) restored). "
            text += (f"{left} loaded message(s) still can't be decrypted — their keys are not in "
                     "the backup." if left else "All loaded messages are readable.")
            self.ui.notice(text)
        return n

    def want_session(self, room_id: str, session_id: str) -> None:
        """Fetch one session's key from the backup soon (batched)."""
        if not self.has_key:
            return
        self._fetch_queue.add((room_id, session_id))
        if self._fetch_task is None or self._fetch_task.done():
            self._fetch_task = self.b.spawn(self._fetch_queued())

    async def _fetch_queued(self) -> None:
        await asyncio.sleep(2)
        queue, self._fetch_queue = self._fetch_queue, set()
        n = 0
        async with self._lock:
            for room_id, session_id in queue:
                path = (f"/_matrix/client/v3/room_keys/keys/{urllib.parse.quote(room_id)}/"
                        f"{urllib.parse.quote(session_id, safe='')}?version={self.version}")
                try:
                    data = await self._api("GET", path)
                except BackupError as e:
                    log.info("backup fetch failed: %s", e)
                    continue
                if data and self._import(room_id, session_id, data):
                    n += 1
            if n:
                self._save_uploaded()
        if n:
            await self.b.retry_undecrypted()

    # ── uploading our own keys ─────────────────────────────────────────────
    async def upload_new_sessions(self) -> None:
        if not self.has_key:
            return
        olm = self.client.olm
        own_key = olm.account.identity_keys["curve25519"]
        rooms: dict = {}
        for s in list(olm.inbound_group_store):
            if s.sender_key != own_key or s.id in self.uploaded:
                continue
            plaintext = json.dumps({
                "algorithm": "m.megolm.v1.aes-sha2",
                "sender_key": s.sender_key,
                "session_key": s.export_session(s.first_known_index),
                "sender_claimed_keys": {"ed25519": s.ed25519},
                "forwarding_curve25519_key_chain": s.forwarding_chain,
            }).encode()
            enc = vodozemac.PkEncryption.from_key(
                vodozemac.Curve25519PublicKey.from_base64(self._public_key_of(self.private_key)))
            # note: to_base64() returns (ephemeral, mac, ciphertext) — the reverse of from_base64()
            eph, mac, ct = enc.encrypt(plaintext).to_base64()
            rooms.setdefault(s.room_id, {"sessions": {}})["sessions"][s.id] = {
                "first_message_index": s.first_known_index, "forwarded_count": len(s.forwarding_chain),
                "is_verified": True,
                "session_data": {"ephemeral": eph, "ciphertext": ct, "mac": mac}}
        if not rooms:
            return
        try:
            await self._api("PUT", f"/_matrix/client/v3/room_keys/keys?version={self.version}",
                            {"rooms": rooms})
        except BackupError as e:
            log.warning("backup upload failed: %s", e)
            return
        for r in rooms.values():
            self.uploaded.update(r["sessions"])
        self._save_uploaded()
        log.info("uploaded %d session(s) to key backup", sum(len(r["sessions"]) for r in rooms.values()))
