"""Interactive emoji (SAS) device verification — the to-device flow Element uses.

Implements the Matrix spec "m.sas.v1" method with the request/ready/start/
accept/key/mac/done/cancel messages. matrix-nio's built-in SAS support is not
used: it lacks request/ready/done and (since its switch to vodozemac) computes
the commitment, emoji and legacy MACs differently from other clients.

Flow when the other device (e.g. Element) asks to verify us:
    request ->  ready  <- start  -> accept  <- key  -> key   (compare emoji)
    mac <-> mac   done <-> done
When we ask (/verify), we send request, they answer ready, we send start, etc.
"""

import asyncio
import base64
import hashlib
import json
import logging
import time
import uuid

import nio
import vodozemac

log = logging.getLogger("matrixc.verification")

METHOD = "m.sas.v1"
KA_V2, KA_V1 = "curve25519-hkdf-sha256", "curve25519"
MAC_V2, MAC_MSC, MAC_V1 = "hkdf-hmac-sha256.v2", "org.matrix.msc3783.hkdf-hmac-sha256", "hkdf-hmac-sha256"
HASH = "sha256"
OUR_KA = [KA_V2, KA_V1]
OUR_MACS = [MAC_V2, MAC_MSC, MAC_V1]
OUR_SAS = ["decimal", "emoji"]

# The 64 (emoji, name) pairs from the Matrix spec (sas-emoji.json), as Element shows them.
EMOJI = [
    ("🐶", "Dog"), ("🐱", "Cat"), ("🦁", "Lion"), ("🐎", "Horse"), ("🦄", "Unicorn"),
    ("🐷", "Pig"), ("🐘", "Elephant"), ("🐰", "Rabbit"), ("🐼", "Panda"), ("🐓", "Rooster"),
    ("🐧", "Penguin"), ("🐢", "Turtle"), ("🐟", "Fish"), ("🐙", "Octopus"), ("🦋", "Butterfly"),
    ("🌷", "Flower"), ("🌳", "Tree"), ("🌵", "Cactus"), ("🍄", "Mushroom"), ("🌏", "Globe"),
    ("🌙", "Moon"), ("☁️", "Cloud"), ("🔥", "Fire"), ("🍌", "Banana"), ("🍎", "Apple"),
    ("🍓", "Strawberry"), ("🌽", "Corn"), ("🍕", "Pizza"), ("🎂", "Cake"), ("❤️", "Heart"),
    ("😀", "Smiley"), ("🤖", "Robot"), ("🎩", "Hat"), ("👓", "Glasses"), ("🔧", "Spanner"),
    ("🎅", "Santa"), ("👍", "Thumbs Up"), ("☂️", "Umbrella"), ("⌛", "Hourglass"), ("⏰", "Clock"),
    ("🎁", "Gift"), ("💡", "Light Bulb"), ("📕", "Book"), ("✏️", "Pencil"), ("📎", "Paperclip"),
    ("✂️", "Scissors"), ("🔒", "Lock"), ("🔑", "Key"), ("🔨", "Hammer"), ("☎️", "Telephone"),
    ("🏁", "Flag"), ("🚂", "Train"), ("🚲", "Bicycle"), ("✈️", "Aeroplane"), ("🚀", "Rocket"),
    ("🏆", "Trophy"), ("⚽", "Ball"), ("🎸", "Guitar"), ("🎺", "Trumpet"), ("🔔", "Bell"),
    ("⚓", "Anchor"), ("🎧", "Headphones"), ("📁", "Folder"), ("📌", "Pin"),
]
assert len(EMOJI) == 64

TIMEOUT = 10 * 60               # seconds a verification may take


def canonical_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def unpadded_b64(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=")


class VerificationError(Exception):
    def __init__(self, code: str, reason: str):
        super().__init__(reason)
        self.code, self.reason = code, reason


class Verification:
    """One verification with one other device, identified by transaction id."""

    def __init__(self, mgr, tx: str, their_user: str, their_device: str | None, we_requested: bool):
        self.mgr = mgr
        self.tx = tx
        self.their_user = their_user
        self.their_device = their_device       # None until a device answers our request
        self.we_requested = we_requested
        self.state = "requested"               # requested ready started keys confirmed done cancelled
        self.created = time.time()
        self.we_started = False                # who sent m.key.verification.start
        self.start_content: dict | None = None
        self.commitment: str | None = None
        self.ka = self.mac_method = None
        self.sas_methods: list[str] = []
        self.sas = vodozemac.Sas()
        self.established = None
        self.their_key: str | None = None
        self.their_mac: dict | None = None
        self.we_confirmed = False
        self.their_mac_ok = False
        self.done_sent = self.done_received = False
        self.cancel_reason = ""
        self.requested_devices: list[str] = []

    # ── helpers ────────────────────────────────────────────────────────────
    @property
    def our_key(self) -> str:
        return self.sas.public_key.to_base64()

    @property
    def active(self) -> bool:
        return self.state not in ("done", "cancelled")

    def their_olm_device(self):
        if not self.their_device:
            return None
        try:
            return self.mgr.client.device_store[self.their_user][self.their_device]
        except KeyError:
            return None

    def _starter_accepter(self):
        """(user, device, key) for whoever sent start, then the other side."""
        me = (self.mgr.user_id, self.mgr.device_id, self.our_key)
        them = (self.their_user, self.their_device, self.their_key)
        return (me, them) if self.we_started else (them, me)

    def _sas_info(self) -> str:
        (su, sd, sk), (au, ad, ak) = self._starter_accepter()
        if self.ka == KA_V2:
            return f"MATRIX_KEY_VERIFICATION_SAS|{su}|{sd}|{sk}|{au}|{ad}|{ak}|{self.tx}"
        return f"MATRIX_KEY_VERIFICATION_SAS{su}{sd}{au}{ad}{self.tx}"

    def emoji(self) -> list[tuple[str, str]]:
        idx = self.established.bytes(self._sas_info()).emoji_indices
        return [EMOJI[i] for i in idx]

    def decimals(self) -> tuple[int, int, int]:
        return tuple(self.established.bytes(self._sas_info()).decimals)

    def _calc_mac(self, value: str, info: str) -> str:
        if self.mac_method == MAC_V1:          # legacy: libolm's non-standard base64
            return self.established.calculate_mac_invalid_base64(value, info)
        return self.established.calculate_mac(value, info)

    def _commitment_for(self, key: str) -> str:
        return unpadded_b64(hashlib.sha256((key + canonical_json(self.start_content)).encode()).digest())


class VerificationManager:
    """Routes to-device verification events and talks to the UI."""

    def __init__(self, client: nio.AsyncClient, ui, user_id: str, device_id: str, spawn,
                 on_verified=None):
        self.on_verified = on_verified or (lambda u, d: asyncio.sleep(0))
        self.client = client
        self.ui = ui
        self.user_id = user_id
        self.device_id = device_id
        self.spawn = spawn
        self.by_tx: dict[str, Verification] = {}

    # ── sending ────────────────────────────────────────────────────────────
    async def _send(self, etype: str, user: str, device: str, content: dict) -> None:
        msg = nio.ToDeviceMessage(etype, user, device, content)
        resp = await self.client.to_device(msg, tx_id=str(uuid.uuid4()))
        if isinstance(resp, nio.ToDeviceError):
            log.warning("to-device %s failed: %s", etype, resp.message)
            raise VerificationError("m.unexpected_message", f"could not send {etype}: {resp.message}")

    async def _send_v(self, v: Verification, etype: str, content: dict) -> None:
        content = dict(content, transaction_id=v.tx)
        await self._send(etype, v.their_user, v.their_device, content)

    async def cancel(self, v: Verification, code: str = "m.user", reason: str = "Cancelled by user",
                     notify: bool = True) -> None:
        if not v.active:
            return
        v.state, v.cancel_reason = "cancelled", reason
        self.ui.verification_changed(v)
        targets = [v.their_device] if v.their_device else v.requested_devices
        for dev in targets:
            try:
                await self._send("m.key.verification.cancel", v.their_user, dev,
                                 {"code": code, "reason": reason, "transaction_id": v.tx})
            except Exception:
                log.info("sending cancel failed", exc_info=True)
        if notify:
            self.ui.notice(f"Verification with {v.their_user} cancelled: {reason}", error=code != "m.user")

    def active(self) -> Verification | None:
        live = [v for v in self.by_tx.values() if v.active]
        return max(live, key=lambda v: v.created) if live else None

    # ── starting a verification ourselves (/verify) ────────────────────────
    async def request(self, user_id: str, device_ids: list[str]) -> None:
        if not device_ids:
            self.ui.notice(f"No other devices found for {user_id}. See /devices.", error=True)
            return
        tx = str(uuid.uuid4())
        v = Verification(self, tx, user_id, None, we_requested=True)
        v.requested_devices = list(device_ids)
        self.by_tx[tx] = v
        content = {"from_device": self.device_id, "methods": [METHOD],
                   "timestamp": int(time.time() * 1000), "transaction_id": tx}
        for d in device_ids:
            await self._send("m.key.verification.request", user_id, d, content)
        who = "your other sessions" if user_id == self.user_id and len(device_ids) > 1 else \
            f"{user_id} {device_ids[0]}" if len(device_ids) == 1 else user_id
        self.ui.notice(f"Verification request sent to {who}. Accept it on the other device.")
        self.ui.verification_changed(v)

    # ── UI actions ─────────────────────────────────────────────────────────
    async def accept_request(self, v: Verification) -> None:
        """We were asked to verify; say we're ready (the other side then starts)."""
        if v.state != "requested":
            return
        await self._send_v(v, "m.key.verification.ready",
                           {"from_device": self.device_id, "methods": [METHOD]})
        v.state = "ready"
        self.ui.notice("Accepted. Waiting for the other device to start the emoji comparison…",
                       transient=True)
        self.ui.verification_changed(v)

    async def confirm(self, v: Verification, match: bool) -> None:
        if v.state != "keys":
            return
        if not match:
            await self.cancel(v, "m.mismatched_sas", "The emoji did not match", notify=False)
            self.ui.notice("Verification cancelled: the emoji did not match. "
                           "Do not trust that device.", error=True)
            return
        v.we_confirmed = True
        v.state = "confirmed"
        info = (f"MATRIX_KEY_VERIFICATION_MAC{self.user_id}{self.device_id}"
                f"{v.their_user}{v.their_device}{v.tx}")
        key_id = f"ed25519:{self.device_id}"
        own_key = self.client.olm.account.identity_keys["ed25519"]
        content = {"mac": {key_id: v._calc_mac(own_key, info + key_id)},
                   "keys": v._calc_mac(key_id, info + "KEY_IDS")}
        await self._send_v(v, "m.key.verification.mac", content)
        self.ui.verification_changed(v)
        if v.their_mac is not None:
            await self._check_their_mac(v)
        else:
            self.ui.notice("Waiting for the other device to confirm…", transient=True)

    # ── incoming events ────────────────────────────────────────────────────
    async def on_to_device(self, event) -> None:
        src = getattr(event, "source", None) or {}
        etype = src.get("type", "")
        if not etype.startswith("m.key.verification."):
            return
        content = src.get("content") or {}
        sender = src.get("sender") or getattr(event, "sender", "")
        tx = content.get("transaction_id")
        if not tx or not sender:
            return
        kind = etype.rsplit(".", 1)[1]
        try:
            await self._dispatch(kind, sender, tx, content)
        except VerificationError as e:
            v = self.by_tx.get(tx)
            if v is not None:
                await self.cancel(v, e.code, e.reason, notify=False)
                self.ui.notice(f"Verification failed: {e.reason}", error=True)
        except Exception as e:
            log.exception("verification error")
            v = self.by_tx.get(tx)
            if v is not None:
                await self.cancel(v, "m.unexpected_message", str(e) or type(e).__name__)

    async def _dispatch(self, kind: str, sender: str, tx: str, c: dict) -> None:
        v = self.by_tx.get(tx)

        if kind == "request":
            if v is not None:
                return
            ts = c.get("timestamp", 0)
            now = time.time() * 1000
            if not (now - 10 * 60_000 <= ts <= now + 5 * 60_000):
                log.info("ignoring stale verification request %s", tx)
                return
            v = Verification(self, tx, sender, c.get("from_device"), we_requested=False)
            self.by_tx[tx] = v
            if METHOD not in (c.get("methods") or []):
                await self.cancel(v, "m.unknown_method", "Only emoji verification is supported",
                                  notify=False)
                self.ui.notice(f"{sender} asked to verify with a method matrixc does not support "
                               "(only emoji is supported).", error=True)
                return
            if v.their_olm_device() is None:
                await self._load_device(v)
            self.ui.verification_request(v)
            return

        if v is None or sender != v.their_user:
            return
        if not v.active:
            return
        if time.time() - v.created > TIMEOUT:
            raise VerificationError("m.timeout", "Verification timed out")

        if kind == "cancel":
            v.state, v.cancel_reason = "cancelled", c.get("reason", "")
            self.ui.verification_changed(v)
            self.ui.notice(f"{sender} cancelled the verification"
                           f"{': ' + c['reason'] if c.get('reason') else ''}", error=True)
            return

        if kind == "ready":
            if not v.we_requested or v.state != "requested":
                return
            dev = c.get("from_device")
            if METHOD not in (c.get("methods") or []):
                raise VerificationError("m.unknown_method", "the other device does not support emoji")
            v.their_device = dev
            v.state = "ready"
            # tell our other devices that someone else answered
            for other in v.requested_devices:
                if other != dev:
                    try:
                        await self._send("m.key.verification.cancel", v.their_user, other,
                                         {"transaction_id": v.tx, "code": "m.accepted",
                                          "reason": "Verified by another device"})
                    except VerificationError:
                        pass
            if v.their_olm_device() is None:
                await self._load_device(v)
            await self._send_start(v)
            return

        if kind == "start":
            await self._on_start(v, c)
            return

        if kind == "accept":
            if not v.we_started or v.state != "started":
                raise VerificationError("m.unexpected_message", "unexpected accept")
            ka, mac, h = c.get("key_agreement_protocol"), c.get("message_authentication_code"), c.get("hash")
            sas = [s for s in (c.get("short_authentication_string") or []) if s in OUR_SAS]
            if ka not in OUR_KA or mac not in OUR_MACS or h != HASH or not sas:
                raise VerificationError("m.unknown_method", "the other device chose an unsupported method")
            v.ka, v.mac_method, v.sas_methods = ka, mac, sas
            v.commitment = c.get("commitment")
            v.state = "accepted"
            await self._send_v(v, "m.key.verification.key", {"key": v.our_key})
            return

        if kind == "key":
            key = c.get("key")
            if not key or v.their_key is not None:
                raise VerificationError("m.unexpected_message", "unexpected key")
            if v.we_started:
                if v.state != "accepted":
                    raise VerificationError("m.unexpected_message", "key before accept")
                if v.commitment != v._commitment_for(key):
                    raise VerificationError("m.mismatched_commitment", "commitment did not match")
            elif v.state != "accepted":
                raise VerificationError("m.unexpected_message", "key before start")
            v.their_key = key
            v.established = v.sas.diffie_hellman(vodozemac.Curve25519PublicKey.from_base64(key))
            if not v.we_started:
                await self._send_v(v, "m.key.verification.key", {"key": v.our_key})
            v.state = "keys"
            self.ui.verification_show_sas(v)
            return

        if kind == "mac":
            if v.state not in ("keys", "confirmed"):
                raise VerificationError("m.unexpected_message", "unexpected mac")
            v.their_mac = c
            if v.we_confirmed:
                await self._check_their_mac(v)
            return

        if kind == "done":
            v.done_received = True
            self._maybe_finished(v)
            return

    async def _send_start(self, v: Verification) -> None:
        content = {"from_device": self.device_id, "method": METHOD,
                   "key_agreement_protocols": OUR_KA, "hashes": [HASH],
                   "message_authentication_codes": OUR_MACS,
                   "short_authentication_string": OUR_SAS, "transaction_id": v.tx}
        v.we_started = True
        v.start_content = content
        v.state = "started"
        await self._send_v(v, "m.key.verification.start", content)
        self.ui.notice("The other device accepted. Exchanging keys…", transient=True)

    async def _on_start(self, v: Verification, c: dict) -> None:
        if c.get("method") != METHOD:
            raise VerificationError("m.unknown_method", "only emoji verification is supported")
        if v.state == "started" and v.we_started:
            # both sides sent start at once: the lexicographically smaller user/device wins
            if (self.user_id, self.device_id) < (v.their_user, c.get("from_device", "")):
                return
            v.we_started = False
        elif v.state not in ("ready", "requested"):
            raise VerificationError("m.unexpected_message", "unexpected start")
        if c.get("from_device") and v.their_device and c["from_device"] != v.their_device:
            raise VerificationError("m.unexpected_message", "start from a different device")
        v.their_device = v.their_device or c.get("from_device")
        if v.their_olm_device() is None:
            await self._load_device(v)
        theirs_ka = c.get("key_agreement_protocols") or []
        theirs_mac = c.get("message_authentication_codes") or []
        sas = [s for s in (c.get("short_authentication_string") or []) if s in OUR_SAS]
        ka = next((k for k in OUR_KA if k in theirs_ka), None)
        mac = next((m for m in OUR_MACS if m in theirs_mac), None)
        if not ka or not mac or HASH not in (c.get("hashes") or []) or not sas:
            raise VerificationError("m.unknown_method", "no common verification method")
        v.ka, v.mac_method, v.sas_methods = ka, mac, sas
        v.we_started = False
        v.start_content = c
        v.state = "accepted"
        await self._send_v(v, "m.key.verification.accept", {
            "key_agreement_protocol": ka, "hash": HASH, "message_authentication_code": mac,
            "short_authentication_string": sas, "commitment": v._commitment_for(v.our_key)})

    async def _check_their_mac(self, v: Verification) -> None:
        c = v.their_mac
        dev = v.their_olm_device()
        if dev is None:
            raise VerificationError("m.key_mismatch", "unknown device keys")
        info = (f"MATRIX_KEY_VERIFICATION_MAC{v.their_user}{v.their_device}"
                f"{self.user_id}{self.device_id}{v.tx}")
        macs = c.get("mac") or {}
        if c.get("keys") != v._calc_mac(",".join(sorted(macs)), info + "KEY_IDS"):
            raise VerificationError("m.key_mismatch", "key list MAC did not match")
        device_key_id = f"ed25519:{v.their_device}"
        if device_key_id not in macs:
            raise VerificationError("m.key_mismatch", "the device key was not included")
        if macs[device_key_id] != v._calc_mac(dev.ed25519, info + device_key_id):
            raise VerificationError("m.key_mismatch", "device key MAC did not match")
        # Other key ids (e.g. their cross-signing master key) are not checked:
        # matrixc does not track cross-signing keys.
        v.their_mac_ok = True
        self.client.verify_device(dev)
        await self._send_v(v, "m.key.verification.done", {})
        v.done_sent = True
        self._maybe_finished(v)

    def _maybe_finished(self, v: Verification) -> None:
        if v.done_sent and v.their_mac_ok and v.state != "done":
            v.state = "done"
            dn = ""
            dev = v.their_olm_device()
            if dev is not None and dev.display_name:
                dn = f" ({dev.display_name})"
            self.ui.verification_changed(v)
            self.ui.notice(f"Verified {v.their_user} {v.their_device}{dn}. "
                           "Both devices now trust each other.")
            self.spawn(self.on_verified(v.their_user, v.their_device))

    async def _load_device(self, v: Verification) -> None:
        try:
            self.client.olm.users_for_key_query.add(v.their_user)
            await self.client.keys_query()
        except Exception:
            log.info("keys_query failed", exc_info=True)
        if v.their_device and v.their_olm_device() is None:
            raise VerificationError("m.unexpected_message",
                                    f"unknown device {v.their_device} — its keys could not be fetched")
