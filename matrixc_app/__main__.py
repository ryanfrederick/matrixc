"""Entry point: login / logout handling, then start the curses UI."""

import argparse
import asyncio
import curses
import getpass
import json
import logging
import os
import shutil
import ssl
import sys

import aiohttp
import nio

from . import __version__, config


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="matrixc", description="A terminal (curses) Matrix client with end-to-end encryption.")
    p.add_argument("--login", action="store_true",
                   help="enter your password again, keeping this session (and its verification)")
    p.add_argument("--new-session", action="store_true",
                   help="log in as a brand-new session (it must be verified again)")
    p.add_argument("--logout", action="store_true",
                   help="permanently end this session on the server and delete its local keys")
    p.add_argument("--homeserver", metavar="URL", help="homeserver URL, e.g. https://matrix.example.com")
    p.add_argument("--ca-file", metavar="PEM",
                   help="trust this certificate (e.g. a self-signed matrix.crt); saved to config")
    p.add_argument("--insecure", action="store_true",
                   help="do not verify the server's TLS certificate (saved to config)")
    p.add_argument("--debug", action="store_true", help="verbose log file")
    p.add_argument("--version", action="version", version=f"matrixc {__version__}")
    return p.parse_args(argv)


def tls_help(e: Exception) -> str:
    return (f"\nCould not verify the server's TLS certificate ({e}).\n"
            "If your server uses a self-signed certificate, start matrixc with either:\n"
            "  --ca-file /path/to/matrix.crt   (recommended: trusts exactly that certificate)\n"
            "  --insecure                      (skips certificate checks entirely)\n")


def normalize_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    return url


def wipe_store() -> None:
    """Delete local encryption keys (they belong to a session that no longer exists)."""
    shutil.rmtree(config.STORE_DIR, ignore_errors=True)
    config.STORE_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(config.STORE_DIR, 0o700)


def local_fingerprint(creds: dict) -> str | None:
    """ed25519 key of the session stored on disk, or None if there are no keys."""
    db = config.STORE_DIR / f"{creds['user_id']}_{creds['device_id']}.db"
    if not db.exists():
        return None
    client = nio.AsyncClient(creds["homeserver"], creds["user_id"], creds["device_id"],
                             store_path=str(config.STORE_DIR))
    try:
        client.restore_login(creds["user_id"], creds["device_id"], creds.get("access_token") or "x")
        return client.olm.account.identity_keys["ed25519"] if client.olm else None
    except Exception:
        return None


async def server_fingerprint(client: nio.AsyncClient, user_id: str, device_id: str) -> str | None:
    body = json.dumps({"device_keys": {user_id: [device_id]}})
    resp = await client.send("POST", "/_matrix/client/v3/keys/query", body,
                             {"Authorization": f"Bearer {client.access_token}",
                              "Content-Type": "application/json"})
    data = await resp.json(content_type=None)
    dev = ((data.get("device_keys") or {}).get(user_id) or {}).get(device_id) or {}
    return (dev.get("keys") or {}).get(f"ed25519:{device_id}")


async def do_login(cfg: dict, previous: dict | None = None) -> dict | None:
    """Log in. With ``previous`` (the saved session), log in *as that session again*
    so its encryption keys and verification are kept."""
    print(f"matrixc {__version__} — log in to your Matrix server\n")
    if previous:
        hs, user = previous["homeserver"], previous["user_id"]
        print(f"Logging in again as {user} — keeping session {previous['device_id']}.")
        print("(Use --new-session instead to start a brand-new session.)\n")
    else:
        default = cfg.get("homeserver") or ""
        hs = normalize_url(input(f"Homeserver URL [{default}]: ") or default)
        if not hs:
            print("A homeserver URL is required.")
            return None
        user = input("Username (e.g. bob or @bob:example.com): ").strip()
        if not user:
            return None
    password = getpass.getpass("Password: ")
    device_name = "" if previous else (input("Name for this session [matrixc]: ").strip() or "matrixc")

    # max_limit_exceeded=0: if the server rate-limits logins, say so instead of waiting silently
    client = nio.AsyncClient(hs, user, previous["device_id"] if previous else "",
                             config=nio.AsyncClientConfig(max_limit_exceeded=0),
                             ssl=config.ssl_setting(cfg))
    try:
        resp = await client.login(password, device_name=device_name)
        if isinstance(resp, nio.LoginResponse) and previous:
            # Is the server still holding this session's keys, and are they ours?
            theirs = await server_fingerprint(client, resp.user_id, resp.device_id)
            ours = local_fingerprint({**previous, "access_token": resp.access_token})
            if theirs is None:
                print("\nThat session had been removed from the server (for example signed out "
                      "in Element),\nso it gets new encryption keys and needs to be verified again.")
                wipe_store()
            elif theirs != ours:
                print("\nThe server's keys for this session don't match the keys on this computer,"
                      "\nso a new session is needed. Logging in as a new session…")
                await client.logout()
                client.device_id = ""
                wipe_store()
                resp = await client.login(password, device_name="matrixc")
    except (ssl.SSLError, aiohttp.ClientConnectorCertificateError, aiohttp.ClientSSLError) as e:
        print(tls_help(e))
        return None
    except aiohttp.ClientError as e:
        print(f"\nCould not reach {hs}: {e}")
        return None
    finally:
        await client.close()
    if not isinstance(resp, nio.LoginResponse):
        why = getattr(resp, "message", resp)
        if getattr(resp, "status_code", "") == "M_LIMIT_EXCEEDED" or "Too Many" in str(why):
            why = "the server is limiting login attempts — wait a minute and try again"
        print(f"\nLogin failed: {why}")
        return None
    creds = {"homeserver": hs, "user_id": resp.user_id, "device_id": resp.device_id,
             "access_token": resp.access_token}
    config.save_credentials(creds)
    cfg["homeserver"] = hs
    config.save_config(cfg)
    kept = previous and resp.device_id == previous["device_id"] and local_fingerprint(creds)
    print(f"\nLogged in as {resp.user_id} (session {resp.device_id})"
          + (" — same session, still verified." if kept else "."))
    return creds


def confirm_logout(device_id: str) -> bool:
    print(f"This permanently ends session {device_id}: the server forgets it, its encryption keys\n"
          "are deleted here, and a new session will have to be verified again.\n"
          "To only re-enter your password, use: matrixc --login\n")
    try:
        return input("Type 'logout' to continue: ").strip().lower() == "logout"
    except (KeyboardInterrupt, EOFError):
        return False


async def do_logout(cfg: dict, creds: dict) -> None:
    client = nio.AsyncClient(creds["homeserver"], creds["user_id"], creds["device_id"],
                             ssl=config.ssl_setting(cfg))
    client.access_token = creds["access_token"]
    try:
        resp = await client.logout()
        if isinstance(resp, nio.LogoutError):
            print(f"Server logout failed ({resp.message}); removing the local session anyway.")
    except Exception as e:
        print(f"Could not reach the server ({e}); removing the local session anyway.")
    finally:
        await client.close()
    config.delete_credentials()
    shutil.rmtree(config.STORE_DIR, ignore_errors=True)
    print("Logged out. Local encryption keys for that session were deleted.")


def run_curses(cfg: dict, creds: dict) -> None:
    from .ui import UI

    def _wrapped(stdscr):
        asyncio.run(UI(stdscr, cfg, creds).main())

    os.environ.setdefault("ESCDELAY", "25")
    curses.wrapper(_wrapped)


def main(argv=None) -> int:
    args = parse_args(argv)
    config.ensure_dirs()
    logging.basicConfig(
        filename=config.LOG_FILE,
        level=logging.DEBUG if args.debug else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.captureWarnings(True)
    os.chmod(config.LOG_FILE, 0o600)

    cfg = config.load_config()
    changed = False
    if args.ca_file:
        path = os.path.abspath(os.path.expanduser(args.ca_file))
        if not os.path.isfile(path):
            print(f"Certificate file not found: {path}")
            return 1
        cfg.update(ca_file=path, ssl_verify=True)
        changed = True
    if args.insecure:
        cfg.update(ssl_verify=False)
        changed = True
    if args.homeserver:
        cfg["homeserver"] = normalize_url(args.homeserver)
        changed = True
    if changed:
        config.save_config(cfg)

    creds = config.load_credentials()
    if args.logout:
        if not creds:
            print("Not logged in.")
            return 0
        if not confirm_logout(creds["device_id"]):
            print("Cancelled.")
            return 1
        asyncio.run(do_logout(cfg, creds))
        return 0
    if args.login or args.new_session or not creds:
        previous = creds if (creds and args.login and not args.new_session) else None
        if args.new_session:
            wipe_store()
        try:
            creds = asyncio.run(do_login(cfg, previous))
        except (KeyboardInterrupt, EOFError):
            print()
            return 1
        if not creds:
            return 1

    try:
        run_curses(cfg, creds)
    except KeyboardInterrupt:
        pass
    except Exception:
        logging.exception("fatal error")
        print(f"matrixc stopped because of an error. Details: {config.LOG_FILE}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
