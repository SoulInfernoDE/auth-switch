"""Proxmox VE and Synology DSM accounts: storage, certificate pinning, API access and switching.

An account is an API token (``user@realm!name``) on a Proxmox VE server. Its
secret lives in the system keyring only; a small file lists the accounts, the
active one per server and, for servers without a trusted certificate, the
fingerprint the user confirmed.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .i18n import _

APP = "auth-switch"
DEFAULT_PORT = 8006
TOKEN_ID = re.compile(r"[\w.+-]+@[\w.-]+![A-Za-z][\w.-]*")
API_METHODS = ("GET", "POST", "PUT", "DELETE")
# Endpoints that hand out tickets or new credentials stay closed, so no secret can end up in a result.
_CREDENTIAL_PATH = re.compile(
    r"^/access/(?:ticket|password|tfa)|/(?:termproxy|vncproxy|spiceproxy|vncwebsocket|mtunnel)\b"
)
# Creating a token returns its secret; reading or changing a token's settings does not.
_TOKEN_PATH = re.compile(r"^/access/users/[^/]+/token(?:/|$)")


class AuthError(RuntimeError):
    """Raised for anything the user has to be told about."""


PROXMOX = "proxmox"
SYNOLOGY = "synology"
DOCKERHUB = "dockerhub"


@dataclass(frozen=True)
class Account:
    host: str
    # The API token for Proxmox VE, the user name for Synology DSM and Docker Hub.
    token_id: str
    active: bool
    kind: str = PROXMOX

    @property
    def user(self) -> str:
        return self.token_id.split("!", 1)[0]


@dataclass
class Profile:
    """Result of checking an account against its server; ``valid`` is ``None`` if the server did not answer."""

    valid: bool | None
    version: str = ""
    detail: str = ""
    # False if the token may do nothing at all, typically privilege separation without any granted role.
    has_rights: bool | None = None
    # Unix time at which the token stops working, 0 if it never expires, None if unknown.
    expires: int | None = None
    # True if the token has only the rights granted to itself (privilege separation), False if it has its user's.
    privsep: bool | None = None


# --- files ------------------------------------------------------------------


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / APP


def accounts_file() -> Path:
    return config_dir() / "accounts.json"


def _write_private(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    temporary.chmod(0o600)
    os.replace(temporary, path)


def _load() -> dict[str, dict]:
    """Return ``{host: {"tokens": [...], "active": id, "fingerprint": hex}}``; never contains a secret."""
    try:
        stored = json.loads(accounts_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    hosts = {}
    for host, entry in stored.items() if isinstance(stored, dict) else ():
        tokens = entry.get("tokens") if isinstance(entry, dict) else None
        if isinstance(tokens, list) and tokens:
            hosts[host] = {
                "kind": SYNOLOGY if entry.get("kind") == SYNOLOGY else PROXMOX,
                "tokens": [str(token) for token in tokens],
                "active": str(entry.get("active") or ""),
                "fingerprint": str(entry.get("fingerprint") or ""),
                "repository": str(entry.get("repository") or ""),
                "blocked": {
                    str(token): sorted({str(path) for path in paths})
                    for token, paths in (entry.get("blocked") or {}).items()
                    if isinstance(paths, list)
                } if isinstance(entry.get("blocked"), dict) else {},
                "ssh": entry.get("ssh") if isinstance(entry.get("ssh"), dict) else {},
                "expires": {
                    str(token): int(value)
                    for token, value in (entry.get("expires") or {}).items()
                    if isinstance(value, int) and not isinstance(value, bool)
                } if isinstance(entry.get("expires"), dict) else {},
            }
    return hosts


def list_accounts(kind: str | None = None) -> list[Account]:
    from . import dockerhub

    accounts = [
        Account(host, token, token == entry["active"], entry["kind"]) for host, entry in _load().items() for token in entry["tokens"]
    ] + dockerhub.list_accounts()
    return [account for account in accounts if kind is None or account.kind == kind]


def load_settings() -> dict:
    settings = {"sounds": True, "check_updates": True, "leak_allow": [], "restricted": {}}
    try:
        stored = json.loads((config_dir() / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return settings
    if isinstance(stored, dict):
        settings.update(stored)
    return settings


def save_settings(settings: dict) -> None:
    _write_private(config_dir() / "config.json", settings)


# --- input ------------------------------------------------------------------


def normalize_host(text: str, default_port: int = DEFAULT_PORT) -> str:
    """Turn a pasted address such as ``https://PVE.lan:8006/#v1`` into ``pve.lan:8006``.

    Without a port, an address with ``https://`` means port 443 as in a browser (a server behind a
    reverse proxy); a bare name means the Proxmox VE port 8006.
    """
    text = text.strip().lower()
    scheme, separator, rest = text.partition("://")
    host = (rest if separator else text).split("/", 1)[0].split("#", 1)[0].split("?", 1)[0]
    if not host:
        return ""
    if has_port(host):
        return host
    return f"{host}:{443 if separator and scheme in ('https', 'http') else default_port}"


def has_port(text: str) -> bool:
    """Whether an address names its port itself (``pve:8006``, ``[fd00::5]:443``)."""
    host = text.strip().split("://", 1)[-1].split("/", 1)[0]
    return "]:" in host if host.startswith("[") else ":" in host


def split_host(host: str) -> tuple[str, int]:
    name, _sep, port = host.rpartition(":")
    return name.strip("[]"), int(port)


def web_interface(host: str) -> str:
    return f"https://{host}/"


# --- keyring ----------------------------------------------------------------


def _keyring():
    try:
        import gi

        gi.require_version("Secret", "1")
        from gi.repository import Secret
    except (ImportError, ValueError):
        raise AuthError(
            _("No system keyring is available (libsecret is missing), so the secret cannot be stored safely.")
        ) from None
    attributes = {"host": Secret.SchemaAttributeType.STRING, "token": Secret.SchemaAttributeType.STRING}
    return Secret, Secret.Schema.new("dev.authswitch.Token", Secret.SchemaFlags.NONE, attributes)


def _keyring_call(action):
    from gi.repository import GLib

    try:
        return action()
    except GLib.Error as error:
        raise AuthError(_("The system keyring refused the request: {detail}").format(detail=error.message)) from None


def store_secret(host: str, token_id: str, secret: str) -> None:
    keyring, schema = _keyring()
    attributes = {"host": host, "token": token_id}
    label = f"Auth-Switch: {token_id} @ {host}"
    stored = _keyring_call(
        lambda: keyring.password_store_sync(schema, attributes, keyring.COLLECTION_DEFAULT, label, secret, None)
    )
    if not stored:
        raise AuthError(_("The secret could not be stored in the system keyring."))


def lookup_secret(host: str, token_id: str) -> str:
    keyring, schema = _keyring()
    return _keyring_call(lambda: keyring.password_lookup_sync(schema, {"host": host, "token": token_id}, None)) or ""


def clear_secret(host: str, token_id: str) -> None:
    keyring, schema = _keyring()
    _keyring_call(lambda: keyring.password_clear_sync(schema, {"host": host, "token": token_id}, None))


# --- TLS --------------------------------------------------------------------


def _format_fingerprint(der: bytes) -> str:
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def certificate_trusted(host: str) -> bool:
    """Whether the system already trusts the server's certificate (e.g. one from Let's Encrypt)."""
    name, port = split_host(host)
    try:
        with socket.create_connection((name, port), timeout=8) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=name):
                return True
    except ssl.SSLCertVerificationError:
        return False
    except OSError as error:
        raise AuthError(_("{host} cannot be reached: {detail}").format(host=host, detail=error)) from None


def server_fingerprint(host: str) -> str:
    """SHA-256 fingerprint of the certificate the server presents right now."""
    name, port = split_host(host)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((name, port), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=name) as tls:
                return _format_fingerprint(tls.getpeercert(binary_form=True))
    except OSError as error:
        raise AuthError(_("{host} cannot be reached: {detail}").format(host=host, detail=error)) from None


def pinned_fingerprint(host: str) -> str:
    return _load().get(host, {}).get("fingerprint", "")


class _Connection(http.client.HTTPSConnection):
    """HTTPS that checks a pinned fingerprint before a single byte of the request is sent."""

    def __init__(self, host: str, fingerprint: str):
        name, port = split_host(host)
        context = ssl.create_default_context()
        if fingerprint:
            # The pin replaces the CA check; it is verified in connect().
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        super().__init__(name, port, context=context, timeout=30)
        self.fingerprint = fingerprint

    def connect(self) -> None:
        super().connect()
        if self.fingerprint and _format_fingerprint(self.sock.getpeercert(binary_form=True)) != self.fingerprint:
            self.close()
            raise AuthError(
                _(
                    "The certificate of {host} is not the one you confirmed. Nothing was sent. If the server got a "
                    "new certificate, add the account again to confirm it."
                ).format(host=f"{self.host}:{self.port}")
            )


# --- API --------------------------------------------------------------------


def _encode(params: dict | None) -> str:
    """Form fields as the Proxmox VE API expects them; a list becomes the same field repeated."""

    def value(item: object) -> str:
        if isinstance(item, bool):
            return "1" if item else "0"
        if isinstance(item, dict):
            return json.dumps(item)
        return str(item)

    fields = []
    for key, item in (params or {}).items():
        if item is None:
            continue
        for element in item if isinstance(item, (list, tuple)) else [item]:
            fields.append((key, value(element)))
    return urllib.parse.urlencode(fields)


def _check_path(path: str, method: str = "GET") -> None:
    segments = path.split("?", 1)[0].split("/")
    if not path.startswith("/") or path.startswith("//") or ".." in segments or any(c.isspace() for c in path):
        raise AuthError(_("The path must start with a single / and stay below /api2/json."))
    if _CREDENTIAL_PATH.search(path) or (method == "POST" and _TOKEN_PATH.search(path)):
        raise AuthError(_("Endpoints that issue tickets or credentials are not available here."))


def request(
    host: str,
    token_id: str,
    secret: str,
    method: str,
    path: str,
    params: dict | None = None,
    fingerprint: str | None = None,
) -> object:
    """Call ``/api2/json`` + ``path`` with an API token; returns the ``data`` member of the answer."""
    method = method.upper()
    if method not in API_METHODS:
        raise AuthError(_("Unsupported method: {method}").format(method=method))
    _check_path(path, method)
    query, body, target = _encode(params), None, "/api2/json" + path
    if method in ("POST", "PUT"):
        body, query = query.encode(), ""
    if query:
        target += ("&" if "?" in target else "?") + query
    headers = {
        "Authorization": f"PVEAPIToken={token_id}={secret}",
        "Accept": "application/json",
        "User-Agent": f"{APP}/{__version__}",
    }
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection = _Connection(host, pinned_fingerprint(host) if fingerprint is None else fingerprint)
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
    except ssl.SSLCertVerificationError:
        message = _("The certificate of {host} is not trusted; add the account again to confirm it.")
        raise AuthError(message.format(host=host)) from None
    except (OSError, http.client.HTTPException) as error:
        raise AuthError(_("{host} cannot be reached: {detail}").format(host=host, detail=error)) from None
    finally:
        connection.close()
    if response.status != 200:
        raise AuthError(f"HTTP {response.status} {response.reason}: {text[:300].strip()}".rstrip(": "))
    try:
        return json.loads(text).get("data")
    except (ValueError, AttributeError):
        return text


def _token_details(host: str, token_id: str, secret: str, fingerprint: str | None = None) -> tuple[int | None, bool | None]:
    """Expiry and privilege separation of a token, read with the token itself.

    The expiry is the earlier of the token's own and its user's, since a token stops working with its user;
    0 if neither expires. Each value is None if the server did not tell.
    """
    user = token_id.split("!", 1)[0]
    try:
        token = request(host, token_id, secret, "GET", _token_path(token_id), fingerprint=fingerprint) or {}
        privsep = bool(int(token["privsep"])) if token.get("privsep") is not None else None
        own = int(token.get("expire") or 0)
    except (AuthError, AttributeError, TypeError, ValueError):
        return None, None
    try:
        account = request(host, token_id, secret, "GET", f"/access/users/{urllib.parse.quote(user, safe='@')}", fingerprint=fingerprint)
        dates = [own, int((account or {}).get("expire") or 0)]
    except (AuthError, AttributeError, TypeError, ValueError):
        return None, privsep
    return min((date for date in dates if date > 0), default=0), privsep


def validate(host: str, token_id: str, secret: str, fingerprint: str | None = None) -> Profile:
    try:
        data = request(host, token_id, secret, "GET", "/version", fingerprint=fingerprint)
    except AuthError as error:
        message = str(error)
        return Profile(valid=False if message.startswith("HTTP 401") else None, detail=message)
    version = data.get("version", "") if isinstance(data, dict) else ""
    try:
        # Every token may read its own effective permissions; an empty answer means it can do nothing.
        rights = bool(request(host, token_id, secret, "GET", "/access/permissions", fingerprint=fingerprint))
    except AuthError:
        rights = None
    expires, privsep = _token_details(host, token_id, secret, fingerprint)
    return Profile(valid=True, version=str(version), has_rights=rights, expires=expires, privsep=privsep)


def stored_expiry(host: str, token_id: str) -> int | None:
    """The expiry seen at the last successful check; it explains a token the server no longer accepts."""
    return _load().get(host, {}).get("expires", {}).get(token_id)


def _remember_expiry(host: str, token_id: str, expires: int) -> None:
    hosts = _load()
    if host in hosts and hosts[host]["expires"].get(token_id) != expires:
        hosts[host]["expires"][token_id] = expires
        _write_private(accounts_file(), hosts)


def fetch_profile(account: Account) -> Profile:
    if account.kind == DOCKERHUB:
        from . import dockerhub

        return dockerhub.fetch_profile(account)
    if account.kind == SYNOLOGY:
        from . import synology

        return synology.fetch_profile(account)
    try:
        secret = lookup_secret(account.host, account.token_id)
    except AuthError as error:
        return Profile(valid=None, detail=str(error), expires=stored_expiry(account.host, account.token_id))
    if not secret:
        return Profile(valid=False, expires=stored_expiry(account.host, account.token_id))
    profile = validate(account.host, account.token_id, secret)
    if profile.valid and profile.expires is not None:
        _remember_expiry(account.host, account.token_id, profile.expires)
    elif profile.expires is None:
        profile.expires = stored_expiry(account.host, account.token_id)
    return profile


EXPIRY_WARNING_DAYS = 14


def expiry_info(expires: int | None, now: float | None = None) -> dict:
    """Describe an expiry for people and tools.

    ``state`` is ``unknown``, ``never``, ``valid``, ``expiring`` (within EXPIRY_WARNING_DAYS) or ``expired``;
    ``days`` counts calendar days left in local time, so 0 means "today".
    """
    if expires is None:
        return {"state": "unknown", "date": None, "days": None}
    if expires == 0:
        return {"state": "never", "date": None, "days": None}
    now = time.time() if now is None else now
    days = (datetime.fromtimestamp(expires).date() - datetime.fromtimestamp(now).date()).days
    state = "expired" if expires <= now else "expiring" if days < EXPIRY_WARNING_DAYS else "valid"
    date = datetime.fromtimestamp(expires, timezone.utc).isoformat().replace("+00:00", "Z")
    return {"state": state, "date": date, "days": max(days, 0)}


# --- actions ----------------------------------------------------------------


def add_account(host: str, token_id: str, secret: str, fingerprint: str = "") -> Account:
    """Check the token against the server, file the secret in the keyring and activate the account."""
    host, token_id, secret = normalize_host(host), token_id.strip(), secret.strip()
    if not TOKEN_ID.fullmatch(token_id):
        raise AuthError(_("The token ID must look like user@realm!name, for example root@pam!auth-switch."))
    profile = validate(host, token_id, secret, fingerprint)
    if profile.valid is False:
        raise AuthError(_("{host} rejected the token.").format(host=host))
    if not profile.valid:
        raise AuthError(profile.detail or _("{host} did not answer like a Proxmox VE server.").format(host=host))
    store_secret(host, token_id, secret)
    return remember_account(host, token_id, fingerprint, PROXMOX, profile.expires)


def remember_account(host: str, token_id: str, fingerprint: str, kind: str, expires: int | None = None) -> Account:
    """File a checked account whose secret is in the keyring already."""
    hosts = _load()
    if host in hosts and hosts[host]["kind"] != kind:
        raise AuthError(_("{host} is set up as another kind of server already.").format(host=host))
    entry = hosts.setdefault(host, {"kind": kind, "tokens": [], "active": "", "fingerprint": "", "repository": "", "blocked": {}})
    if token_id not in entry["tokens"]:
        # A new account becomes active; a new secret for a known one leaves the active account as it is.
        entry["tokens"].append(token_id)
        entry["active"] = token_id
    entry["active"] = entry["active"] or token_id
    entry["fingerprint"] = fingerprint
    if expires is not None:
        entry.setdefault("expires", {})[token_id] = expires
    _write_private(accounts_file(), hosts)
    return Account(host, token_id, entry["active"] == token_id, kind)


def _on_host(account: Account, host: str | None) -> bool:
    if not host:
        return True
    if account.host in (host, normalize_host(host)):
        return True
    # A name without a port also finds a server on another port than 8006.
    return not has_port(host) and split_host(account.host)[0] == host.strip().lower().split("://", 1)[-1].strip("/")


def find_account(token_or_user: str, host: str | None = None, kind: str | None = None) -> Account:
    """Resolve a token ID, or a user that has exactly one token, to a known account."""
    wanted = token_or_user.strip().lower()
    candidates = [account for account in list_accounts(kind) if _on_host(account, host)]
    matches = [a for a in candidates if a.token_id.lower() == wanted] or [
        a for a in candidates if a.user.lower() == wanted
    ]
    if not matches:
        known = ", ".join(f"{a.token_id} @ {a.host}" for a in list_accounts()) or _("none")
        raise AuthError(_("No account '{user}'. Known accounts: {known}").format(user=token_or_user, known=known))
    if len(matches) > 1:
        raise AuthError(_("'{user}' is ambiguous; pass the full token ID and a hostname.").format(user=token_or_user))
    return matches[0]


def switch_account(token_or_user: str, host: str | None = None, kind: str | None = None) -> dict:
    account = find_account(token_or_user, host, kind)
    if account.kind == DOCKERHUB:
        from . import dockerhub

        dockerhub.switch(account)
        return {"host": account.host, "token_id": account.token_id}
    hosts = _load()
    hosts[account.host]["active"] = account.token_id
    _write_private(accounts_file(), hosts)
    return {"host": account.host, "token_id": account.token_id}


def remove_account(account: Account) -> None:
    if account.kind == DOCKERHUB:
        from . import dockerhub

        return dockerhub.remove(account)
    if account.kind == SYNOLOGY:
        from . import synology

        synology.forget(account)
    clear_secret(account.host, account.token_id)
    hosts = _load()
    entry = hosts.get(account.host)
    if not entry:
        return
    entry["tokens"] = [token for token in entry["tokens"] if token != account.token_id]
    entry["expires"].pop(account.token_id, None)
    if not entry["tokens"]:
        del hosts[account.host]
    elif entry["active"] == account.token_id:
        entry["active"] = entry["tokens"][0]
    _write_private(accounts_file(), hosts)


def active_account(host: str | None = None, kind: str = PROXMOX) -> Account:
    active = [account for account in list_accounts(kind) if account.active and _on_host(account, host)]
    if not active:
        if kind == DOCKERHUB:
            raise AuthError(_("No Docker Hub account is set up."))
        if kind == SYNOLOGY:
            raise AuthError(_("No Synology DSM account is set up for this server."))
        raise AuthError(_("No Proxmox VE account is set up for this server."))
    if len(active) > 1:
        if kind == SYNOLOGY:
            raise AuthError(_("Several Synology DSM servers are known; pass a hostname."))
        raise AuthError(_("Several Proxmox VE servers are known; pass a hostname."))
    return active[0]


def _active_secret(account: Account) -> str:
    secret = lookup_secret(account.host, account.token_id)
    if not secret:
        message = _("No secret for {token} in the system keyring; add the account again.")
        raise AuthError(message.format(token=account.token_id))
    return secret


def api(method: str, path: str, params: dict | None = None, host: str | None = None) -> object:
    """Call the API of a server as its active account."""
    account = active_account(host)
    check_blocked(account, path, params)
    return filter_blocked(account, request(account.host, account.token_id, _active_secret(account), method, path, params))


# --- token permissions ------------------------------------------------------

def permission_roles() -> list[tuple[str, str, str]]:
    """Built-in Proxmox VE roles offered as switches: (role, title, what it allows)."""
    return [
        ("PVEAuditor", _("Read everything"), _("See guests, nodes, storage and settings without changing them")),
        ("PVEVMUser", _("Use guests"), _("Start, stop, open the console and back up virtual machines and containers")),
        ("PVEVMAdmin", _("Manage guests"), _("Create, configure, migrate and delete virtual machines and containers")),
        ("PVEDatastoreAdmin", _("Manage storage"), _("Add storage, upload images and manage backups")),
        ("PVEPoolAdmin", _("Manage pools"), _("Create resource pools and assign guests to them")),
        ("PVEUserAdmin", _("Manage accounts"), _("Create, change and delete users, groups and their API tokens")),
        ("PVESDNAdmin", _("Manage networks"), _("Configure software-defined networks (SDN)")),
        ("PVESysAdmin", _("Administer nodes"), _("Node settings, network, updates and services")),
        ("Administrator", _("Full access"), _("Everything, including changing permissions")),
    ]


def _token_path(token_id: str) -> str:
    user, name = token_id.split("!", 1)
    return f"/access/users/{urllib.parse.quote(user, safe='@')}/token/{urllib.parse.quote(name)}"


def token_permissions(host: str, token_id: str, manager: Account) -> dict:
    """Roles the token holds on "/" and whether it is privilege-separated, as seen by ``manager``."""
    secret = _active_secret(manager)
    info = request(host, manager.token_id, secret, "GET", _token_path(token_id))
    acl = request(host, manager.token_id, secret, "GET", "/access/acl")
    roles = {
        entry.get("roleid")
        for entry in acl or []
        if entry.get("type") == "token" and entry.get("ugid") == token_id and entry.get("path") == "/"
    }
    return {"privsep": bool(int((info or {}).get("privsep", 1))), "roles": roles}


def set_token_roles(host: str, token_id: str, add: set[str], remove: set[str], manager: Account) -> None:
    """Grant and revoke roles on "/" for the token, using ``manager``'s rights to do so."""
    secret = _active_secret(manager)
    for roles, delete in ((add, False), (remove, True)):
        if roles:
            params = {"path": "/", "roles": ",".join(sorted(roles)), "tokens": token_id, "propagate": True}
            if delete:
                params["delete"] = True
            request(host, manager.token_id, secret, "PUT", "/access/acl", params)


# --- access to single resources ---------------------------------------------

NO_ACCESS = "NoAccess"


def managers_for(host: str, token_id: str) -> list[Account]:
    """Accounts of ``host`` that may change rights, best first: another account than the token, active first."""
    candidates = [account for account in list_accounts() if account.host == host]
    return sorted(candidates, key=lambda a: (a.token_id == token_id, not a.active))


def list_resources(host: str, manager: Account) -> list[dict]:
    """Guests, storages and nodes of the cluster with the ACL path that controls access to them."""
    data = request(host, manager.token_id, _active_secret(manager), "GET", "/cluster/resources") or []
    found: dict[str, dict] = {}
    for item in data:
        kind = item.get("type")
        if kind in ("qemu", "lxc") and item.get("vmid") is not None:
            path, label = f"/vms/{item['vmid']}", f"{item['vmid']} · {item.get('name') or ''}".rstrip(" ·")
        elif kind == "storage" and item.get("storage"):
            path, label = f"/storage/{item['storage']}", str(item["storage"])
        elif kind == "node" and item.get("node"):
            path, label = f"/nodes/{item['node']}", str(item["node"])
        else:
            continue
        # Storages are listed once per node but share one ACL path.
        found.setdefault(path, {"path": path, "kind": kind, "label": label, "node": item.get("node", ""),
                                "status": item.get("status", "") if kind in ("qemu", "lxc") else ""})
    order = {"qemu": 0, "lxc": 0, "storage": 1, "node": 2}
    return sorted(found.values(), key=lambda r: (order[r["kind"]], r["path"]))


def denied_paths(host: str, token_id: str, manager: Account) -> set[str]:
    acl = request(host, manager.token_id, _active_secret(manager), "GET", "/access/acl") or []
    return {
        entry.get("path")
        for entry in acl
        if entry.get("type") == "token" and entry.get("ugid") == token_id and entry.get("roleid") == NO_ACCESS
    }


def set_denied(host: str, token_id: str, path: str, denied: bool, manager: Account) -> None:
    """Deny the token access to ``path`` with the NoAccess role, which overrides rights inherited from above."""
    params = {"path": path, "roles": NO_ACCESS, "tokens": token_id, "propagate": True}
    if not denied:
        params["delete"] = True
    request(host, manager.token_id, _active_secret(manager), "PUT", "/access/acl", params)


def local_blocks(host: str, token_id: str) -> set[str]:
    """Paths the MCP server refuses for this token, whatever the server enforces."""
    return set(_load().get(host, {}).get("blocked", {}).get(token_id, []))


def _store_local_block(host: str, token_id: str, path: str, blocked: bool) -> None:
    hosts = _load()
    if host not in hosts:
        return
    paths = set(hosts[host]["blocked"].get(token_id, []))
    paths = paths | {path} if blocked else paths - {path}
    hosts[host]["blocked"][token_id] = sorted(paths)
    _write_private(accounts_file(), hosts)


def adopt_server_blocks(host: str, token_id: str, server_denied: set[str]) -> None:
    """Take blocks set on the server (e.g. in the web interface) into the local list, so the MCP server keeps to them."""
    for path in server_denied - local_blocks(host, token_id):
        _store_local_block(host, token_id, path, True)


def _set_privsep(host: str, token_id: str, enabled: bool, manager: Account) -> None:
    request(host, manager.token_id, _active_secret(manager), "PUT", _token_path(token_id), {"privsep": enabled})


def set_access(host: str, token_id: str, path: str, denied: bool, manager: Account, privsep: bool, server_denied: set[str]) -> None:
    """Block or allow ``path`` for the token: always for the MCP server, and on the server when that takes effect.

    A token that blocked a path for itself also lost the right to change permissions there. To lift such a block
    it briefly drops privilege separation, which gives it its user's rights back, and turns it on again.
    """
    _store_local_block(host, token_id, path, denied)
    if denied and privsep:
        set_denied(host, token_id, path, True, manager)
    elif not denied and path in server_denied:
        try:
            set_denied(host, token_id, path, False, manager)
        except AuthError as error:
            if not str(error).startswith("HTTP 403") or manager.token_id != token_id or not privsep:
                raise
            _set_privsep(host, token_id, False, manager)
            try:
                set_denied(host, token_id, path, False, manager)
            finally:
                _set_privsep(host, token_id, True, manager)


def enable_server_blocking(host: str, token_id: str, manager: Account) -> None:
    """Give the token Administrator on "/" and then privilege separation, so NoAccess blocks take effect.

    The token keeps all rights; the role is checked to be in place before separation is turned on, so the
    token never ends up without rights.
    """
    secret = _active_secret(manager)
    params = {"path": "/", "roles": "Administrator", "tokens": token_id, "propagate": True}
    request(host, manager.token_id, secret, "PUT", "/access/acl", params)
    acl = request(host, manager.token_id, secret, "GET", "/access/acl") or []
    if not any(e.get("type") == "token" and e.get("ugid") == token_id and e.get("path") == "/" and e.get("roleid") == "Administrator" for e in acl):
        raise AuthError(_("The Administrator role could not be granted; privilege separation was left off."))
    _set_privsep(host, token_id, True, manager)
    for path in local_blocks(host, token_id):
        set_denied(host, token_id, path, True, manager)


def _blocked_targets(account: Account) -> tuple[set[str], set[str], set[str]]:
    vms, storages, nodes = set(), set(), set()
    for path in local_blocks(account.host, account.token_id):
        kind, _sep, name = path.strip("/").partition("/")
        {"vms": vms, "storage": storages, "nodes": nodes}.get(kind, set()).add(name)
    return vms, storages, nodes


def check_blocked(account: Account, path: str, params: dict | None) -> None:
    """Refuse API calls that touch a resource the user blocked for this token."""
    vms, storages, nodes = _blocked_targets(account)
    params = params or {}
    target = path.split("?", 1)[0]
    query = dict(urllib.parse.parse_qsl(path.split("?", 1)[1])) if "?" in path else {}
    values = {**query, **{key: str(value) for key, value in params.items()}}
    named_vms = set(str(values.get("vmid", "")).split(",")) | {str(values.get("newid", ""))}
    hits = [f"/vms/{vm}" for vm in vms if re.search(rf"/(?:qemu|lxc)/{re.escape(vm)}(?:/|$)", target) or vm in named_vms]
    hits += [f"/storage/{st}" for st in storages if re.search(rf"/storage/{re.escape(st)}(?:/|$)", target) or values.get("storage") == st]
    hits += [
        f"/nodes/{node}" for node in nodes
        if target == f"/nodes/{node}" or target.startswith(f"/nodes/{node}/") or node in (values.get("node"), values.get("target"))
    ]
    if hits:
        raise AuthError(_("Blocked for this account in Auth-Switch: {path}").format(path=hits[0]))


def filter_blocked(account: Account, data: object) -> object:
    """Leave blocked guests, storages and nodes out of list results."""
    vms, storages, nodes = _blocked_targets(account)
    if not isinstance(data, list) or not (vms or storages or nodes):
        return data

    def hidden(item: object) -> bool:
        if not isinstance(item, dict):
            return False
        return (
            str(item.get("vmid", "")) in vms
            or (item.get("storage") in storages and item.get("type") in (None, "storage"))
            or item.get("node") in nodes
        )

    return [item for item in data if not hidden(item)]


# --- subscription and package repositories ---------------------------------

ENTERPRISE, NO_SUBSCRIPTION, NEEDS_SETUP = "enterprise", "no-subscription", "needs-setup"


def stored_repository(host: str) -> str:
    return _load().get(host, {}).get("repository", "")


def _store_repository(host: str, state: str) -> None:
    hosts = _load()
    if host in hosts:
        hosts[host]["repository"] = state
        _write_private(accounts_file(), hosts)


def _enterprise_entries(state: dict) -> list[tuple[str, int, dict]]:
    """Enabled repositories that point at the paid enterprise mirror, as (file, index, entry)."""
    found = []
    for file in state.get("files") or []:
        for index, entry in enumerate(file.get("repositories") or []):
            if entry.get("Enabled") and any("enterprise.proxmox.com" in uri for uri in entry.get("URIs") or []):
                found.append((file.get("path", ""), index, entry))
    return found


def _standard(state: dict, handle: str) -> dict:
    return next((repo for repo in state.get("standard-repos") or [] if repo.get("handle") == handle), {})


def inspect_server(host: str, manager: Account) -> dict:
    """Subscription and repository state of every node, read with ``manager``'s rights."""
    secret = _active_secret(manager)
    nodes = {}
    for node in request(host, manager.token_id, secret, "GET", "/nodes") or []:
        name = node.get("node")
        if not name or node.get("status") not in (None, "online"):
            continue
        subscription = request(host, manager.token_id, secret, "GET", f"/nodes/{name}/subscription") or {}
        repositories = request(host, manager.token_id, secret, "GET", f"/nodes/{name}/apt/repositories") or {}
        nodes[name] = {
            "subscribed": subscription.get("status") == "active",
            "enterprise_enabled": bool(_enterprise_entries(repositories)),
            "no_subscription_enabled": _standard(repositories, "no-subscription").get("status") == 1,
        }
    if not nodes:
        raise AuthError(_("No node of {host} could be read.").format(host=host))
    if all(node["subscribed"] for node in nodes.values()):
        state = ENTERPRISE
    elif all(node["subscribed"] or (node["no_subscription_enabled"] and not node["enterprise_enabled"]) for node in nodes.values()):
        state = NO_SUBSCRIPTION
    else:
        state = NEEDS_SETUP
    _store_repository(host, state)
    return {"state": state, "nodes": nodes}


def use_no_subscription_repository(host: str, manager: Account) -> list[str]:
    """On every node without a subscription: enable the no-subscription repositories, disable the enterprise ones.

    Goes through the API (``/nodes/NODE/apt/repositories``), so it works for the
    old ``.list`` and the new ``.sources`` format alike and covers Ceph.
    """
    secret = _active_secret(manager)
    changed = []
    for name, node in inspect_server(host, manager)["nodes"].items():
        if node["subscribed"]:
            continue
        path = f"/nodes/{name}/apt/repositories"
        state = request(host, manager.token_id, secret, "GET", path) or {}
        enterprise = _enterprise_entries(state)
        wanted = {"no-subscription"}
        if any("/ceph" in uri for _file, _index, entry in enterprise for uri in entry.get("URIs") or []):
            wanted |= {r["handle"] for r in state.get("standard-repos") or [] if str(r.get("handle", "")).startswith("ceph-") and r["handle"].endswith("-no-subscription")}
        for handle in sorted(wanted):
            if _standard(state, handle).get("status") != 1:
                request(host, manager.token_id, secret, "PUT", path, {"handle": handle})
                changed.append(f"{name}: + {handle}")
        for file, index, entry in enterprise:
            request(host, manager.token_id, secret, "POST", path, {"path": file, "index": index, "enabled": False})
            changed.append(f"{name}: - {' '.join(entry.get('Components') or [])} ({file})")
    inspect_server(host, manager)
    return changed


# Hides the "No valid subscription" notice and keeps it hidden after updates of
# proxmox-widget-toolkit through an APT hook. Runs as root on the node.
NOTICE_FIX_SCRIPT = r"""set -e
cat > /usr/local/sbin/pve-subscription-notice-hook <<'HOOK'
#!/bin/sh
# Installed by Auth-Switch: hides the "No valid subscription" notice of the web interface.
# Remove this file and /etc/apt/apt.conf.d/99-pve-subscription-notice to undo it.
f=/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js
[ -f "$f" ] || exit 0
grep -q "No valid sub" "$f" || exit 0
saved=
backup() { [ -n "$saved" ] || cp "$f" "$f.auth-switch.orig"; saved=1; }
# Other recipes comment out the dialog, which also stops the action behind it; undo that first.
if grep -q "void({ //" "$f"; then
    backup
    sed -Ezi "s/(void\(\{ \/\/)+(Ext\.Msg\.show)/\2/g" "$f"
fi
# Only the check in checked_command is changed, so the action behind the notice still runs.
if grep -Ezq "!res \|\|\s*res\s*\.data\.status\.toLowerCase\(\) !== 'active'" "$f"; then
    backup
    sed -Ezi "s/(!res \|\|\s*)res\s*\.data\.status\.toLowerCase\(\) !== 'active'/\1false/" "$f"
fi
[ -n "$saved" ] || exit 0
# Restart a moment later: the console that may be running this is served by pveproxy and should report back first.
systemd-run --quiet --on-active=3 /bin/systemctl restart pveproxy.service 2>/dev/null || systemctl restart pveproxy.service || true
exit 0
HOOK
chmod 0755 /usr/local/sbin/pve-subscription-notice-hook
echo 'DPkg::Post-Invoke { "/usr/local/sbin/pve-subscription-notice-hook || true"; };' > /etc/apt/apt.conf.d/99-pve-subscription-notice
/usr/local/sbin/pve-subscription-notice-hook
echo "auth-switch: subscription notice removed on $(hostname)"
"""


NOTICE_REMOVED, NOTICE_SHOWN, NOTICE_BROKEN, NOTICE_UNKNOWN = "removed", "shown", "broken", "unknown"


def _public_get(host: str, path: str) -> str:
    """GET a public file of the web interface, without any credentials."""
    connection = _Connection(host, pinned_fingerprint(host))
    try:
        connection.request("GET", path, headers={"User-Agent": f"{APP}/{__version__}"})
        response = connection.getresponse()
        text = response.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as error:
        raise AuthError(_("{host} cannot be reached: {detail}").format(host=host, detail=error)) from None
    finally:
        connection.close()
    if response.status != 200:
        raise AuthError(f"HTTP {response.status} {response.reason}")
    return text


def notice_status(host: str) -> str:
    """Whether the web interface still shows the subscription notice, read from the file it serves to everyone."""
    page = _public_get(host, "/")
    script = re.search(r'src="(/proxmoxlib\.js[^"]*)"', page)
    source = _public_get(host, script.group(1) if script else "/proxmoxlib.js")
    if "No valid sub" not in source:
        return NOTICE_UNKNOWN
    if "void({ //Ext.Msg.show" in source:
        # Another recipe commented out the dialog; that also stops the actions behind it.
        return NOTICE_BROKEN
    if re.search(r"!res \|\|\s*res\s*\.data\.status\.toLowerCase\(\) !== 'active'", source):
        return NOTICE_SHOWN
    return NOTICE_REMOVED


def ssh_command(host: str, timeout: int = 10) -> list[str]:
    """ssh as root without any question; uses the key of "SSH for my terminal" while it is switched on."""
    from . import sshaccess

    # A neutral locale on the server: one it lacks makes its tools print warnings into the output.
    command = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={timeout}", "-o", "SetEnv=LC_ALL=C.UTF-8"]
    if sshaccess.status(host)["enabled"]:
        command += ["-i", str(sshaccess._key_file(host)), "-o", "IdentitiesOnly=yes"]
    return command + [f"root@{split_host(host)[0]}"]


def ssh_ready(host: str) -> bool:
    """Whether SSH as root works without any question, i.e. with a known host key and a usable key."""
    if not shutil.which("ssh"):
        return False
    try:
        return subprocess.run(ssh_command(host, 8) + ["true"], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def notice_fix_command() -> str:
    """One line to paste into a root shell of the node."""
    import base64

    encoded = base64.b64encode(NOTICE_FIX_SCRIPT.encode()).decode()
    return f"echo {encoded} | base64 -d | sh"


def node_shell_url(host: str, node: str) -> str:
    return f"https://{host}/?console=shell&xtermjs=1&vmid=0&vmname=&node={urllib.parse.quote(node)}&cmd="


def remove_notice_via_ssh(host: str) -> str:
    return run_as_root(host, NOTICE_FIX_SCRIPT, 180)


def run_as_root(host: str, script: str, timeout: int) -> str:
    """Run ``script`` as root over SSH with the user's own keys; never asks for or stores a password."""
    if not shutil.which("ssh"):
        raise AuthError(_("ssh is not installed."))
    name = split_host(host)[0]
    try:
        proc = subprocess.run(
            ssh_command(host) + ["sh", "-s"],
            input=script, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise AuthError(_("SSH to {host} timed out.").format(host=name)) from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
        raise AuthError(_("SSH as root@{host} failed: {detail}").format(host=name, detail=detail[0]))
    return proc.stdout.strip()


# --- server maintenance ------------------------------------------------------

# Codes the API accepts for the default language of the web interface, with the name of each language in itself.
WEB_LANGUAGES = [
    ("ar", "العربية"), ("ca", "Català"), ("da", "Dansk"), ("de", "Deutsch"), ("en", "English"),
    ("es", "Español"), ("eu", "Euskara"), ("fa", "فارسی"), ("fr", "Français"), ("he", "עברית"),
    ("hr", "Hrvatski"), ("it", "Italiano"), ("ja", "日本語"), ("ka", "ქართული"), ("kr", "한국어"),
    ("nb", "Norsk bokmål"), ("nl", "Nederlands"), ("nn", "Norsk nynorsk"), ("pl", "Polski"),
    ("pt_BR", "Português (Brasil)"), ("ru", "Русский"), ("sl", "Slovenščina"), ("sv", "Svenska"),
    ("tr", "Türkçe"), ("ukr", "Українська"), ("zh_CN", "简体中文"), ("zh_TW", "繁體中文"),
]


def get_web_language(host: str, manager: Account) -> str:
    """Default language of the web interface ("" means: follow the browser)."""
    options = request(host, manager.token_id, _active_secret(manager), "GET", "/cluster/options") or {}
    return str(options.get("language") or "")


def set_web_language(host: str, language: str, manager: Account) -> None:
    params = {"language": language} if language else {"delete": "language"}
    request(host, manager.token_id, _active_secret(manager), "PUT", "/cluster/options", params)


def wait_for_task(host: str, node: str, upid: str, manager: Account, timeout: float = 300) -> None:
    import time

    secret, deadline = _active_secret(manager), time.monotonic() + timeout
    path = f"/nodes/{node}/tasks/{urllib.parse.quote(upid, safe='')}/status"
    while time.monotonic() < deadline:
        status = request(host, manager.token_id, secret, "GET", path) or {}
        if status.get("status") == "stopped":
            if status.get("exitstatus") not in ("OK", None):
                raise AuthError(_("Task on {node} failed: {status}").format(node=node, status=status.get("exitstatus")))
            return
        time.sleep(2)
    raise AuthError(_("Task on {node} did not finish in time.").format(node=node))


def node_updates(host: str, manager: Account, refresh: bool = False) -> list[dict]:
    """Version and pending package updates of every online node; ``refresh`` runs apt update first."""
    secret = _active_secret(manager)
    local = {
        entry.get("name")
        for entry in request(host, manager.token_id, secret, "GET", "/cluster/status") or []
        if entry.get("type") == "node" and entry.get("local")
    }
    result = []
    for node in request(host, manager.token_id, secret, "GET", "/nodes") or []:
        name = node.get("node")
        if not name or node.get("status") not in (None, "online"):
            continue
        if refresh:
            upid = request(host, manager.token_id, secret, "POST", f"/nodes/{name}/apt/update")
            if isinstance(upid, str) and upid:
                wait_for_task(host, name, upid, manager)
        status = request(host, manager.token_id, secret, "GET", f"/nodes/{name}/status") or {}
        updates = request(host, manager.token_id, secret, "GET", f"/nodes/{name}/apt/update") or []
        versions = request(host, manager.token_id, secret, "GET", f"/nodes/{name}/apt/versions") or []
        version = str(status.get("pveversion") or "").split("/")
        result.append({
            "node": name,
            "version": version[1] if len(version) > 1 else "",
            "updates": len(updates),
            "packages": sorted(str(update.get("Package", "")) for update in updates),
            "local": name in local,
            "reboot": newer_kernel_installed(status, versions),
        })
    return sorted(result, key=lambda entry: entry["node"])


_KERNEL_PACKAGE = re.compile(r"^(?:proxmox|pve)-kernel-(\d+\.\d+\.\d+-\d+)-pve(?:-signed)?$")


def _version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version))


def newer_kernel_installed(status: dict, versions: list) -> bool:
    """Whether a kernel newer than the running one is installed, i.e. a reboot is pending."""
    running = str((status.get("current-kernel") or {}).get("release") or "").removesuffix("-pve")
    installed = [
        match.group(1)
        for package in versions
        if package.get("CurrentState") == "Installed" and (match := _KERNEL_PACKAGE.match(str(package.get("Package", ""))))
    ]
    return bool(running and installed) and max(map(_version_key, installed)) > _version_key(running)


UPGRADE_SCRIPT = r"""set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade
pveversion
latest=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -n 1)
if [ -n "$latest" ] && [ "$latest" != "$(uname -r)" ]; then echo AUTH-SWITCH-REBOOT; fi
"""


def upgrade_via_ssh(host: str) -> dict:
    """Install all updates of the node behind ``host`` like the web interface's Upgrade button does."""
    output = run_as_root(host, UPGRADE_SCRIPT, 3600)
    lines = [line for line in output.splitlines() if line.strip()]
    return {
        "reboot": "AUTH-SWITCH-REBOOT" in lines,
        "version": next((line for line in reversed(lines) if line.startswith("pve-manager/")), ""),
    }


def running_guests(host: str, node: str, manager: Account) -> list[dict]:
    """Guests running on ``node``, with whether they start again by themselves after a reboot."""
    secret = _active_secret(manager)
    guests = []
    for kind in ("qemu", "lxc"):
        for guest in request(host, manager.token_id, secret, "GET", f"/nodes/{node}/{kind}") or []:
            if guest.get("status") != "running":
                continue
            config = request(host, manager.token_id, secret, "GET", f"/nodes/{node}/{kind}/{guest['vmid']}/config") or {}
            guests.append({
                "vmid": guest["vmid"],
                "name": guest.get("name") or "",
                "kind": kind,
                "onboot": bool(int(config.get("onboot") or 0)),
            })
    return sorted(guests, key=lambda guest: int(guest["vmid"]))


def reboot_node(host: str, node: str, manager: Account) -> None:
    """Reboot like the web interface does: guests are shut down first, those marked "start at boot" come back."""
    request(host, manager.token_id, _active_secret(manager), "POST", f"/nodes/{node}/status", {"command": "reboot"})


def wait_until_back(host: str, manager: Account, timeout: float = 900) -> bool:
    """After a reboot: wait until the server answered as gone once and then answers again."""
    import time

    secret, deadline, gone = _active_secret(manager), time.monotonic() + timeout, False
    while time.monotonic() < deadline:
        time.sleep(5)
        try:
            request(host, manager.token_id, secret, "GET", "/version")
        except AuthError:
            gone = True
            continue
        if gone:
            return True
    return False


def upgrade_console_url(host: str, node: str) -> str:
    """The web interface's own upgrade console, which runs apt in a root terminal after the user logs in."""
    return f"https://{host}/?console=upgrade&xtermjs=1&vmid=0&vmname=&node={urllib.parse.quote(node)}&cmd="


def major_upgrade_guide(version: str) -> str:
    try:
        major = int(version.split(".", 1)[0])
    except ValueError:
        return ""
    return f"https://pve.proxmox.com/wiki/Upgrade_from_{major}_to_{major + 1}"


def describe_accounts(check: bool = True, kind: str | None = None) -> list[dict]:
    """Plain-data view of all accounts (or those of one kind of server); never includes a secret."""
    described = []
    if kind in (None, DOCKERHUB):
        from . import dockerhub

        described += dockerhub.describe_accounts()
    for account in list_accounts(kind):
        if account.kind == DOCKERHUB:
            continue
        entry = {
            "host": account.host,
            "token_id": account.token_id,
            "active": account.active,
            "pinned_certificate": bool(pinned_fingerprint(account.host)),
            "repository": stored_repository(account.host),
        }
        if account.kind == SYNOLOGY:
            entry = {"host": account.host, "user": account.token_id, "active": account.active,
                     "pinned_certificate": entry["pinned_certificate"]}
            if check:
                profile = fetch_profile(account)
                entry.update(account_valid=profile.valid, version=profile.version, model=profile.detail if profile.valid else "")
            described.append(entry)
            continue
        if check:
            profile = fetch_profile(account)
            expiry = expiry_info(profile.expires)
            entry.update(
                token_valid=profile.valid,
                version=profile.version,
                privilege_separated=profile.privsep,
                expiry=expiry["state"],
                expires=expiry["date"],
                expires_in_days=expiry["days"],
            )
        described.append(entry)
    return described


def environment(host: str | None = None) -> dict[str, str]:
    """Variables that hand the active account to common Proxmox tools (Terraform providers, Ansible)."""
    account = active_account(host)
    secret = _active_secret(account)
    name, port = split_host(account.host)
    return {
        "PROXMOX_VE_ENDPOINT": f"https://{account.host}/",
        "PROXMOX_VE_API_TOKEN": f"{account.token_id}={secret}",
        "PM_API_URL": f"https://{account.host}/api2/json",
        "PM_API_TOKEN_ID": account.token_id,
        "PM_API_TOKEN_SECRET": secret,
        "PROXMOX_HOST": name,
        "PROXMOX_PORT": str(port),
        "PROXMOX_USER": account.user,
        "PROXMOX_TOKEN_ID": account.token_id.split("!", 1)[1],
        "PROXMOX_TOKEN_SECRET": secret,
    }


def get_git_email() -> str:
    try:
        return subprocess.run(
            ["git", "config", "--global", "--get", "user.email"], capture_output=True, text=True, timeout=10
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


# --- MCP clients ------------------------------------------------------------

MCP_NAME = APP


def mcp_command() -> list[str]:
    script = shutil.which("auth-switch-mcp")
    return [script] if script else [sys.executable, "-m", "authswitch.mcp"]


def claude_cli() -> str | None:
    return shutil.which("claude")


def claude_code_file() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~")
    return Path(base) / ".claude.json"


def claude_desktop_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "Claude" / "claude_desktop_config.json"


def claude_targets() -> list[str]:
    """Which of Claude Code ("code", also behind the desktop app's Code tab) and Claude Desktop ("desktop") are installed."""
    targets = []
    if claude_cli() or claude_code_file().exists():
        targets.append("code")
    if claude_desktop_file().parent.is_dir():
        targets.append("desktop")
    return targets


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _set_mcp_entry(path: Path, entry: dict | None) -> None:
    """Add or remove our entry in a client's configuration, keeping everything else and the file's mode."""
    config = _read_json(path) if path.exists() else {}
    servers = config.setdefault("mcpServers", {})
    if entry is None:
        servers.pop(MCP_NAME, None)
    else:
        servers[MCP_NAME] = entry
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + f".{APP}-tmp")
    temporary.write_text(json.dumps(config, indent=2), encoding="utf-8")
    temporary.chmod(path.stat().st_mode & 0o777 if path.exists() else 0o600)
    os.replace(temporary, path)


def claude_registered() -> bool:
    files = {"code": claude_code_file(), "desktop": claude_desktop_file()}
    return any(MCP_NAME in (_read_json(files[target]).get("mcpServers") or {}) for target in claude_targets())


def claude_register() -> None:
    command = mcp_command()
    for target in claude_targets():
        if target == "code" and claude_cli():
            subprocess.run(["claude", "mcp", "remove", "--scope", "user", MCP_NAME], capture_output=True, timeout=60)
            proc = subprocess.run(
                ["claude", "mcp", "add", "--scope", "user", MCP_NAME, "--", *command], capture_output=True, text=True, timeout=60
            )
            if proc.returncode != 0:
                raise AuthError((proc.stderr or proc.stdout).strip() or "claude mcp add failed")
        elif target == "code":
            _set_mcp_entry(claude_code_file(), {"type": "stdio", "command": command[0], "args": command[1:], "env": {}})
        else:
            _set_mcp_entry(claude_desktop_file(), {"command": command[0], "args": command[1:]})


def claude_unregister() -> None:
    for target in claude_targets():
        if target == "code" and claude_cli():
            subprocess.run(["claude", "mcp", "remove", "--scope", "user", MCP_NAME], capture_output=True, timeout=60)
        elif target == "code":
            _set_mcp_entry(claude_code_file(), None)
        else:
            _set_mcp_entry(claude_desktop_file(), None)


def mcp_client_config() -> str:
    """The ``mcpServers`` entry most MCP clients accept in their configuration file."""
    command = mcp_command()
    entry = {"type": "stdio", "command": command[0], "args": command[1:]}
    return json.dumps({"mcpServers": {MCP_NAME: entry}}, indent=2)
