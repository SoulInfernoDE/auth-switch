"""Docker Hub accounts: a personal access token that can do nothing but read.

A personal access token of Docker Hub is good for every repository of its account, private ones
included, and cannot be narrowed down. So only tokens that may pull and nothing else are accepted,
and that is asked again before every use: the sign-in service says what a token would be allowed to
do with an image of the account, without the image or the registry being touched. If the answer is
not clearly "pull only", the token is refused.

There is deliberately no call that pushes, deletes, creates or lists anything, or that changes a
repository's visibility. Accounts are kept in a file of their own, because versions before this one
take every account they do not know for a Proxmox VE token and would send it as such.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

from . import __version__, core
from .i18n import _

KIND = "dockerhub"
HOST = "docker.io:443"
NAME = "Docker Hub"
TOKEN_PAGE = "https://app.docker.com/settings/personal-access-tokens"
AUTH_SERVER, SERVICE = "auth.docker.io", "registry.docker.io"
ALLOWED = {"pull"}

_USER = re.compile(r"[a-z0-9]{2,40}")
_REPOSITORY = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
# Anything else, a password above all, is refused before it is sent anywhere.
_TOKEN = re.compile(r"dckr_pat_[A-Za-z0-9_-]{20,}")


class TooManyRights(core.AuthError):
    """The token may do more than read."""


def too_many_rights() -> TooManyRights:
    return TooManyRights(_(
        "This token may do more than read, so it is not used. Revoke it on Docker Hub and create one with the "
        "permission 'Read-only' or 'Public Read-only'."
    ))


# --- files ------------------------------------------------------------------


def accounts_file() -> Path:
    return core.config_dir() / "dockerhub.json"


def _load() -> dict:
    """Return ``{"users": [...], "active": user, "expires": {user: time}}``; never contains a secret or an image."""
    try:
        stored = json.loads(accounts_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stored = {}
    stored = stored if isinstance(stored, dict) else {}
    users = [str(user) for user in stored.get("users") or [] if _USER.fullmatch(str(user))]
    expires = stored.get("expires") if isinstance(stored.get("expires"), dict) else {}
    return {
        "users": users,
        "active": str(stored.get("active") or ""),
        "expires": {user: expires[user] for user in users if type(expires.get(user)) is int},
    }


def list_accounts() -> list[core.Account]:
    stored = _load()
    return [core.Account(HOST, user, user == stored["active"], KIND) for user in stored["users"]]


def image_key(user: str) -> str:
    """Keyring entry of the image used for checking; its name may be private, so it is in no file."""
    return f"{user}#image"


def check_image(user: str) -> str:
    return core.lookup_secret(HOST, image_key(user))


# --- what a token may do ----------------------------------------------------


# Asked one by one: a question for several rights at once is refused as a whole if the token lacks any of them,
# which would make a token that may push but not delete look harmless.
_FORBIDDEN = ("pull,push", "push", "delete")
_INSUFFICIENT = re.compile(r"insufficient[ _]scope", re.IGNORECASE)


class Insufficient(Exception):
    """The sign-in service knows the token, but it does not have the rights asked for."""


class Rejected(Exception):
    """The sign-in service does not accept the user name and token; the text says why, if it told."""


def _reason(text: str, token: str) -> str:
    """The service's own explanation, short and without the token."""
    try:
        answer = json.loads(text)
        reason = answer.get("details") or answer.get("message") or ""
    except (AttributeError, ValueError):
        reason = ""
    return " ".join(str(reason).replace(token, "…").split())[:200] if isinstance(reason, str) else ""


def rejected_text(error: Rejected) -> str:
    text = _("{host} rejected the token.").format(host=NAME)
    reason = str(error)
    if reason:
        text += " " + _("Its answer: {reason}").format(reason=reason)
    return text + " " + _("Check that the user name is the Docker ID (not the e-mail address) and that the token was copied whole.")


def _granted(user: str, token: str, image: str, actions: str) -> set[str]:
    """Which of ``actions`` (comma separated) on ``image`` the sign-in service would allow the token."""
    query = urllib.parse.urlencode({"service": SERVICE, "scope": f"repository:{image}:{actions}"})
    basic = base64.b64encode(f"{user}:{token}".encode()).decode()
    connection = http.client.HTTPSConnection(AUTH_SERVER, context=ssl.create_default_context(), timeout=30)
    try:
        # http.client follows no redirects, so the token reaches this server only.
        connection.request("GET", f"/token?{query}", headers={
            "Authorization": f"Basic {basic}", "Accept": "application/json", "User-Agent": f"{core.APP}/{__version__}",
        })
        response = connection.getresponse()
        text = response.read(1 << 20).decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as error:
        raise core.AuthError(_("{host} cannot be reached: {detail}").format(host=NAME, detail=error)) from None
    finally:
        connection.close()
    if response.status in (401, 403) and _INSUFFICIENT.search(_reason(text, token)):
        raise Insufficient
    if response.status == 401:
        raise Rejected(_reason(text, token))
    if response.status != 200:
        raise core.AuthError(f"{NAME}: HTTP {response.status} {response.reason}")
    unclear = core.AuthError(_("Docker Hub did not say what the token may do, so it is not used."))
    try:
        answer = json.loads(text)
        payload = (answer.get("token") or answer["access_token"]).split(".")[1]
        access = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["access"]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise unclear from None
    if not isinstance(access, list):
        raise unclear
    allowed: set[str] = set()
    for entry in access:
        granted = entry.get("actions") if isinstance(entry, dict) else None
        if not isinstance(granted, list) or (entry.get("type"), entry.get("name")) != ("repository", image):
            raise unclear
        allowed |= {str(action) for action in granted}
    return allowed


def verify(user: str, token: str, image: str) -> None:
    """Return only if the token may pull ``image`` and do nothing else with it; Rejected if it is not accepted."""
    if not _TOKEN.fullmatch(token):
        raise core.AuthError(_("This is no personal access token of Docker Hub (dckr_pat_…). Never enter your password here."))
    owner, _separator, repository = image.partition("/")
    # With somebody else's image, every token looks harmless.
    if owner != user or not _REPOSITORY.fullmatch(repository):
        raise core.AuthError(_("The image must belong to the account: {user}/name, without a tag.").format(user=user))
    try:
        allowed = _granted(user, token, image, "pull")
    except Insufficient:
        allowed = set()
    if allowed - ALLOWED:
        raise too_many_rights()
    if not allowed:
        raise core.AuthError(_(
            "The token cannot read the image. Check its name; a token with 'Public Read-only' needs a public image here."
        ))
    # The token is known to be accepted now, so "insufficient" can only mean that it lacks the right asked for.
    for actions in _FORBIDDEN:
        try:
            allowed = _granted(user, token, image, actions)
        except Insufficient:
            continue
        if allowed - ALLOWED:
            raise too_many_rights()


def _credentials(account: core.Account) -> tuple[str, str]:
    """Token and check image of the account, verified right now."""
    token = core.lookup_secret(account.host, account.token_id)
    image = check_image(account.token_id)
    if not token or not image:
        raise core.AuthError(_("No secret for {token} in the system keyring; add the account again.").format(token=account.token_id))
    expires = stored_expiry(account.token_id)
    if expires and expires <= time.time():
        raise core.AuthError(_("The token of {user} has expired.").format(user=account.token_id))
    try:
        verify(account.token_id, token, image)
    except Rejected as error:
        raise core.AuthError(rejected_text(error)) from None
    return token, image


# --- actions ----------------------------------------------------------------


def parse_expiry(text: str) -> int | None:
    """Unix time of a date like 2026-12-31 (its start, in local time); None if nothing was entered."""
    text = text.strip()
    if not text:
        return None
    try:
        expires = int(datetime.strptime(text, "%Y-%m-%d").timestamp())
    except (ValueError, OverflowError):
        raise core.AuthError(_("Enter the expiry date as year-month-day, for example 2026-12-31.")) from None
    if expires <= time.time():
        raise core.AuthError(_("This expiry date has passed already."))
    return expires


def stored_expiry(user: str) -> int | None:
    return _load()["expires"].get(user)


def add_account(user: str, token: str, image: str, expires: str = "") -> core.Account:
    """Check that the token only reads, file it in the keyring and activate the account."""
    user, token, image = user.strip().lower(), token.strip(), image.strip().lower().removeprefix("docker.io/")
    if not _USER.fullmatch(user):
        raise core.AuthError(_("Enter the user name of the Docker Hub account."))
    until = parse_expiry(expires)
    try:
        verify(user, token, image)
    except Rejected as error:
        raise core.AuthError(rejected_text(error)) from None
    core.store_secret(HOST, user, token)
    core.store_secret(HOST, image_key(user), image)
    stored = _load()
    if user not in stored["users"]:
        stored["users"].append(user)
        stored["active"] = user
    stored["active"] = stored["active"] or user
    stored["expires"].pop(user, None)
    if until is not None:
        stored["expires"][user] = until
    core._write_private(accounts_file(), stored)
    return core.Account(HOST, user, stored["active"] == user, KIND)


def switch(account: core.Account) -> None:
    core._write_private(accounts_file(), {**_load(), "active": account.token_id})


def remove(account: core.Account) -> None:
    core.clear_secret(HOST, account.token_id)
    core.clear_secret(HOST, image_key(account.token_id))
    stored = _load()
    stored["users"] = [user for user in stored["users"] if user != account.token_id]
    stored["expires"].pop(account.token_id, None)
    if stored["active"] == account.token_id:
        stored["active"] = stored["users"][0] if stored["users"] else ""
    core._write_private(accounts_file(), stored)


def fetch_profile(account: core.Account) -> core.Profile:
    expires = stored_expiry(account.token_id)
    try:
        token, image = core.lookup_secret(account.host, account.token_id), check_image(account.token_id)
        if not token or not image:
            return core.Profile(valid=False, expires=expires)
        verify(account.token_id, token, image)
    except TooManyRights as error:
        return core.Profile(valid=False, detail=str(error), expires=expires)
    except Rejected as error:
        return core.Profile(valid=False, detail=rejected_text(error), expires=expires)
    except core.AuthError as error:
        return core.Profile(valid=None, detail=str(error), expires=expires)
    return core.Profile(valid=True, expires=expires)


def describe_accounts() -> list[dict]:
    """Plain-data view without asking Docker Hub and without the name of any image."""
    described = []
    for account in list_accounts():
        expiry = core.expiry_info(stored_expiry(account.token_id))
        described.append({
            "host": "docker.io", "user": account.token_id, "active": account.active,
            "expiry": expiry["state"], "expires": expiry["date"], "expires_in_days": expiry["days"],
        })
    return described


def run(program: list[str]) -> int:
    """Run ``program`` with a sign-in file of the active account, as docker, podman and skopeo read it.

    The file is in memory (the user's runtime directory) and gone when the program ends.
    """
    account = core.active_account(None, KIND)
    token, image = _credentials(account)
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if not runtime or not os.path.isdir(runtime):
        raise core.AuthError(_("There is no private runtime directory (XDG_RUNTIME_DIR) to hand over the token in memory."))
    entry = {"auth": base64.b64encode(f"{account.token_id}:{token}".encode()).decode()}

    def stop(*_args):
        sys.exit(143)

    previous = signal.signal(signal.SIGTERM, stop)
    directory = Path(tempfile.mkdtemp(prefix="auth-switch-", dir=runtime))
    try:
        file = directory / "config.json"
        with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as target:
            # docker knows its registry by the first name, podman and skopeo by the second.
            json.dump({"auths": {"https://index.docker.io/v1/": entry, "docker.io": entry}}, target)
        variables = {
            "DOCKER_CONFIG": str(directory), "REGISTRY_AUTH_FILE": str(file),
            "DOCKERHUB_USER": account.token_id, "DOCKERHUB_IMAGE": image,
        }
        return subprocess.run(program, env={**os.environ, **variables}).returncode
    finally:
        shutil.rmtree(directory, ignore_errors=True)
        signal.signal(signal.SIGTERM, previous)
