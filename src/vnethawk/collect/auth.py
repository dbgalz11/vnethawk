"""
Where the Azure token comes from.

Phase 2 has one source: your own `az login`. VNetHawk asks the Azure CLI for an ARM
token when it needs one and keeps it in memory only. It is never written to disk,
logged, or included in an error message.

The CLI is run as a child process, so it inherits your environment. That includes
AZURE_CONFIG_DIR: if you keep separate `az` logins in separate config folders,
VNetHawk uses whichever one your shell points at. It prints the signed-in account
before reading anything, so you can see which one that is.

There is a second source for containers: `--auth stdin` reads one token from a pipe,

    az account get-access-token --query accessToken -o tsv | docker run -i ... scan --auth stdin

so the image needs neither `az` nor your ~/.azure folder. The token is never written
to disk, and unlike an environment variable it doesn't show up in `docker inspect`.

Managed identity and service principal arrive with `serve` (phase 5) as other classes
with the same `token()` method. Nothing else in the collector changes.
"""

from __future__ import annotations

import base64
import json
import shutil
import sys
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

ARM_RESOURCE = "https://management.azure.com/"
ARM_AUDIENCES = {"https://management.azure.com", "https://management.azure.com/",
                 "https://management.core.windows.net", "https://management.core.windows.net/"}
REFRESH_MARGIN = 300  # seconds before expiry to fetch a new token


class AuthError(RuntimeError):
    """No usable token. The message says what to do about it."""


@dataclass
class _Token:
    value: str = field(repr=False)
    expires_on: float
    tenant: str | None


class AzureCliToken:
    """ARM tokens from the Azure CLI, refreshed shortly before they expire."""

    def __init__(self, tenant: str | None = None, run: Callable = subprocess.run,
                 now: Callable[[], float] = time.time, which: Callable = shutil.which):
        self._tenant_arg = tenant
        self._run, self._now, self._which = run, now, which
        self._tok: _Token | None = None
        self._lock = threading.Lock()  # the collector reads in parallel

    def token(self) -> str:
        with self._lock:
            if self._tok is None or self._tok.expires_on - self._now() < REFRESH_MARGIN:
                self._tok = self._fetch()
            return self._tok.value

    @property
    def tenant(self) -> str | None:
        self.token()
        return self._tok.tenant if self._tok else None

    def account(self) -> dict:
        """Who `az` is signed in as. Shown to the user before anything is read."""
        d = self._az(["account", "show"], "show the signed-in account")
        return {"user": (d.get("user") or {}).get("name"), "tenant": (d.get("tenantId") or "").lower() or None,
                "tenant_name": d.get("tenantDisplayName"), "subscription": d.get("name")}

    def _az(self, args: list[str], what: str) -> dict:
        az = self._which("az")
        if not az:
            raise AuthError("The Azure CLI (`az`) isn't installed or isn't on PATH. "
                            "Install it, or run VNetHawk in Azure Cloud Shell.")
        cmd = [az, *args, "--output", "json"]
        try:
            p = self._run(cmd, capture_output=True, text=True, timeout=60)
        except subprocess.TimeoutExpired:
            raise AuthError(f"`az {' '.join(args[:2])}` timed out") from None
        if p.returncode != 0:
            lines = [ln for ln in (p.stderr or "").strip().splitlines() if ln.strip()]
            reason = lines[-1] if lines else f"exit code {p.returncode}"
            raise AuthError(f"Couldn't {what} with the Azure CLI: {reason}\n"
                            "Run `az login` (add `--tenant <id>` for another tenant) and try again.")
        try:
            return json.loads(p.stdout)
        except json.JSONDecodeError:
            raise AuthError(f"`az {' '.join(args[:2])}` returned something that isn't JSON") from None

    def _fetch(self) -> _Token:
        args = ["account", "get-access-token", "--resource", ARM_RESOURCE]
        if self._tenant_arg:
            args += ["--tenant", self._tenant_arg]
        d = self._az(args, "get an ARM token")
        value = d.get("accessToken")
        if not value:
            raise AuthError("The Azure CLI returned no access token")
        if d.get("expires_on"):
            expires = float(d["expires_on"])          # epoch seconds (az 2.54+)
        elif d.get("expiresOn"):
            expires = datetime.fromisoformat(d["expiresOn"]).timestamp()  # local time, older az
        else:
            expires = self._now() + 600
        return _Token(value, expires, (d.get("tenant") or "").lower() or None)


def jwt_claims(token: str) -> dict:
    """Read a JWT's claims WITHOUT verifying it. Only used to show who the token is for and
    to catch an obviously wrong token early; ARM verifies the signature on every call."""
    try:
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        raise AuthError("That doesn't look like an access token (expected a JWT).") from None


class StdinToken:
    """One ARM token read from stdin. It isn't refreshed: ARM tokens last about an hour,
    which is plenty for a scan, and a clear error says so if one runs out."""

    HINT = ("az account get-access-token --resource https://management.azure.com/ "
            "--query accessToken -o tsv | vnethawk scan --auth stdin")

    def __init__(self, stream=None, now: Callable[[], float] = time.time):
        stream = stream if stream is not None else sys.stdin
        self._now = now
        if stream.isatty():
            raise AuthError(f"--auth stdin expects a token piped in, e.g.\n  {self.HINT}")
        value = stream.read().strip()
        if not value:
            raise AuthError(f"--auth stdin got nothing on stdin. Pipe a token in, e.g.\n  {self.HINT}")
        claims = jwt_claims(value)
        aud = claims.get("aud")
        if aud not in ARM_AUDIENCES:
            raise AuthError(f"The piped token is for '{aud}', not Azure Resource Manager. "
                            "Ask for it with --resource https://management.azure.com/")
        self._exp = float(claims.get("exp") or 0)
        if self._exp and self._exp < now() + 60:
            raise AuthError("The piped token has expired (or expires within a minute). Get a fresh one.")
        self._value = value
        self._claims = claims

    def token(self) -> str:
        if self._exp and self._now() > self._exp - 30:
            raise AuthError("The piped token expired during the scan. Get a fresh one and run again.")
        return self._value

    @property
    def tenant(self) -> str | None:
        return (self._claims.get("tid") or "").lower() or None

    def account(self) -> dict:
        c = self._claims
        who = c.get("upn") or c.get("unique_name") or c.get("preferred_username") or c.get("appid")
        return {"user": who, "tenant": self.tenant, "tenant_name": None, "subscription": None}

    def __repr__(self) -> str:
        return f"StdinToken(tenant={self.tenant!r})"
