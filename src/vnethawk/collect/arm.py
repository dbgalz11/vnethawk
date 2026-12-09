"""
A small ARM REST client on urllib. No Azure SDK: one less thing to install, and every
request is visible here.

What it handles, because ARM needs all of it:

- **Throttling and blips.** 429 and 5xx are retried, waiting for `Retry-After` when
  ARM sends one, otherwise backing off 2, 4, 8, 16 seconds.
- **Paging.** List calls return `nextLink`; Resource Graph returns `$skipToken`.
  Both are followed until the end.
- **Long-running actions.** `getLearnedRoutes` answers 202 with an empty body and a
  `Location` header. The result only exists once a GET on that URL returns 200.
- **Tenant lookup.** An unauthenticated GET on a subscription answers 401 with a
  `WWW-Authenticate` header naming the subscription's tenant. That's how we classify
  a peer in a subscription we can't read.

The HTTP call itself is a plain function (`transport`), so tests replace it with a
fake ARM and never touch the network.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from vnethawk import __version__

ARM = "https://management.azure.com"
NETWORK_API = "2024-05-01"
GRAPH_API = "2022-10-01"
SUBSCRIPTION_API = "2022-12-01"

RETRY_STATUS = {429, 500, 502, 503, 504}

Response = tuple[int, dict[str, str], bytes]
Transport = Callable[[str, str, dict[str, str], bytes | None, float], Response]


class ArmError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, url: str):
        self.status, self.code, self.url = status, code, url
        text = (f"can't reach Azure ({message}). Check the network, proxy or DNS." if status == 0
                else f"{status} {code}: {message}")
        super().__init__(text)

    @property
    def forbidden(self) -> bool:
        return self.status == 403 or self.code in ("AuthorizationFailed", "LinkedAuthorizationFailed")


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None,
                     timeout: float) -> Response:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ArmError(0, "NetworkError", str(getattr(e, "reason", e)), url) from None


class Arm:
    def __init__(self, tokens, transport: Transport = urllib_transport, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, max_retries: int = 4, timeout: float = 60):
        self.tokens, self.transport, self.sleep, self.clock = tokens, transport, sleep, clock
        self.max_retries, self.timeout = max_retries, timeout

    # --- core ---------------------------------------------------------------------------

    def request(self, method: str, url: str, body: Any = None, auth: bool = True,
                check: bool = True) -> tuple[int, dict[str, str], Any]:
        url = url if url.startswith("https://") else ARM + url
        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(self.max_retries + 1):
            headers = {"User-Agent": f"vnethawk/{__version__}", "Accept": "application/json"}
            if auth:
                headers["Authorization"] = "Bearer " + self.tokens.token()
            if data is not None:
                headers["Content-Type"] = "application/json"
            status, h, raw = self.transport(method, url, headers, data, self.timeout)
            if status in RETRY_STATUS and attempt < self.max_retries:
                self.sleep(self._wait(h, attempt))
                continue
            break
        try:
            payload = json.loads(raw) if raw and raw.strip() else None
        except json.JSONDecodeError:
            payload = None
        if check and status >= 400:
            err = (payload or {}).get("error", {}) if isinstance(payload, dict) else {}
            raise ArmError(status, err.get("code", "HttpError"), err.get("message", f"HTTP {status}"), url)
        return status, h, payload

    @staticmethod
    def _wait(headers: dict[str, str], attempt: int) -> float:
        try:
            return min(float(headers.get("retry-after", "")), 120.0)
        except ValueError:
            return float(2 ** (attempt + 1))

    # --- helpers --------------------------------------------------------------------------

    def get(self, url: str) -> Any:
        return self.request("GET", url)[2]

    def list_all(self, url: str) -> list[dict]:
        """GET a list, following nextLink."""
        out: list[dict] = []
        next_url: str | None = url
        while next_url:
            page = self.get(next_url) or {}
            out += page.get("value", [])
            next_url = page.get("nextLink")
        return out

    def action(self, url: str, timeout: float = 180) -> Any:
        """POST an action; if ARM answers 202, poll the Location header until 200."""
        status, headers, payload = self.request("POST", url, body={})
        if status == 200:
            return payload
        location = headers.get("location")
        if status != 202 or not location:
            raise ArmError(status, "UnexpectedResponse", "expected 200, or 202 with a Location header", url)
        deadline = self.clock() + timeout
        while True:
            self.sleep(self._wait(headers, 1) if "retry-after" in headers else 5)
            status, headers, payload = self.request("GET", location)
            if status == 200:
                return payload
            if status != 202:
                raise ArmError(status, "UnexpectedResponse", "polling ended without a result", url)
            if self.clock() > deadline:
                raise ArmError(0, "Timeout", f"no result after {int(timeout)}s", url)

    def graph(self, query: str, subscriptions: list[str] | None = None,
              management_group: str | None = None) -> list[dict]:
        """Run a Resource Graph query, following $skipToken. No scope = every subscription you can read."""
        rows: list[dict] = []
        skip: str | None = None
        while True:
            options: dict[str, Any] = {"resultFormat": "objectArray", "$top": 1000}
            if skip:
                options["$skipToken"] = skip
            body: dict[str, Any] = {"query": query, "options": options}
            if subscriptions:
                body["subscriptions"] = subscriptions
            if management_group:
                body["managementGroups"] = [management_group]
            page = self.request("POST", f"/providers/Microsoft.ResourceGraph/resources?api-version={GRAPH_API}",
                                body)[2] or {}
            rows += page.get("data", [])
            skip = page.get("$skipToken")
            if not skip:
                return rows

    _TENANT_RE = re.compile(r'authorization_uri="https://login\.(?:windows\.net|microsoftonline\.com)/'
                            r'([0-9a-fA-F-]{36})"')

    def tenant_of_subscription(self, subscription_id: str) -> str | None:
        """Which tenant a subscription belongs to, without needing any access to it."""
        _, headers, _ = self.request("GET", f"/subscriptions/{subscription_id}?api-version={SUBSCRIPTION_API}",
                                     auth=False, check=False)
        m = self._TENANT_RE.search(headers.get("www-authenticate", ""))
        return m.group(1).lower() if m else None
