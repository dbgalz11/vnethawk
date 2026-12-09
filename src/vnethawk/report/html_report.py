"""
The HTML report: one file, no server, no CDN, works offline and as an e-mail attachment.

The report JSON (exactly what `--format json` writes) is embedded in a
`<script type="application/json">` block. Browsers never execute that type; the page's
own script reads it with JSON.parse and builds the page with text-only DOM calls.

Two things keep hostile resource names harmless:

1. **Escaping into the data block.** `<`, `>` and `&` are written as \\u003c, \\u003e,
   \\u0026. JSON reads them back identically, but the HTML parser can never see a
   `</script>` in the data, so a VNet name can't end the block and start markup.
2. **A Content-Security-Policy pinned by hash.** The page allows exactly one script and
   one stylesheet: the ones whose SHA-256 is in the policy, computed below from the
   bytes we ship. Injected inline scripts, event handlers, remote scripts, images,
   frames and network requests are all refused by the browser, even if (1) ever failed.
"""

from __future__ import annotations

import base64
import hashlib
import json
from importlib.resources import files

from vnethawk import __version__


def _asset(name: str) -> str:
    return files("vnethawk.report").joinpath(name).read_text(encoding="utf-8")


def _sha256(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def embed_json(data: dict) -> str:
    """JSON that is safe inside <script type="application/json">."""
    return (json.dumps(data, separators=(",", ":"), ensure_ascii=False)
            .replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def csp(script: str, style: str) -> str:
    return "; ".join([
        "default-src 'none'",
        f"script-src {_sha256(script)}",
        f"style-src {_sha256(style)}",
        "img-src data:",
        "base-uri 'none'",
        "form-action 'none'",
    ])


def render(report: dict) -> str:
    script, style = _asset("report.js"), _asset("report.css")
    page = _asset("template.html")
    # Data goes in last, so nothing inside it is ever treated as a placeholder.
    for marker, value in (("{{CSP}}", csp(script, style)), ("{{GENERATOR}}", f"vnethawk {__version__}"),
                          ("{{CSS}}", style), ("{{JS}}", script)):
        page = page.replace(marker, value, 1)
    return page.replace("{{DATA}}", embed_json(report), 1)
