"""
The JSON report: model + findings in one document, and a short text summary for the terminal.

The HTML report (phase 3) embeds exactly this document, so anything shown there
is in here first.
"""

from __future__ import annotations

from vnethawk import __version__

from ..checks.catalogue import SEVERITIES, Finding
from ..model.build import Model, model_summary

FORMAT = "vnethawk.report/1"


def render(model: Model, findings: list[Finding]) -> dict:
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}  # checks that fired
    return {
        "format": FORMAT,
        "generated_by": f"vnethawk {__version__}",
        "summary": {**model_summary(model), "findings": counts},
        "findings": [f.to_dict() for f in findings],
        **model.to_dict(),
    }


def summary_text(report: dict) -> str:
    s = report["summary"]
    lines = [
        f"VNetHawk report for snapshot taken {report['collected_at']}",
        f"  VNets {s['vnets']} (+{s['external_vnets']} external), hubs {s['hubs']}, "
        f"branch ranges {s['branch_ranges']}, routing domains {s['routing_domains']}, "
        f"standalone VNets {s['standalone_vnets']}, excluded {s['excluded']}",
        "",
        "  Pools" + ("  (suggested: no config given)" if any(p["suggested"] for p in report["pools"]) else ""),
    ]
    width = max((len(p["name"]) for p in report["pools"]), default=0)
    for p in report["pools"]:
        largest = p["largest_free"][0] if p["largest_free"] else "none"
        role = "allocate" if p["allocate"] else "view"
        lines.append(f"    {p['name']:<{width}}  {p['cidr']:<16} {role:<8}  used {p['used_pct']:>5}%  "
                     f"largest free {largest}")
    lines += ["", "  Findings  " + ", ".join(f"{n} {sev}" for sev, n in s["findings"].items())]
    for f in report["findings"]:
        lines.append(f"    {f['id']}  {f['severity']:<6}  {f['title']} ({f['count']})")
    for w in report["warnings"]:
        lines.append(f"  warning: {w}")
    return "\n".join(lines)
