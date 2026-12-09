# DESIGN — VNetHawk

> Design brief: the *what* and the *why*.

**Status:** draft
**Last updated:** 2026-12-08
**Author:** Darwin

---

## 1. Problem & goal

Any Azure estate older than a couple of years has the same address-space problem: VNets piled on the portal's default `10.0.0.0/16`, nobody sure which ranges are actually free, and on-prem ranges that live only in a spreadsheet or in a router's BGP table. Designing a new VNet or subnet means checking every subscription, every hub and every office by hand, and a mistake only shows up later as a peering that can't be created or traffic that silently goes to the wrong place.

**VNetHawk** answers one question: *where can this new VNet or subnet go safely?* "Safely" means clear of everything the network can actually **route to**, not just other VNets. That includes vWAN hub ranges, office ranges learned over Site-to-Site BGP, and VNets in other tenants reached through peerings or hub connections.

It's for Azure network/platform engineers and for consultants assessing a client tenant. The shape: one local command with read-only access, an offline interactive HTML report, and a catalogue of checks with IDs, severity and remediation.

**Done (v1)** means someone can run `vnethawk scan` in their own tenant with Reader (+ one small custom role), and get a report that:
- shows used vs. free space per pool
- finds aligned free blocks for a new VNet or subnet
- flags overlaps by how much they actually break

## 2. Scope

**In scope (v1)**
- Discovery, read-only:
  - VNets, prefixes, subnets and IP usage
  - Peerings, including the remote address space they record
  - vWAN hubs and hub VNet connections, with their static routes
  - Office ranges from VPN gateway BGP learned routes
- Address engine:
  - Pools from config, or suggested from what's in use
  - Reserved ranges
  - Free space as aligned CIDR blocks, worked out per address prefix
  - A finder for "next free /N"
- Routing domain from the peering + hub graph. Overlap severity depends on reachability: both sides connected → conflict, one side → blocks connectivity, neither → harmless duplicate
- A tenant allowlist: external tenants are *included*, *excluded* or *unclassified*
- A check catalogue with stable IDs (e.g. `VNH-OVL-001`), severity, description and remediation
- Output: one self-contained HTML report (no server, no CDN), plus the JSON snapshot it was built from
- A redact option for sharing reports
- `scan` (one-off) and `serve` (scheduled, writes the report somewhere private)
- A container image

**Out of scope (v1)**
- Writing anything to Azure. No reservations, no IPAM-pool management, no fixes applied.
- IPv6
- AWS / GCP
- Resolving an IP to a specific resource (NIC / VMSS / pod). Planned for v2.
- ExpressRoute and classic VNet-gateway learned routes. Design for them, build after vWAN.
- A database, a login system, or any always-on backend
- Any data, names or layout from my employer. The demo tenant is invented from scratch.

## 3. Stack & why

| Layer | Choice | Why this over the alternative |
|---|---|---|
| Language/runtime | **Python, standard library only**; supports 3.11+, the image pins 3.12 | Nothing to install, so it runs as-is in Azure Cloud Shell. Python over PowerShell because it's the skill I'm building. 3.11 is the floor because `tomllib` arrived there. |
| CLI | `argparse`: `scan`, `collect`, `report`, `serve` | No dependency (vs. click/typer). The CLI is the core; the image only wraps it. |
| Azure access | ARM + Resource Graph REST via `urllib`. **First:** token from `az account get-access-token` (user-run `scan`). **Later, with `serve`:** managed identity, then service principal. | No Azure SDK dependencies. Same code for every identity; only the token source changes. A user-run scan comes first because it's what a consultant or engineer reaches for on day one. |
| Config | TOML (`vnethawk.toml`) | Readable, comments allowed, parsed by stdlib. |
| Report | One HTML file with inline JS/CSS and the data embedded | Works offline, can be emailed to a client, no hosting needed for `scan`. |
| Tests | `unittest` (stdlib) + a fictional demo-tenant fixture | Zero dependencies. The fixture doubles as the README screenshots. |
| Packaging | `pyproject.toml`, installable with `pipx install git+…`; image on `ghcr.io` | pipx for laptops and Cloud Shell, image for scheduled hosting |
| License | **MIT** | Permissive and widely used: anyone can run it, change it, or build on it. |

## 4. Architecture Diagram

```
                    ┌──────────────────────── vnethawk (CLI) ────────────────────────┐
 az login / MI ───► │ collect ──► snapshot.json ──► model ──► checks ──► report.html │
                    │   │                             ▲                               │
                    │   └─ ARM / Resource Graph       └── vnethawk.toml               │
                    │      (read-only + getLearnedRoutes)  pools · reserved · tenants │
                    └─────────────────────────────────────────────────────────────────┘
   scan  = collect + report, once, local          serve = same, on a schedule, writes
                                                         report to private storage
```

**Key flows**
1. **Collect:**
   - Resource Graph: VNets, subnets, peerings, hubs, VPN sites and gateways
   - ARM: hub VNet connections, VNet usages, `getLearnedRoutes` (async: 202 → poll)
   - Everything lands in `snapshot.json`
2. **Model:**
   - Build allocations: VNet prefixes, hub ranges, office ranges, reserved
   - Build the routing graph from peerings + hub connections
   - Classify tenants
   - Compute free space per pool and per VNet prefix
3. **Checks:** run the catalogue over the model and emit findings with IDs
4. **Report:** embed model + findings in one HTML file. Redact on request.

`collect` and `report` are separate on purpose. A snapshot can be reported again offline, tested, and shared without Azure access.

## 5. Constraints

- **Cost:**
  - `scan` costs $0.
  - `serve` examples must run for near $0 (scale-to-zero job + storage).
  - The test tenant must not need a running vWAN hub or VPN gateway, which bill by the hour. BGP features get tested from fixtures.
- **Existing systems to fit:**
  - Azure Cloud Shell (Python + `az` present)
  - Colima on my Mac for local image builds (no Docker Desktop)
- **Security / data boundary:**
  - Read-only. Ship a least-privilege custom role, not "use Network Contributor".
  - Tokens are never written to disk. Reports are local by default.
- **Deadline / milestones:** none fixed. Phases are in the README roadmap.
