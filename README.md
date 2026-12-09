# VNetHawk

**Find free, safe address space in Azure.** For every range your network can route to, see what's used, what's free, and which overlaps actually break something.

> **Status: pre-alpha.** `vnethawk scan` reads a live tenant and writes an offline HTML report, from Python or a container. This README only claims what's built.

![VNetHawk report overview](docs/images/report-overview.png)

## Why

Designing a new VNet or subnet in an Azure estate that's a few years old usually means:

- VNets piled on the portal's default `10.0.0.0/16`
- nobody sure which ranges are actually free
- on-prem ranges that exist only in a spreadsheet, or in a router's BGP table

You end up checking every subscription, hub and office by hand. Mistakes show up later, as a peering that can't be created or traffic that silently goes to the wrong place.

Most subnet calculators look inside one VNet. VNetHawk looks at the **routing domain**:

- VNets and subnets across every subscription you can read
- vWAN hub address ranges, which aren't VNets and don't show up in VNet queries
- office ranges learned over Site-to-Site **BGP**, which exist only on the VPN gateway
- VNets in other tenants, reached through peerings or hub connections

It also rates overlaps by **reachability**. Two networks that can reach each other with the same range is a conflict. Two isolated copies of `10.0.0.0/16` is a harmless duplicate, though they can never be peered.

What you get:
- one local command with read-only access
- an offline HTML report
- a catalogue of checks with IDs, severity and remediation

## Before you scan

### Requirements

| Requirement | Mandatory? | Notes |
|---|---|---|
| Python 3.11+ | yes | Not needed for the container. |
| Azure CLI, signed in (`az login`) | yes | For the container, on the host only, to get the token. |
| The Azure roles below | yes | See [Permissions](#permissions). |

Network access: `management.azure.com` only.

### Permissions

VNetHawk only reads; it never creates, changes or deletes anything in Azure. Check your access before you scan: anything you can't read is missing from the report, and missing ranges look free.

Assign the roles at the scope you scan: the management group, or each subscription.

| | Role(s) | What you get |
|---|---|---|
| **Least privileged** (recommended) | **Reader** + **VNetHawk Reader Plus** ([custom role](examples/role/), one action) | Everything. No write access anywhere. |
| Least privileged, no vWAN VPN | **Reader** | Everything, if you have no vWAN Site-to-Site gateways. With them, office ranges learned over BGP are missing and the report raises `VNH-COL-001`. |
| Higher privileged (works, not recommended) | Network Contributor, Contributor or Owner | Everything, but these roles can change and delete networks. VNetHawk never uses that; don't grant it just to run a scan. |

What each part of the scan reads, and the permission it needs:

| What VNetHawk reads | Azure API | Permission | In Reader? |
|---|---|---|---|
| Subscriptions, VNets, subnets, peerings, vWAN hubs, VPN gateways and sites | Resource Graph | `*/read` on each resource. Resource Graph only returns what you can read. | yes |
| Subnet IP usage | `virtualNetworks/{vnet}/usages` | `Microsoft.Network/virtualNetworks/usages/read` | yes |
| Hub VNet connections and their static routes | `virtualHubs/{hub}/hubVirtualNetworkConnections` | `Microsoft.Network/virtualHubs/hubVirtualNetworkConnections/read` | yes |
| **Office ranges learned over BGP** | `vpnGateways/{gateway}/getLearnedRoutes` (a POST) | **`Microsoft.Network/vpnGateways/getLearnedRoutes/action`** | **no** |
| The result of that call (it's async) | the `operationResults` URL Azure returns | read | yes |
| The tenant of a peer subscription you can't read | `GET /subscriptions/{id}`, sent **without** a token | none: ARM answers 401 and names the tenant in a response header | n/a |

The learned-routes call is the only one Reader doesn't cover, because it's an action rather than a read. That's why the least-privileged option adds a custom role with just that one action instead of reaching for Network Contributor. [examples/role/](examples/role/) has the JSON and the commands to create and assign it. Creating a role definition needs Owner or User Access Administrator at that scope; running the scan doesn't.

To see what you have: in the Azure portal, open the management group or subscription, then **Access control (IAM) → Check access → View my access**. The scan also tells you: every gateway it couldn't read is listed under `VNH-COL-001`.

## What works today

### Scan your tenant

Run it as yourself, with the Azure CLI already signed in (`az login`). It also runs as-is in Azure Cloud Shell.

```bash
python -m vnethawk scan                                # every subscription you can read
python -m vnethawk scan --management-group <mg-id>     # or one management group
python -m vnethawk scan --subscription <id> --config vnethawk.toml
```

It prints the account and tenant it's using, then reads (read-only, nothing is changed) and writes two files to `vnethawk-out/`:

- `<time>.snapshot.json`: everything it read, in the [snapshot format](docs/snapshot-format.md)
- `report.html`: the report, one self-contained file (`--format json` writes `report.json` instead)

Both describe your network, so they're git-ignored by default. Your token stays in memory and is never written anywhere.

To share a report, add `--redact`. Names and IDs (VNets, subnets, hubs, sites, subscriptions, tenants, e-mail addresses in error messages) become tokens like `vnet-3fa2c1d0`. The same name gets the same token within one report, so it still reads. IP addresses stay, because they're the point of the report. The snapshot is never redacted, so don't share it.

`vnethawk collect` writes only the snapshot. `vnethawk report --snapshot <file>` rebuilds the report later, offline, for example with a different config.

### Run it in a container

The image has no Azure CLI and never sees your `~/.azure` folder. You get a token on the host and pipe it in:

```bash
docker build -t vnethawk .          # until the first release is on ghcr.io

az account get-access-token --resource https://management.azure.com/ --query accessToken -o tsv \
  | docker run -i --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
      --user "$(id -u):$(id -g)" -v "$PWD/vnethawk-out:/out" \
      vnethawk scan --auth stdin --out /out
```

Why it's done this way:

- **A pipe, not an environment variable.** `-e TOKEN=...` is visible to anyone who can run `docker inspect` and often ends up in shell history. A pipe is read once and gone. The token lives about an hour and isn't refreshed, which is plenty for a scan; if it runs out you get a clear error, not a partial report.
- **`--read-only`, `--cap-drop ALL`, `no-new-privileges`**: the container can write only the folder you mount, holds no Linux capabilities, and can't gain any. It runs as a non-root user and has no `pip` to fetch more code with.
- **`--user "$(id -u):$(id -g)"`** lets it write your folder as you. With Colima the folder must be under your home directory, since that's all Colima shares with its VM by default.

The rest of the options (`--management-group`, `--config`, `--redact`) work the same. Mount a config with `-v "$PWD/vnethawk.toml:/cfg/vnethawk.toml:ro"` and pass `--config /cfg/vnethawk.toml`.

### Tell it what Azure can't: `vnethawk.toml`

Azure knows which ranges are **used**. Only you know which ranges you **hand out from**, which ones are spoken for, and which foreign tenants belong to you. That's what the config file is for. Pass it with `--config vnethawk.toml`.

| Section | What it says | Without it |
|---|---|---|
| `[[pool]]` | The ranges you allocate from, e.g. "Corporate is `10.40.0.0/13`". `allocate = true` means new VNets come from here; `allocate = false` shows a range for overview only (all of `10.0.0.0/8`, office space). | Pools are suggested from the private blocks already in use (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), marked *suggested*. "Free" then means free in the whole block, not in the part you actually use. |
| `[[reserved]]` | Ranges that look free but aren't: a block kept for a DR region, vWAN hub addressing. An optional `review` date reminds you to revisit it. | Anything you've set aside but not built shows up as free. |
| `[tenants]` | Foreign tenants seen through peerings or hub connections. `include` = part of your estate (a sister company); `exclude` = not yours (a vendor), dropped from the model. | Every foreign tenant is *unclassified*: counted, and flagged by `VNH-TEN-001`. |

```toml
[[pool]]
name = "Corporate"
cidr = "10.40.0.0/13"
purpose = "Hub-connected VNets"
allocate = true

[[reserved]]
name = "DR region"
cidr = "10.47.0.0/16"
reason = "Kept for the disaster-recovery build-out"
review = 2027-06-30

[tenants]
include = ["<sister-company-tenant-id>"]
exclude = ["<vendor-tenant-id>"]
```

Every section is optional. [examples/demo/vnethawk.toml](examples/demo/vnethawk.toml) is a commented example to copy. A bad file fails before the scan starts and says which entry is wrong (`pool[0]: '10.0.0.300/8' is not a valid network`). The config only changes how the report reads the snapshot, so you can rerun `vnethawk report --snapshot <file> --config <new.toml>` offline to try different pools.

### Try it without Azure

```bash
python -m vnethawk report --snapshot examples/demo/snapshot.json \
  --config examples/demo/vnethawk.toml
```

Open `vnethawk-out/report.html`. It uses the fictional [demo tenant](examples/demo/). Each tab is its own page, and the URL follows the tab (`report.html#vnets`), so Back works and you can link straight to one. The tabs:

- **Pools**: used vs. free, the largest free blocks, how many aligned /16, /20, /22, /24 still fit, and a finder: pick a pool and a size, get the next free blocks
- **VNets**: filter by subscription, then pick a VNet (or click one in the list) to open it: its subscription, resource group, peers, every subnet with IP usage, the free ranges between them, and a subnet finder that shows how many blocks of each size still fit. Space that something else in the same routing domain uses (an office range inside the VNet, say) doesn't count as free; an office summary route covering the whole VNet does, because Azure prefers the VNet's own range.
- **Allocations**: every range in use, including vWAN hub ranges, office ranges learned over BGP, VNets in other tenants, and reserved ranges from the config. Office ranges are tagged **Office network**, since they live in no subscription. Routes the VPN gateway hears from the hub's own router (addresses inside the hub's range) describe Azure's side, so they're never counted as offices: the AS path sorts them into an office's route relayed by the hub, on-premises over ExpressRoute (AS 12076), or Azure's own; N/A means Azure doesn't say where something lives. Search by IP (`10.42.130.7`) and it answers what uses that address, down to the subnet (or says it's free inside the VNet, or used by an office). Name, subnet name and resource group work too.
- **Findings**: 14 checks with IDs, severity and remediation (catalogue in [`checks/catalogue.py`](src/vnethawk/checks/catalogue.py))

Every page that shows the Routing column explains it: `domain 1` is a group of networks that can reach each other (peering, vWAN hub, VPN), so an overlap inside it breaks routing; `standalone` is connected to nothing. Dark by default, with a light theme on the toggle.

![Findings](docs/images/report-findings.png)

`--format json --out -` prints the report JSON to stdout so you can pipe it to `jq`. Without `--config`, pools are suggested from the private ranges already in use.

**The report treats Azure resource names as untrusted.** Names are inserted as text, never as HTML. The data is embedded as inert JSON with `<`, `>` and `&` escaped. A Content-Security-Policy pinned to the SHA-256 of the report's own script and stylesheet blocks everything else: injected scripts, remote resources, and any network request. Opening a report never contacts anything.

## Roadmap

| Phase | What it adds |
|---|---|
| 1 ✅ | Address engine (free space as aligned CIDR blocks, routing graph, overlaps by reachability), check catalogue v1, a fictional demo tenant |
| 2 ✅ | `vnethawk scan` against a live tenant, **run as you** via `az login` |
| 3 ✅ | Self-contained HTML report: pools grid, VNet and subnet finders, findings, dark mode, redaction |
| 4 ✅ | Container image (non-root, read-only, pinned base) and CI. Published to ghcr.io, signed, with SBOM and provenance, from the first release tag |
| 5 | `vnethawk serve` on a schedule under a **managed identity or service principal**; Container Apps Job and AKS examples |

The full design is in [DESIGN.md](DESIGN.md).

## Design principles

- **Read-only.** VNetHawk never changes anything in Azure. The permission set is Reader plus one custom action to read VPN gateway learned routes.
- **No dependencies.** Python standard library only, 3.11+, so it runs as-is in Azure Cloud Shell.
- **Your data stays with you.** Snapshots and reports are written locally and are git-ignored by default.

## Security

Found a vulnerability? Please report it privately; see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE).
