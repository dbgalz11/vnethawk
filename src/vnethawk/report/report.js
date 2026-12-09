"use strict";
// VNetHawk report. Plain JS, no libraries, no network.
// Safety rule: data from Azure (names, details, messages) is only ever inserted as text
// (textContent / text nodes), never as HTML. A VNet called "<img onerror=...>" shows up
// as exactly that text. The CSP in <head> backs this up: only this script may run.
(function () {
  const D = JSON.parse(document.getElementById("vnethawk-data").textContent);
  const $ = (id) => document.getElementById(id);

  // ---- DOM helper: builds elements from text only --------------------------------------
  function h(tag, props, ...kids) {
    const e = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v == null || v === false) continue;
        if (k === "class") e.className = v;
        else if (k === "text") e.textContent = String(v);
        else if (k === "title") e.title = String(v);
        else e.setAttribute(k, String(v));
      }
    }
    for (const k of kids.flat()) {
      if (k == null || k === false) continue;
      e.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return e;
  }
  const fmt = (n) => Number(n).toLocaleString("en-US");

  // ---- IPv4 math (addresses fit exactly in JS numbers) ------------------------------
  const ipInt = (s) => s.split(".").reduce((a, o) => a * 256 + Number(o), 0);
  const intIp = (n) => [16777216, 65536, 256, 1].map((d) => Math.floor(n / d) % 256).join(".");
  function range(cidr) {
    const [ip, len] = cidr.split("/");
    const size = 2 ** (32 - Number(len));
    const s = Math.floor(ipInt(ip) / size) * size;
    return [s, s + size - 1];
  }
  function merge(ranges) {
    const out = [];
    for (const [s, e] of ranges.slice().sort((a, b) => a[0] - b[0])) {
      const last = out[out.length - 1];
      if (last && s <= last[1] + 1) last[1] = Math.max(last[1], e);
      else out.push([s, e]);
    }
    return out;
  }
  // Aligned /len blocks inside free CIDRs: same rule as the Python engine.
  function aligned(freeCidrs, len, limit) {
    const size = 2 ** (32 - len);
    const found = [];
    let count = 0;
    for (const [s, e] of merge(freeCidrs.map(range))) {
      const start = Math.ceil(s / size) * size;
      if (start + size - 1 > e) continue;
      const n = Math.floor((e + 1 - start) / size);
      count += n;
      for (let i = 0; i < n && found.length < limit; i++) found.push(intIp(start + i * size) + "/" + len);
    }
    return { found, count };
  }
  // "10.1.2.3" or "10.1.0.0/16" -> [start, end]; anything else -> null
  function parseQuery(q) {
    const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(q.trim());
    if (!m || m[1].split(".").some((o) => Number(o) > 255)) return null;
    const len = m[2] === undefined ? 32 : Number(m[2]);
    return len > 32 ? null : range(m[1] + "/" + len);
  }
  const overlaps = (a, b) => a[0] <= b[1] && b[0] <= a[1];

  // ---- shared bits ------------------------------------------------------------------
  const components = D.components || {};
  function routing(c) {
    if (c == null) return h("span", { class: "muted", text: "—" });
    const n = components[String(c)] || 1;
    return n > 1
      ? h("span", { class: "badge accent", text: "domain " + c,
          title: "Routing domain " + c + ": " + n + " networks that can reach each other (peering, vWAN hub, VPN)" })
      : h("span", { class: "badge", text: "standalone", title: "Connected to nothing: no peering, hub connection or VPN" });
  }
  // What "domain 1" and "standalone" mean, shown on every page that uses them.
  function routingLegend() {
    const domains = Object.values(components).filter((n) => n > 1).length;
    const standalone = D.vnets.filter((v) => !v.external && (components[String(v.component)] || 1) <= 1).length;
    return h("div", { class: "note legend" },
      h("strong", { text: "Routing: " }),
      h("span", { class: "badge accent", text: "domain 1" }),
      " is a group of networks that can reach each other, through VNet peering, the vWAN hub, or VPN to an office. ",
      "An overlap inside one domain breaks routing: traffic to the shared range can go to the wrong network (VNH-OVL-001). ",
      h("span", { class: "badge", text: "standalone" }),
      " means connected to nothing. Its overlaps don't break anything today, but will the day it's peered or connected (VNH-OVL-003). ",
      h("span", { class: "muted", text: "This scan: " + domains + " routing domain(s), " + standalone + " standalone VNet(s)." }));
  }
  for (const slot of document.querySelectorAll(".legend-slot")) slot.replaceWith(routingLegend());
  function tenantBadge(status) {
    const cls = { home: "ok", included: "accent", unclassified: "warn", unknown: "warn" }[status] || "";
    return h("span", { class: "badge " + cls, text: status });
  }
  function bar(pctUsed, small) {
    const fill = h("span");
    fill.style.width = Math.max(0, Math.min(100, pctUsed)) + "%";
    const cls = pctUsed >= 90 ? " full" : pctUsed >= 80 ? " warn" : "";
    return h("div", { class: "bar" + cls + (small ? " small" : "") }, fill);
  }
  function chips(list, plain) {
    return h("div", { class: "chips" }, list.map((c) => h("span", { class: "chip" + (plain ? " plain" : ""), text: c })));
  }
  function zebra(rows) {
    let i = 0;
    for (const r of rows) { if (!r.hidden) r.classList.toggle("zebra", i++ % 2 === 1); }
  }
  function options(select, items, selected) {
    select.replaceChildren(...items.map(([value, label]) => {
      const o = h("option", { value: value, text: label });
      if (String(value) === String(selected)) o.selected = true;
      return o;
    }));
  }
  // Where something lives. VNet names repeat across subscriptions, so the name alone isn't
  // enough. Office ranges (learned over BGP) live in no subscription: they get a tag instead.
  const KIND = { vnet: "VNet", hub: "vWAN hub", branch: "office range", reserved: "reserved" };
  const kindBadge = (k) => h("span", { class: "badge", text: KIND[k] || k });
  const officeTag = () => h("span", { class: "badge office", text: "Office network" });
  const na = () => h("span", { class: "muted", text: "N/A" });
  function whereCells(sub, rg, kind) {
    if (kind === "branch") return [h("td", { colspan: "2" }, officeTag())];
    return [h("td", null, sub || na()), h("td", null, rg || na())];
  }
  function whereLine(x) {   // one line under a name: "subscription / resource group"
    if (x.kind === "branch") return h("span", { class: "where" }, officeTag());
    return h("span", { class: "where", text: (x.subscription || "N/A") + " / " + (x.resource_group || "N/A") });
  }
  const vnetById = {};
  for (const v of D.vnets) vnetById[v.id] = v;
  const vnetName = {};
  for (const v of D.vnets) vnetName[v.id] = v.name;

  // ---- theme: dark (default) / light -----------------------------------------------------
  const root = document.documentElement;
  function setTheme(t, persist) {
    root.dataset.theme = t;
    $("theme").textContent = t === "dark" ? "◐ Dark" : "◑ Light";
    if (persist) { try { localStorage.setItem("vnethawk-theme", t); } catch (_) { /* file:// may block it */ } }
  }
  let theme = "dark";
  try { theme = localStorage.getItem("vnethawk-theme") || "dark"; } catch (_) { /* ignore */ }
  const forced = location.hash.slice(1);
  setTheme(forced === "light" || forced === "dark" ? forced : theme === "light" ? "light" : "dark", false);
  $("theme").addEventListener("click", () => setTheme(root.dataset.theme === "dark" ? "light" : "dark", true));

  // ---- header, tabs, overview ------------------------------------------------------------
  $("hdr-meta").textContent = "Tenant: " + D.home_tenant + "  •  Snapshot: " + D.collected_at +
    "  •  " + D.generated_by + (D.redacted ? "  •  redacted" : "");
  if (D.redacted) $("redacted-banner").hidden = false;

  const S = D.summary;
  const counts = { vnets: D.vnets.length, allocations: D.allocations.length, findings: D.findings.length, pools: D.pools.length };
  const tabs = document.querySelectorAll(".tabs a");
  for (const a of tabs) {
    const n = counts[a.getAttribute("href").slice(1)];
    if (n !== undefined) a.append(h("span", { class: "count", text: "(" + n + ")" }));
  }
  // Each tab is its own page: only the section named in the URL (#pools, #vnets, ...) is
  // shown. The URL changes with the tab, so Back works and a link opens the right page.
  const sections = Array.from(document.querySelectorAll("main > section"));
  function showTab(id) {
    if (!sections.some((sec) => sec.id === id)) id = "overview";
    for (const sec of sections) sec.hidden = sec.id !== id;
    for (const a of tabs) {
      const on = a.getAttribute("href") === "#" + id;
      a.classList.toggle("active", on);
      if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    window.scrollTo(0, 0);
  }
  window.addEventListener("hashchange", () => showTab(location.hash.slice(1)));
  showTab(location.hash.slice(1));

  const tile = (n, label, cls, href) => h(href ? "a" : "div", { class: "tile " + (cls || ""), href: href },
    h("div", { class: "l", text: label }), h("div", { class: "n", text: fmt(n) }));
  const SEVS = ["high", "medium", "low", "info"];
  $("sev-tiles").append(...SEVS.map((s) => tile(S.findings[s], s, "sev-" + s, "#findings")));
  $("tiles").append(
    tile(S.vnets, "VNets"), tile(S.external_vnets, "External VNets"), tile(S.hubs, "vWAN hubs"),
    tile(S.branch_ranges, "Office ranges"), tile(S.routing_domains, "Routing domains"),
    tile(S.standalone_vnets, "Standalone VNets"));

  function hbar(label, value, max, cls, text) {
    const fill = h("span", { class: "fill " + cls });
    fill.style.width = (max ? Math.max(value ? 2 : 0, (100 * value) / max) : 0) + "%";
    return [h("span", { class: "lbl", text: label }), h("div", { class: "track" }, fill), h("span", { class: "muted", text: text })];
  }
  const affected = Object.fromEntries(SEVS.map((s) => [s, D.findings.filter((f) => f.severity === s).reduce((a, f) => a + f.count, 0)]));
  const maxAffected = Math.max(1, ...Object.values(affected));
  $("sev-bars").append(...SEVS.flatMap((s) => hbar(s.toUpperCase(), affected[s], maxAffected, s, String(affected[s]))));
  $("pool-bars").append(...D.pools.flatMap((p) => hbar(p.name, p.used_pct, 100, "pool", p.used_pct + "% of " + p.cidr)));

  const notes = $("notes");
  notes.append(h("div", { class: "note", text: D.config
    ? "Pools and reserved ranges from " + D.config + "."
    : "No config given: pools are suggested from the private ranges in use. Add a vnethawk.toml to set your own." }));
  if (D.excluded && D.excluded.length) {
    notes.append(h("div", { class: "note", text: D.excluded.length + " network(s) in excluded tenants left out: " +
      D.excluded.map((e) => e.name).join(", ") }));
  }
  for (const w of D.warnings || []) notes.append(h("div", { class: "note", text: w }));

  // ---- pools -------------------------------------------------------------------------
  const pools = D.pools.slice().sort((a, b) => Number(b.allocate) - Number(a.allocate));
  for (const p of pools) {
    const fits = h("dl", { class: "kv" });
    for (const [size, f] of Object.entries(p.fits)) {
      fits.append(h("dt", { text: "free " + size }),
        h("dd", null, fmt(f.count), f.first.length ? h("span", { class: "muted", text: " · first " + f.first[0] }) : null));
    }
    $("pool-cards").append(h("div", { class: "card" },
      h("h3", null, p.name, h("code", { text: p.cidr }),
        h("span", { class: "badge " + (p.allocate ? "ok" : ""), text: p.allocate ? "allocate" : "view only" }),
        p.suggested ? h("span", { class: "badge warn", text: "suggested" }) : null),
      p.purpose ? h("p", { class: "purpose", text: p.purpose }) : null,
      bar(p.used_pct),
      h("div", { class: "muted", text: p.used_pct + "% used · " + fmt(p.used) + " of " + fmt(p.size) +
        " addresses · " + fmt(p.free) + " free" }),
      h("div", { class: "muted", text: "Largest free blocks" }), chips(p.largest_free),
      fits));
  }

  // VNet finder
  const vfPool = $("vf-pool"), vfSize = $("vf-size");
  options(vfPool, pools.map((p, i) => [i, p.name + " (" + p.cidr + ")" + (p.allocate ? "" : " · view only")]), 0);
  function vfSizes() {
    const p = pools[Number(vfPool.value)];
    if (!p) return;
    const min = Number(p.cidr.split("/")[1]);
    const sizes = [];
    for (let n = min; n <= 29; n++) sizes.push([n, "/" + n + " (" + fmt(2 ** (32 - n)) + " addresses)"]);
    options(vfSize, sizes, Math.max(min, 16));
  }
  function vfRun() {
    const p = pools[Number(vfPool.value)];
    if (!p) return;
    const len = Number(vfSize.value);
    const r = aligned(p.free_blocks, len, 24);
    $("vf-count").textContent = fmt(r.count) + " free /" + len + (r.count > r.found.length ? " · first " + r.found.length + " shown" : "");
    $("vf-out").replaceChildren(r.found.length ? chips(r.found) : h("span", { class: "muted", text: "No free /" + len + " left in this pool." }));
  }
  vfPool.addEventListener("change", () => { vfSizes(); vfRun(); });
  vfSize.addEventListener("change", vfRun);
  if (pools.length) { vfSizes(); vfRun(); } else $("vnet-finder").hidden = true;

  // ---- VNets ---------------------------------------------------------------------------
  const plen = (c) => Number(c.split("/")[1]);
  function largestFree(v) {
    const all = v.prefix_free.flatMap((pf) => pf.largest_free);
    return all.sort((a, b) => plen(a) - plen(b))[0];
  }
  function subnetUsage(s) {
    if (s.ips_used == null || s.ips_usable == null) return h("span", { class: "muted", text: "—" });
    if (s.ips_used < 0 || s.ips_usable <= 0) return h("span", { class: "muted", text: "n/a", title: "Azure reports placeholder values for this subnet" });
    const p = Math.round((1000 * s.ips_used) / s.ips_usable) / 10;
    return h("span", null, bar(p, true), fmt(s.ips_used) + " / " + fmt(s.ips_usable) + " (" + p + "%)");
  }
  function usageCell(s) {
    const td = h("td", null, subnetUsage(s));
    if (s.ips_used >= 0 && s.ips_usable > 0) {
      const p = s.ips_used / s.ips_usable;
      if (p >= 0.9) td.className = "hot"; else if (p >= 0.8) td.className = "warm";
    }
    return td;
  }
  const subOf = (v) => v.subscription_name || v.subscription_id || "N/A";
  const freeOf = (v) => v.prefix_free.reduce((a, pf) => a + pf.free, 0);

  // Free /len blocks across a VNet's prefixes (a subnet can't span two prefixes).
  function freeBlocks(v, len, limit) {
    let found = [], count = 0;
    for (const pf of v.prefix_free) {
      const r = aligned(pf.free_blocks, len, limit - found.length);
      found = found.concat(r.found);
      count += r.count;
    }
    return { found, count };
  }

  // ---- the VNet list ---------------------------------------------------------------------
  const vnetRows = D.vnets.map((v, i) => {
    const lf = largestFree(v);
    const row = h("tr", { class: "clickable", tabindex: "0", title: "Show this VNet's subnets" },
      h("td", null, h("span", { class: "obj", text: v.name }), " ",
        v.external ? h("span", { class: "badge", text: "external" }) : null, " ",
        v.inferred ? h("span", { class: "badge warn", text: "inferred" }) : null, " ",
        v.hub_connected.length ? h("span", { class: "badge accent", text: "vWAN" }) : null),
      h("td", null, v.subscription_name || v.subscription_id || na()),
      h("td", null, v.resource_group || na()),
      h("td", null, tenantBadge(v.tenant_status)),
      h("td", { class: "cidr", text: v.prefixes.join(", ") || "unknown" }),
      h("td", { text: v.subnets == null ? "—" : String(v.subnets.length) }),
      h("td", { text: v.prefix_free.length ? fmt(freeOf(v)) + (lf ? " · largest " + lf : "") : "—" }),
      h("td", null, routing(v.component)));
    const open = () => { vnPick.value = String(i); render(); };   // a visible row is always in the picker
    row.addEventListener("click", open);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    $("vnet-table").tBodies[0].append(row);
    return { v, i, row, text: v.name.toLowerCase(), ranges: v.prefixes.map(range) };
  });

  // ---- filters: subscription, VNet, name/address ----------------------------------------
  const vnSub = $("vn-sub"), vnPick = $("vn-pick"), vnFilter = $("vnet-filter");
  const subCounts = {};
  for (const v of D.vnets) subCounts[subOf(v)] = (subCounts[subOf(v)] || 0) + 1;
  const subNames = Object.keys(subCounts).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  options(vnSub, [["", "All subscriptions (" + D.vnets.length + ")"], ...subNames.map((n) => [n, n + " (" + subCounts[n] + ")"])], "");

  const inSub = (x) => vnSub.value === "" || subOf(x.v) === vnSub.value;
  function fillPick() {
    const list = vnetRows.filter(inSub);
    // Name and address space only. Where two VNets would read the same (same name and range
    // in one subscription), the resource group is the only thing that tells them apart.
    const label = (x) => x.v.name + " (" + (x.v.prefixes.join(", ") || "unknown") + ")";
    const seen = {};
    for (const x of list) seen[label(x)] = (seen[label(x)] || 0) + 1;
    const keep = vnPick.value;
    options(vnPick, [["", "All VNets (" + list.length + ")"],
      ...list.map((x) => [x.i, label(x) + (seen[label(x)] > 1 ? " · " + (x.v.resource_group || "N/A") : "")])], keep);
    if (!list.some((x) => String(x.i) === keep)) vnPick.value = "";
  }

  function render() {
    const picked = vnPick.value === "" ? null : D.vnets[Number(vnPick.value)];
    $("vnet-list").hidden = !!picked;
    vnFilter.hidden = !!picked;
    $("vnet-view").hidden = !picked;
    if (picked) {
      $("vnet-view").replaceChildren(vnetView(picked));
      $("vn-count").textContent = "";
      return;
    }
    const q = vnFilter.value.trim().toLowerCase();
    const r = parseQuery(q);
    let shown = 0;
    for (const x of vnetRows) {
      const show = inSub(x) && (!q || (r ? x.ranges.some((rr) => overlaps(rr, r)) : x.text.includes(q)));
      x.row.hidden = !show;
      shown += show ? 1 : 0;
    }
    $("vn-count").textContent = shown + " VNet(s)";
    zebra(vnetRows.map((x) => x.row));
  }
  vnSub.addEventListener("change", () => { fillPick(); render(); });
  vnPick.addEventListener("change", render);
  vnFilter.addEventListener("input", render);

  // ---- one VNet: its subnets, free space, and a subnet finder ------------------------------
  function vnetView(v) {
    const back = h("button", { type: "button", class: "pill-btn", text: "← All VNets" });
    back.addEventListener("click", () => { vnPick.value = ""; render(); });
    const box = h("div", null,
      h("div", { class: "panel" },
        h("div", { class: "row" }, back,
          h("h3", { class: "vnet-title" }, h("span", { class: "obj", text: v.name }), " ",
            v.external ? h("span", { class: "badge", text: "external" }) : null, " ",
            v.hub_connected.length ? h("span", { class: "badge accent", text: "vWAN" }) : null)),
        h("dl", { class: "kv" },
          h("dt", { text: "Subscription" }), h("dd", null, v.subscription_name || v.subscription_id || na()),
          h("dt", { text: "Resource group" }), h("dd", null, v.resource_group || na()),
          h("dt", { text: "Address space" }), h("dd", { class: "cidr", text: v.prefixes.join(", ") || "unknown" }),
          h("dt", { text: "Tenant" }), h("dd", null, tenantBadge(v.tenant_status)),
          h("dt", { text: "Routing" }), h("dd", null, routing(v.component), " ",
            h("span", { class: "muted", text: (components[String(v.component)] || 1) > 1
              ? (components[String(v.component)] - 1) + " other networks can reach this VNet (peering, vWAN hub, VPN)"
              : "connected to nothing, so nothing else can reach it" })),
          v.peers.length ? h("dt", { text: "Peered with" }) : null,
          v.peers.length ? h("dd", { text: v.peers.map((id) => vnetName[id] || id).join(", ") }) : null)));

    if (v.external) {
      const via = { peering: "the address space recorded on a peering", "hub-connection": "a vWAN hub connection",
        "learned-routes": "routes the vWAN hub originates (inferred)" }[v.source] || v.source;
      box.append(h("div", { class: "note", text: "Not readable in this scan, so its subnets are unknown. Known from " + via + "." }));
      return box;
    }
    box.append(subnetFinder(v));
    box.append(subnetTable(v));
    return box;
  }

  function subnetFinder(v) {
    const panel = h("div", { class: "finder" }, h("div", { class: "panel-title", text: "Find space for a new subnet" }));
    if (!v.prefix_free.length) { panel.append(h("p", { class: "muted", text: "No address space known." })); return panel; }
    const size = h("select", { "aria-label": "Subnet size" });
    const min = Math.min(...v.prefixes.map(plen));
    const sizes = [];
    for (let n = Math.max(min, 8); n <= 29; n++) {
      const c = freeBlocks(v, n, 0).count;
      sizes.push([n, "/" + n + " (" + fmt(2 ** (32 - n) - 5) + " usable) · " + (c ? fmt(c) + " free" : "none free")]);
    }
    // Start at /24, or the biggest size that still fits if a /24 doesn't.
    const fits = sizes.filter(([n]) => freeBlocks(v, n, 0).count > 0).map(([n]) => n);
    options(size, sizes, fits.includes(24) || !fits.length ? Math.max(min, 24) : fits[0]);
    const count = h("span", { class: "muted" });
    const out = h("div");
    function run() {
      const len = Number(size.value);
      const r = freeBlocks(v, len, SIZE_ROWS);
      const used = (v.subnets || []).flatMap((sn) => sn.prefixes.filter((p) => plen(p) === len).map((p) => ({ p, sn })));
      count.textContent = used.length + " subnet(s) are /" + len + " · " + fmt(r.count) + " free /" + len +
        (r.count > r.found.length ? " (first " + r.found.length + " listed)" : "");
      out.replaceChildren(sizeTable(len, used, r.found), r.found.length ? "" : h("p", { class: "muted", text: whyNone(v, len) }));
    }
    size.addEventListener("change", run);
    panel.append(h("div", { class: "row" }, h("label", null, "Size ", size), count), out);
    panel.append(...routeNotes(v));
    run();
    return panel;
  }
  const SIZE_ROWS = 512;   // free blocks listed per size; the count above always covers all of them
  // Every /len in use and every free /len, in address order: "what does this size look like here?"
  function sizeTable(len, used, free) {
    const rows = used.map((u) => ({ start: range(u.p)[0], u })).concat(free.map((c) => ({ start: range(c)[0], free: c })));
    if (!rows.length) return "";
    rows.sort((a, b) => a.start - b.start);
    const body = rows.map((r) => r.u
      ? h("tr", null, h("td", { class: "cidr", text: r.u.p }), h("td", { class: "obj", text: r.u.sn.name }), usageCell(r.u.sn))
      : h("tr", { class: "free-row" }, h("td", { class: "cidr pick", text: r.free }),
          h("td", null, h("span", { class: "badge ok", text: "free" })),
          h("td", { class: "muted", text: fmt(2 ** (32 - len) - 5) + " usable" })));
    zebra(body);
    return h("div", { class: "table-wrap size-table" }, h("table", null,
      h("thead", null, h("tr", null, ["/" + len + " range", "Subnet", "IPs used / usable"].map((t) => h("th", { text: t })))),
      h("tbody", null, body)));
  }
  // One note per route, however many of the VNet's prefixes it touches and however many BGP
  // peers advertise it (a VPN site usually has two tunnels, so the same route arrives twice).
  function routeNotes(v) {
    const group = (key) => {
      const m = new Map();
      for (const pf of v.prefix_free) for (const x of pf[key] || []) {
        const g = m.get(x.cidr) || { cidr: x.cidr, kind: x.kind, owners: new Set() };
        g.owners.add(x.owner);
        m.set(x.cidr, g);
      }
      return [...m.values()];
    };
    const from = (g) => [...g.owners].sort().join(", ");
    return [
      ...group("blocked_by").map((g) => h("div", { class: "note", text: "Not free: " + g.cidr + " is used by " + from(g) +
        " (" + (KIND[g.kind] || g.kind) + ") in the same routing domain, so a subnet there would conflict." })),
      ...group("covered_by").map((g) => h("div", { class: "note", text: "Covered by route " + g.cidr + ", learned over BGP from " +
        from(g) + ". It's wider than this VNet, and Azure prefers the VNet's own range, so it takes no space away here." })),
    ];
  }
  function whyNone(v, len) {
    const free = freeOf(v);
    if (!free) {
      const blocked = v.prefix_free.some((pf) => (pf.blocked_by || []).length);
      return "No free space: every address is in a subnet" + (blocked ? " or used by another network (see below)." : ".");
    }
    const biggest = largestFree(v);
    return "No /" + len + " fits. " + fmt(free) + " addresses are free, but the largest free block is " + biggest + ". Pick a smaller size.";
  }

  function subnetTable(v) {
    // Subnets and the free gaps between them, in address order.
    const rows = [];
    for (const s of v.subnets || []) rows.push({ start: Math.min(...s.prefixes.map((p) => range(p)[0])), s });
    for (const pf of v.prefix_free) for (const c of pf.free_blocks) rows.push({ start: range(c)[0], free: c });
    rows.sort((a, b) => a.start - b.start || (a.free ? 1 : -1));
    const nSub = (v.subnets || []).length;
    const body = rows.map((r) => r.s
      ? h("tr", null, h("td", { class: "obj", text: r.s.name }), h("td", { class: "cidr", text: r.s.prefixes.join(", ") }),
          usageCell(r.s), h("td", { class: "muted", text: r.s.delegation || "" }))
      : h("tr", { class: "free-row" }, h("td", null, h("span", { class: "badge ok", text: "free" })),
          h("td", { class: "cidr", text: r.free }), h("td", { class: "muted", text: fmt(2 ** (32 - plen(r.free))) + " addresses" }),
          h("td", null)));
    zebra(body);
    return h("div", { class: "panel" },
      h("div", { class: "panel-title", text: "Subnets (" + nSub + ")" + (rows.length > nSub ? " and free ranges" : "") }),
      body.length
        ? h("div", { class: "table-wrap" }, h("table", null,
            h("thead", null, h("tr", null, ["Subnet", "Prefixes", "IPs used / usable", "Delegation"].map((t) => h("th", { text: t })))),
            h("tbody", null, body)))
        : h("p", { class: "muted", text: "No subnets." }));
  }

  fillPick();
  render();

  // ---- allocations ---------------------------------------------------------------------
  const allocRows = D.allocations.map((a) => {
    const row = h("tr", null,
      h("td", { class: "cidr", text: a.cidr }),
      h("td", null, kindBadge(a.kind), " ", a.inferred ? h("span", { class: "badge warn", text: "inferred" }) : null),
      h("td", { class: "obj", text: a.owner }),
      ...whereCells(a.subscription, a.resource_group, a.kind),
      h("td", null, tenantBadge(a.tenant_status)),
      h("td", null, routing(a.component)),
      h("td", { class: "muted", text: a.detail || "" }));
    $("alloc-table").tBodies[0].append(row);
    const subnets = a.kind === "vnet" ? ((vnetById[a.owner_id] || {}).subnets || []).map((sn) => sn.name) : [];
    return { a, row, range: range(a.cidr), text: [a.cidr, KIND[a.kind] || a.kind, a.owner, a.subscription, a.resource_group, a.detail,
      a.kind === "branch" ? "office network" : "", ...subnets].filter(Boolean).join(" ").toLowerCase() };
  });

  // Outside every subnet: free, unless something else in the routing domain uses it.
  function notFreeNote(v, r) {
    const users = new Set();
    for (const pf of v.prefix_free) for (const b of pf.blocked_by || []) if (overlaps(range(b.cidr), r)) users.add(b.owner);
    return users.size
      ? h("div", { class: "muted", text: "In no subnet, but not free: " + [...users].join(", ") + " uses it in the same routing domain." })
      : h("div", { class: "muted", text: "In no subnet: free space inside this VNet." });
  }
  // Searching an IP or CIDR answers "what uses this?", down to the subnet.
  function answer(q, r, hits) {
    const box = $("alloc-answer");
    box.hidden = false;
    const isIp = !q.includes("/");
    const title = h("div", { class: "panel-title", text: "What uses " + q });
    if (!hits.length) {
      box.replaceChildren(title, h("p", { text: "Nothing VNetHawk can see uses " + (isIp ? "this address" : "this range") +
        ". It may be free, or used by something Azure doesn't know about (an office range that isn't advertised over BGP, say)." }));
      return;
    }
    const lines = hits.map((a) => {
      const head = [kindBadge(a.kind), " ", h("span", { class: "obj", text: a.owner }), " ", h("code", { text: a.cidr }), " "];
      if (a.kind === "branch") return h("li", null, ...head, officeTag());
      const where = h("span", { class: "muted", text: (a.subscription || "N/A") + " / " + (a.resource_group || "N/A") });
      if (a.kind !== "vnet") return h("li", null, ...head, where);
      const v = vnetById[a.owner_id];
      let sub;
      if (!v || v.subnets == null) {
        sub = h("div", { class: "muted", text: "Subnets unknown: this VNet isn't readable in this scan." });
      } else {
        const inSub = v.subnets.filter((sn) => sn.prefixes.some((p) => overlaps(range(p), r)));
        sub = inSub.length
          ? h("div", null, "Subnet: ", ...inSub.slice(0, 20).flatMap((sn, i) => [i ? ", " : "",
              h("span", { class: "obj", text: sn.name }), " ", h("code", { text: sn.prefixes.join(", ") })]),
              inSub.length > 20 ? h("span", { class: "muted", text: " and " + (inSub.length - 20) + " more" }) : "")
          : notFreeNote(v, r);
      }
      return h("li", null, ...head, where, sub);
    });
    box.replaceChildren(title, h("ul", { class: "answer-list" }, lines));
  }
  function allocFilter() {
    const q = $("alloc-filter").value.trim().toLowerCase();
    const r = parseQuery(q);
    let shown = 0;
    for (const x of allocRows) {
      const show = !q || (r ? overlaps(x.range, r) : x.text.includes(q));
      x.row.hidden = !show;
      shown += show ? 1 : 0;
    }
    $("alloc-count").textContent = q ? shown + " of " + allocRows.length : allocRows.length + " allocations";
    if (r) answer(q, r, allocRows.filter((x) => !x.row.hidden).map((x) => x.a)); else $("alloc-answer").hidden = true;
    zebra(allocRows.map((x) => x.row));
  }
  $("alloc-filter").addEventListener("input", allocFilter);
  allocFilter();

  // ---- findings ------------------------------------------------------------------------
  const HIDE = new Set(["component", "inferred", "hub_id", "vnet_id", "remote_vnet_id"]);
  const OBJ = new Set(["owner", "vnet", "subnet", "peered_to", "remote", "name", "hub", "connection", "route"]);
  const cell = (v) => Array.isArray(v) ? v.join(", ") : v === null || v === undefined ? "—" : typeof v === "boolean" ? (v ? "yes" : "no") : String(v);
  const MAX = 200;
  function itemRows(items) {
    if (items[0] && items[0].members) {
      const head = h("tr", null, h("th", { text: "Overlapping range" }), h("th", { text: "Networks" }));
      const rows = items.slice(0, MAX).map((it) => h("tr", null,
        h("td", { class: "cidr", text: it.overlap.join(", ") }),
        h("td", null, it.members.map((m) => h("div", null,
          h("span", { class: "obj", text: m.owner }), " ", h("code", { text: m.cidr }), " ",
          kindBadge(m.kind), " ", tenantBadge(m.tenant_status), " ", routing(m.component), whereLine(m))))));
      return { head, rows };
    }
    const cols = [];
    for (const it of items) for (const k of Object.keys(it)) if (!HIDE.has(k) && !cols.includes(k)) cols.push(k);
    const head = h("tr", null, cols.map((c) => h("th", { text: c.replace(/_/g, " ") })));
    const rows = items.slice(0, MAX).map((it) => h("tr", null, cols.flatMap((c) => {
      if (c === "kind") return [h("td", null, kindBadge(it.kind))];
      if (c === "subscription") return whereCells(it.subscription, it.resource_group, it.kind);
      if (c === "resource_group") return cols.includes("subscription") ? [] : [h("td", null, it[c] || na())];
      return [h("td", { class: OBJ.has(c) ? "obj" : /cidr|prefix/.test(c) ? "cidr" : null, text: cell(it[c]) })];
    })));
    return { head, rows };
  }
  function objectsPanel(f) {
    const { head, rows } = itemRows(f.items);
    const filter = h("input", { type: "search", class: "filter", placeholder: "Filter objects…", "aria-label": "Filter affected objects" });
    const count = h("span", { class: "muted", text: f.count + " object(s)" + (f.count > MAX ? ", first " + MAX + " shown (all in report.json)" : "") });
    filter.addEventListener("input", () => {
      const q = filter.value.trim().toLowerCase();
      for (const r of rows) r.hidden = !!q && !r.textContent.toLowerCase().includes(q);
      zebra(rows);
    });
    zebra(rows);
    return h("div", { class: "panel objects" },
      h("div", { class: "row" }, h("div", { class: "panel-title", text: "Affected objects" }), filter, count),
      h("div", { class: "table-wrap" }, h("table", null, h("thead", null, head), h("tbody", null, rows))));
  }
  const list = $("finding-list");
  if (!D.findings.length) list.append(h("div", { class: "empty", text: "No findings." }));
  for (const f of D.findings) {
    const caret = h("span", { class: "caret", text: "▸" });
    const d = h("details", { class: "finding" },
      h("summary", null, caret,
        h("div", { class: "head" },
          h("div", { class: "ftitle", text: f.title }),
          h("div", { class: "meta" },
            h("span", { class: "pill id", text: "ID: " + f.id }),
            h("span", { class: "pill ok", text: "Affected: " + f.count }))),
        h("span", { class: "sev " + f.severity, text: f.severity })),
      h("div", { class: "body" },
        h("div", { class: "grid-2" },
          h("div", { class: "panel" }, h("div", { class: "panel-title", text: "Description" }), h("p", { text: f.description })),
          h("div", { class: "panel" }, h("div", { class: "panel-title", text: "Remediation" }), h("p", { text: f.remediation }))),
        objectsPanel(f)));
    d.addEventListener("toggle", () => { caret.textContent = d.open ? "▾" : "▸"; });
    if (f.severity === "high") d.open = true;
    list.append(d);
  }

  $("footer").textContent = "Generated by " + D.generated_by + " from a snapshot taken " + D.collected_at +
    ". Tenant " + D.home_tenant + ". Self-contained: this file makes no network requests.";
})();
