// Modified by BTTC Network Teaching Team (2026). See PROBES-LICENSE (MITNC-1.0).
// Offline OpenPacketLab experiment. Never configure ports, inject routes or
// turn a static host into a DHCP client. The caller owns the transient network.
import type { Network } from "../../src/engine/network";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import { ImportBoundary } from "../../src/engine/devices/boundary";
import { isValidIp } from "../../src/engine/addr";

// Advance a few simulated milliseconds at a time. Bound both the event count
// (including background protocols) and elapsed wall time for looping networks.
class Budget {
  private remaining = 40_000;
  private end = Date.now() + 1800;
  get limited() {
    return this.remaining <= 0 || Date.now() >= this.end;
  }
  until(net: Network, ms: number, done: () => boolean) {
    const end = net.time + ms;
    while (!done() && net.time < end && !this.limited) {
      this.remaining -= net.runUntil(Math.min(end, net.time + 100), Math.min(this.remaining, 800));
    }
  }
}

function valid(ip?: string): ip is string {
  return !!ip && isValidIp(ip) && !/^(?:0\.|127\.|169\.254\.|255\.)/.test(ip);
}

function leased(h: Host) {
  const lease = h.dhcp.lease;
  return h.dhcp.state === "bound" && !!lease && valid(lease.ip) && lease.ip === h.active.ip;
}

type InferredClients = ReadonlyMap<string, { gateway: string; dns: string }>;

/** Observe actual forwarded DISCOVERs, not just configured helper addresses.
 * Keep only distinct destinations, never frame payloads or student identifiers. */
export function observeDhcpRelays(net: Network) {
  const byMac = new Map<string, Set<string>>();
  const stop = net.on(e => {
    if (e.type !== "delivered" || e.tx.status !== "delivered") return;
    const ip = e.tx.frame.payload;
    if (ip.kind !== "ipv4" || ip.payload.kind !== "udp" || ip.payload.data.kind !== "dhcp") return;
    const msg = ip.payload.data;
    if (!msg.relayIp || msg.type !== "discover") return;
    const targets = byMac.get(msg.clientMac) ?? new Set<string>();
    if (targets.size <= 16) targets.add(ip.dst);
    byMac.set(msg.clientMac, targets);
  });
  return { byMac, stop };
}

// A cable path is only a necessary condition. A cut at an unmodeled device is
// evidence of a simulation limit, never evidence of an actual ACL or ASA drop.
function components(net: Network, includeBoundaries: boolean) {
  const groups = new Map<string, string>();
  const stop = (d: { id: string }) =>
    !includeBoundaries && d instanceof ImportBoundary && d.radioMode !== "bridged";
  for (const d of net.devices.values()) {
    if (groups.has(d.id) || stop(d)) continue;
    const pending = [d];
    groups.set(d.id, d.id);
    for (const current of pending) for (const p of current.ports) {
      if (!p.link || p.link.cable === "console") continue;
      const other = p.link.other(p).device;
      if (groups.has(other.id) || stop(other)) continue;
      groups.set(other.id, d.id);
      pending.push(other);
    }
  }
  return groups;
}

function dhcpChecks(net: Network, hosts: Host[], budget: Budget, inferred: InferredClients, relays: ReturnType<typeof observeDhcpRelays>) {
  const clients = hosts.filter((h) => h.ipConfig.mode === "dhcp");
  const servers = [...net.devices.values()].filter(
    (d): d is Host | Router | Switch | ImportBoundary =>
      (d instanceof Host || d instanceof Router || d instanceof Switch || d instanceof ImportBoundary) &&
      d.powered &&
      !!d.dhcpServer?.enabled &&
      d.dhcpServer.bindings.size + d.dhcpServer.pools.length > 0,
  );
  // Preserve existing leases. For unbound clients try the real DHCP client on
  // up to three live links, correlating only traffic at the client itself.
  const retry = clients.filter((h) => !leased(h) && h.powered && h.nic.isUp).slice(0, 3);
  const trace = new Map<Host, { xid: number; dora: string[] }>();
  const off = net.on((e) => {
    if (e.type !== "tx" && e.type !== "delivered") return;
    const ip = e.tx.frame.payload;
    if (ip.kind !== "ipv4" || ip.payload.kind !== "udp" || ip.payload.data.kind !== "dhcp") return;
    const msg = ip.payload.data;
    const outgoing = msg.type === "discover" || msg.type === "request";
    const id = outgoing ? e.tx.from : e.tx.to;
    if (outgoing ? e.type !== "tx" : e.type !== "delivered" || e.tx.status !== "delivered") return;
    const h = retry.find((h) => h.id === id && h.nic.mac === msg.clientMac && h.dhcp.xid === msg.xid);
    if (!h) return;
    if (trace.get(h)?.xid !== msg.xid) trace.set(h, { xid: msg.xid, dora: [] });
    const steps = trace.get(h)!.dora;
    if (steps.length < 8) steps.push(msg.type);
  });
  try {
    for (const h of retry) h.renew();
    budget.until(net, 5400, () => retry.every(leased));
  } finally {
    off();
    relays.stop();
  }
  const wired = components(net, true), modeled = components(net, false);
  const serverByIp = new Map<string, string | null>();
  for (const d of servers) for (const iface of d.stack.interfaces()) {
    if (iface.ip) serverByIp.set(iface.ip, serverByIp.has(iface.ip) ? null : d.id);
  }
  const rows = clients.map((h) => {
    const lease = leased(h) ? h.dhcp.lease : undefined;
    const owners = lease
      ? servers.filter((d) => {
          const b = d.dhcpServer?.bindings.get(h.nic.mac);
          return !!b && b.ip === lease.ip && b.expires > net.time && !!lease.server && d.stack.isLocalIp(lease.server);
        })
      : [];
    const server = owners.length === 1 ? owners[0].id : undefined;
    const destinations = [...(relays.byMac.get(h.nic.mac) ?? [])];
    const relayTargets = destinations.flatMap(ip => serverByIp.get(ip) || []);
    const boundaryLimited = !lease && destinations.length > 0 && destinations.length <= 16 && relayTargets.length === destinations.length
      && relayTargets.every(id => wired.get(id) === wired.get(h.id) && modeled.get(id) !== modeled.get(h.id));
    const status = server ? "verified" : lease ? "bound" : budget.limited || !h.powered || !h.nic.isUp || boundaryLimited ? "incomplete" : "unbound";
    const expected = inferred.get(h.id);
    return {
      device: h.id,
      inferred: !!expected,
      optionsMatch: expected && lease ? expected.gateway === lease.router && expected.dns === lease.dns : undefined,
      server,
      ip: lease?.ip,
      gateway: lease?.router,
      relay: lease?.relay,
      relayTargets: [...new Set(relayTargets)].slice(0, 16),
      boundaryLimited,
      exchange: [...h.dhcp.exchange],
      status,
      link: h.powered && h.nic.isUp,
      conflict: !!h.ipConflict,
      dora: trace.get(h)?.dora ?? [],
    };
  });
  return {
    clients: clients.length,
    bound: clients.filter(leased).length,
    verified: rows.filter((r) => r.status === "verified").length,
    inferred: rows.filter((r) => r.inferred).length,
    inferredVerified: rows.filter((r) => r.status === "verified" && r.optionsMatch && !r.conflict).length,
    unbound: rows.filter((r) => r.status === "unbound").length,
    incomplete: rows.filter((r) => r.status === "incomplete").length,
    boundaryLimited: rows.filter((r) => r.boundaryLimited).length,
    retried: retry.length,
    // The importer caps the whole lab at 512 devices. Keep every client so
    // review never hides a failed binding behind the first 16 successes.
    probes: rows.sort((a, b) => b.dora.length - a.dora.length),
  };
}

type Target = { id: string; ip: string; http: boolean };
type Pair = { source: Host; target: Target };

// Only choose destinations already present in this OPL project. A peer on
// the outside link is a last-resort ICMP target, never an Internet simulation.
function selectPair(net: Network, r: Router, hosts: Host[], budget: Budget, tried: Host[]): Pair | undefined {
  const inside: Host[] = [];
  const outside: Target[] = [];
  const uncertain: Host[] = [];
  for (const h of hosts) {
    if (budget.limited) return;
    if (!h.powered || !h.nic.isUp || !valid(h.active.ip) || h.ipConflict || (h.ipConfig.mode === "dhcp" && !leased(h))) continue;
    const hop = r.stack.lookup(h.active.ip);
    const role = hop && r.cfg.interfaces[hop.iface.name]?.nat;
    if (role === "outside") {
      outside.push({
        id: h.id,
        ip: h.active.ip,
        http: !!h.services?.http.enabled,
      });
    } else if (valid(h.active.gateway) && !tried.some((t) => t === h || t.active.ip === h.active.ip)) {
      if (role === "inside") inside.push(h);
      else if (!hop) uncertain.push(h);
    }
  }
  outside.sort((a, b) => Number(b.http) - Number(a.http));
  if (!outside.length) {
    for (const other of net.devices.values()) {
      if (other === r || !(other instanceof Router) || !other.powered || budget.limited) continue;
      for (const i of other.stack.activeIfs()) {
        if (!valid(i.ip)) continue;
        const hop = r.stack.lookup(i.ip);
        if (hop?.route.code === "C" && r.cfg.interfaces[hop.iface.name]?.nat === "outside") {
          outside.push({ id: other.id, ip: i.ip, http: false });
        }
      }
    }
  }
  for (const target of outside.slice(0, 4)) {
    // Favor a relevant ACL source; this dry match neither increments counters
    // nor serves as evidence. Only the observed packets below can do that.
    // Prefer another access network over repeating the same failing gateway.
    // A retry needs an inside route. Do not manufacture a second "inside"
    // from a host that only matches an ACL and has no return route.
    const reused = (h: Host) => Number(tried.some((t) => t.active.gateway === h.active.gateway));
    const options = [...inside, ...(tried.length ? [] : uncertain)]
      .filter((h) => h.active.ip !== target.ip && h.stack.lookup(target.ip)?.nextHop === h.active.gateway)
      .sort((a, b) => reused(a) - reused(b));
    const preferred = options.find(
      (h) =>
        r.cfg.nat.statics.some((s) => !s.proto && s.inside === h.active.ip) ||
        r.cfg.nat.rules.some((rule) =>
          r.acl.matches(rule.acl, {
            kind: "ipv4",
            id: 0,
            src: h.active.ip,
            dst: target.ip,
            ttl: 32,
            protocol: "icmp",
            payload: {
              kind: "icmp",
              type: "echo-request",
              code: 0,
              ident: 1,
              seq: 1,
            },
          }),
        ),
    );
    const source = preferred ?? options.find((h) => inside.includes(h));
    if (source) return { source, target };
  }
}

function probe(net: Network, r: Router, { source, target }: Pair, budget: Budget, protocol: "icmp" | "http", attempt: number) {
  const from = source.active.ip,
    to = target.ip;
  const before = r.natTable.length;
  const packets = new Map<number, number>();
  let global: string | undefined;
  let traversed = false;
  let reply = false;
  let complete = false;
  let code: number | undefined;
  const ident = source.stack.newEchoIdent();
  let seq = 0;
  const echoes: {
    seq: number;
    traversed: boolean;
    translated: boolean;
    reply: boolean;
    complete: boolean;
    txDevices: string[];
    observedDrops: { device: string; cause: string }[];
  }[] = [];
  let current: (typeof echoes)[number] | undefined;
  // Correlate original and forwarded packets by IP ID, target and protocol.
  // A growing table alone can be unrelated background traffic.
  const off = net.on((e) => {
    if (e.type === "drop" && current) {
      const p = e.drop.frame.payload;
      if (
        p.kind === "ipv4" &&
        p.payload.kind === "icmp" &&
        p.payload.seq === seq &&
        p.dst === to &&
        (packets.has(p.id) || (p.src === from && p.payload.ident === ident)) &&
        current.observedDrops.length < 8
      ) {
        const reason = e.drop.reason;
        const cause = /ARP/i.test(reason)
          ? "arp"
          : /access list/i.test(reason)
            ? "acl"
            : /route/i.test(reason)
              ? "route"
              : /TTL/.test(reason)
                ? "ttl"
                : "other";
        current.observedDrops.push({ device: e.drop.device, cause });
      }
      return;
    }
    if (e.type !== "tx") return;
    const p = e.tx.frame.payload;
    if (p.kind !== "ipv4" || p.dst !== to) return;
    const q = p.payload;
    const port =
      q.kind === "icmp" && protocol === "icmp" && q.type === "echo-request" && q.seq === seq
        ? q.ident
        : q.kind === "tcp" && protocol === "http" && q.dstPort === 80
          ? q.srcPort
          : undefined;
    if (port === undefined) return;
    if (e.tx.from === source.id && p.src === from && (protocol === "http" || port === ident)) packets.set(p.id, port);
    if (current && packets.has(p.id) && current.txDevices.length < 50) current.txDevices.push(e.tx.from);
    if (e.tx.from !== r.id || !packets.has(p.id)) return;
    if (current) current.traversed = true;
    traversed = true;
    if (
      p.src !== from &&
      r.natTable.some(
        (entry) =>
          entry.insideLocal === from &&
          entry.insideGlobal === p.src &&
          (entry.proto === "any" ||
            (entry.proto === p.protocol && entry.insideLocalPort === packets.get(p.id) && entry.insideGlobalPort === port)),
      )
    ) {
      global = p.src;
      if (current) current.translated = true;
    }
  });
  try {
    if (protocol === "icmp") {
      // Cold ARP caches can cause the first echo to be dropped at each hop.
      for (seq = 1; seq <= 5 && !reply && !budget.limited; seq++) {
        complete = false;
        current = { seq, traversed: false, translated: false, reply: false, complete: false, txDevices: [], observedDrops: [] };
        echoes.push(current);
        source.stack.sendEcho(to, { ident, seq, timeout: 900, ttl: 20 }, (result) => {
          complete = true;
          reply = result.kind === "reply" && result.from === to;
        });
        budget.until(net, 910, () => complete);
        current.reply = reply;
        current.complete = complete;
      }
    } else {
      source.stack.tcpRequest(
        to,
        80,
        "GET / HTTP/1.0\r\n\r\n",
        (result) => {
          complete = true;
          if (result.ok) {
            const match = /^HTTP\/\d\.\d (\d{3})/.exec(result.data);
            code = match ? Number(match[1]) : undefined;
            reply = code !== undefined;
          }
        },
        4200,
      );
      budget.until(net, 4210, () => complete);
    }
  } finally {
    off();
  }
  // A translation on a lost first packet and an untranslated later reply are not a paired success.
  const translated = protocol === "icmp" && reply ? echoes.some((e) => e.reply && e.translated) : !!global;
  const status = !complete
    ? "incomplete"
    : translated
      ? reply
        ? "translated_reply"
        : "translated_only"
      : reply
        ? "reply_only"
        : "unverified";
  return {
    device: r.id,
    source: source.id,
    target: target.id,
    attempt,
    protocol,
    from,
    to,
    reply,
    code,
    traversed,
    translated,
    echoes,
    before,
    after: r.natTable.length,
    global,
    status,
  };
}

export function runServices(net: Network, inferred: InferredClients = new Map(), relays = observeDhcpRelays(net)) {
  const budget = new Budget();
  const hosts = [...net.devices.values()].filter((d): d is Host => d instanceof Host);
  const dhcp = dhcpChecks(net, hosts, budget, inferred, relays);
  const routers = [...net.devices.values()].filter(
    (d): d is Router =>
      d instanceof Router &&
      (!!d.cfg.nat.rules.length || !!d.cfg.nat.statics.length || Object.values(d.cfg.interfaces).some((i) => i.nat)),
  );
  const probes: ReturnType<typeof probe>[] = [];
  const skipped: string[] = [];
  const reasons: { device: string; reason: string }[] = [];
  for (const r of routers) {
    const active = r.stack.activeIfs();
    const available = (role: string) => active.some((i) => r.cfg.interfaces[i.name]?.nat === role);
    const skip =
      budget.limited || probes.length >= 6
        ? "budget"
        : !r.powered
          ? "powered_off"
          : !available("outside")
            ? "no_active_outside"
            : !available("inside")
              ? "no_active_inside"
              : "";
    const tried: Host[] = [];
    while (!skip && tried.length < 3 && probes.length < 6 && !budget.limited) {
      const pair = selectPair(net, r, hosts, budget, tried);
      if (!pair || budget.limited) break;
      tried.push(pair.source);
      const icmp = probe(net, r, pair, budget, "icmp", tried.length);
      probes.push(icmp);
      const http =
        pair.target.http && !budget.limited && probes.length < 6 ? probe(net, r, pair, budget, "http", tried.length) : undefined;
      if (http) probes.push(http);
      if (icmp.status === "translated_reply" || http?.status === "translated_reply") break;
    }
    if (!tried.length) {
      skipped.push(r.id);
      reasons.push({
        device: r.id,
        reason: budget.limited ? "budget" : skip || "no_endpoint_pair",
      });
    }
  }
  return {
    dhcp,
    nat: { routers: routers.length, probes, skipped, reasons },
    limited: budget.limited || reasons.some((x) => x.reason === "budget"),
  };
}
