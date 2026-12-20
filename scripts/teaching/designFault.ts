// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// A fresh, disposable forwarding experiment. No project input, addresses,
// imported names, packet contents or CLI logs are returned to the caller.
import { isValidIp } from "../../src/engine/addr";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import type { Device, Network, Port } from "../../src/engine/network";
import { loadProject } from "../../src/engine/project";
import { installAsaDhcp } from "../../src/interop/asaDhcp";
import { convertPacketTracerXml, type ImportReport } from "../../src/interop/packettracer";
import { child, kids, parseXml } from "../../src/interop/xml";

export type FaultRequest = { ids: string[]; device: string; peer?: string; port?: string };
type Kind = "gateway" | "internal" | "external" | "http" | "pat";
export type FaultMetric = {
  kind: Kind;
  target?: string;
  total: number;
  down: number;
  restored: number;
  excluded: number;
  lost: string[];
  path: string[];
  extra: string[];
};
export type FaultReport = Omit<FaultRequest, "ids"> & {
  state: "tested" | "partial" | "unsupported";
  reason: string;
  removed: number;
  wait: number;
  metrics: FaultMetric[];
};

const settle = 240; // Virtual seconds after EACH topology change. RIP ages routes at 180 s.
const attempts = 4;
const budget = new Error("limit");
const wrongLink = new Error("link");
const unavailable = new Error("unavailable");
const unsupported = new Error("unsupported");

function requireValid(value: unknown, cause = unsupported): asserts value {
  if (!value) throw cause;
}
const idOk = (s: unknown): s is string => typeof s === "string" && /^[A-Z]{1,8}[1-9]\d{0,3}$/.test(s);
const portOk = (s: unknown): s is string =>
  typeof s === "string" &&
  /^(?:(?:Fast|Gigabit|TenGigabit)?Ethernet|Serial|Fa|Gi|Te|Se)\d{1,4}(?:\/\d{1,4}){0,2}$/i.test(s);
const normalize = (p: string) =>
  p
    .toLowerCase()
    .replace(/^fa(?=\d)/, "fastethernet")
    .replace(/^gi(?=\d)/, "gigabitethernet")
    .replace(/^te(?=\d)/, "tengigabitethernet")
    .replace(/^se(?=\d)/, "serial");
const valid = (ip: string) => isValidIp(ip) && !/^(?:0|127|169\.254)\./.test(ip);
const infra = (d?: Device): d is Router | Switch => d instanceof Router || d instanceof Switch;
const online = (d: Host) =>
  d.powered &&
  d.nic.isUp &&
  !d.ipConflict &&
  valid(d.active.ip) &&
  (d.ipConfig.mode !== "dhcp" || (d.dhcp.state === "bound" && d.dhcp.lease?.ip === d.active.ip));

type Lab = {
  net: Network;
  names: Map<string, string>;
  advance: (ms: number) => void;
  cut: Set<string>;
  serial: number;
};
type Client = { host: Host; ip: string; gateway: string };
type Flow = {
  client: Client;
  kind: Exclude<Kind, "pat">;
  target?: Host;
  ip: string;
  eligible: boolean;
  history: Score[];
  alternate?: boolean;
};
type Score = { ok: number; pat: number; through: number; path: string[]; end?: string };

function affectedLinks(d: Device, peer: Device | undefined, port: string | undefined, report: ImportReport) {
  const connected = d.ports.filter((q) => q.link && q.media !== "console");
  if (!peer) {
    requireValid(!port && connected.length && connected.some((q) => q.isUp), wrongLink);
    return [...new Set(connected.map((q) => q.link!))];
  }
  const original = (p: Port) => report.physicalPorts?.[d.id]?.[p.name] || p.name;
  const matches = connected.filter(
    (q) => q.peer?.device === peer && (!port || normalize(original(q)) === normalize(port)),
  );
  requireValid(matches.length === 1 && matches[0].isUp && matches[0].media !== "wireless", wrongLink);
  if (port) requireValid(connected.filter((p) => normalize(original(p)) === normalize(port)).length === 1, wrongLink);
  return [matches[0].link!];
}

// Identify disjoint inside/outside components on the original physical graph.
// An incorrectly addressed LAN printer might otherwise match only an outside
// default route and be silently discarded as a remote host.
function boundary(edge: Router) {
  const region = (role: "inside" | "outside") => {
    const reached = new Set<Device>();
    for (const p of edge.ports)
      if (p.peer && p.media !== "console" && edge.cfg.interfaces[p.name]?.nat === role) reached.add(p.peer.device);
    for (const d of reached)
      for (const p of d.ports)
        if (p.peer && p.media !== "console" && p.peer.device !== edge) reached.add(p.peer.device);
    return reached;
  };
  const inside = region("inside"),
    outside = region("outside");
  return (h: Host) => {
    if (inside.size && outside.size && inside.has(h) !== outside.has(h)) return inside.has(h) ? "inside" : "outside";
    // Shared trunk, logical subinterface or ambiguous physical split.
    const hop = edge.stack.lookup(h.active.ip);
    return hop && edge.cfg.interfaces[hop.iface.name]?.nat;
  };
}

function workload(l: Lab, device: Device) {
  const devices = [...l.net.devices.values()];
  const edges = devices.filter(
    (d): d is Router =>
      d instanceof Router &&
      d.powered &&
      Object.values(d.cfg.interfaces).some((i) => i.nat === "outside") &&
      Object.values(d.cfg.interfaces).some((i) => i.nat === "inside"),
  );
  requireValid(edges.length <= 12, budget);
  const classifiers = edges.map(boundary);
  const side = (h: Host) => {
    if (!edges.length) return "inside";
    const roles = classifiers.map((role) => role(h));
    return roles.every((r) => r === "inside") ? "inside" : roles.every((r) => r === "outside") ? "outside" : "unknown";
  };
  const hosts = devices.filter((d): d is Host => d instanceof Host);
  const servers = hosts.filter((d) => d.kind === "server" && online(d));
  const internal = servers.filter((h) => side(h) === "inside");
  const external = servers.filter((h) => side(h) === "outside");
  const webInternal = internal.filter((x) => x.services?.http?.enabled),
    webExternal = external.filter((x) => x.services?.http?.enabled);
  const local = webInternal[0] ?? internal[0],
    remote = webExternal.at(-1) ?? external.at(-1);
  const clients = hosts.filter((d) => d.kind !== "server" && side(d) === "inside");
  const cap = 50;
  const limited = clients.length > cap || hosts.some((d) => online(d) && side(d) === "unknown");
  const make = (host: Host): Client => ({ host, ip: host.active.ip, gateway: host.active.gateway });
  const sample = clients.slice(0, cap).map(make);
  const rows: Flow[] = [];
  const add = (client: Client, kind: Flow["kind"], target?: Host) => {
    const ip = target?.active.ip ?? client.gateway;
    const eligible = online(client.host) && valid(ip) && client.ip !== ip;
    rows.push({ client, kind, target, ip, eligible, history: [] });
  };
  // A fault at a server access switch also needs server-to-gateway checks.
  const direct = internal.filter((h) => h.nic.peer?.device === device);
  const gateways = direct.length && !clients.some((h) => h.nic.peer?.device === device) ? direct.map(make) : sample;
  for (const c of gateways.slice(0, cap)) add(c, "gateway");
  for (const c of sample) {
    if (local) add(c, "internal", local);
    if (remote) add(c, "external", remote);
  }
  // Different VLANs can share one physical gateway. Spread the six HTTP
  // clients across gateway devices, including the fault area and a WLAN.
  const gatewayKey = (c: Client) =>
    devices.find(
      (d) =>
        infra(d) &&
        (d.stack.isLocalIp(c.gateway) || d.standby.rows().some((r) => r.vip === c.gateway && r.role === "Active")),
    )?.id;
  const available = sample.filter((c) => online(c.host));
  const location = new Map(available.map((c) => [c, gatewayKey(c)]));
  const selected = new Set<Client>();
  const localClient = available.find((c) => location.get(c) === device.id || c.host.nic.peer?.device === device);
  if (localClient) selected.add(localClient);
  for (const c of available)
    if (c.host.nic.media === "wireless") {
      selected.add(c);
      break;
    }
  const seen = new Set<string>();
  for (const c of available) {
    const key = location.get(c);
    if (key && !seen.has(key)) {
      seen.add(key);
      selected.add(c);
    }
  }
  for (const c of available) selected.add(c);
  for (const c of [...selected].slice(0, 6)) {
    if (webInternal[0]) add(c, "http", webInternal[0]);
    if (webExternal.at(-1)) add(c, "http", webExternal.at(-1));
  }
  requireValid(
    rows.some((r) => r.eligible),
    unavailable,
  );
  return { rows, limited: limited || gateways.length > cap, hasExit: edges.length > 0 };
}

// Only delivered transmissions of the measured request count. Reconstruct the
// predecessor chain that reached the recipient, ignoring flooded copies.
type Trace = { path: string[]; through: boolean; pat: boolean };
type Probe = { row: Flow; ident?: number; paths: Map<string, Trace>; ok?: boolean; answer?: Trace; end?: string };
function batch(l: Lab, rows: Flow[], web: boolean, score: boolean) {
  const sources = new Map<string, Probe>(),
    frames = new Map<number, Probe>();
  const probes: Probe[] = [];
  const key = (id: string, ip: string) => id + "|" + ip;
  const stop = l.net.on((e) => {
    if (!score || (e.type !== "tx" && e.type !== "delivered")) return;
    const p = e.tx.frame.payload;
    if (p.kind !== "ipv4") return;
    if (
      web
        ? !(p.payload.kind === "tcp" && p.payload.dstPort === 80 && p.payload.data?.startsWith("GET "))
        : !(p.payload.kind === "icmp" && p.payload.type === "echo-request")
    )
      return;
    if (e.type === "tx") {
      const start = sources.get(key(e.tx.from, p.dst));
      if (start && (web || (p.payload.kind === "icmp" && p.payload.ident === start.ident))) frames.set(p.id, start);
      return;
    }
    if (e.tx.status !== "delivered") return;
    const probe = frames.get(p.id);
    if (!probe || p.dst !== probe.row.ip || probe.answer) return;
    const from = e.tx.from,
      to = e.tx.to,
      prior = probe.paths.get(from);
    if (!prior || probe.paths.has(to)) return;
    const d = l.net.devices.get(from);
    const segment = p.payload;
    const pat =
      d instanceof Router &&
      segment.kind === "icmp" &&
      p.src !== probe.row.client.ip &&
      d.natTable.some(
        (t) =>
          t.proto === "icmp" &&
          !t.static &&
          t.insideLocal === probe.row.client.ip &&
          t.insideGlobal === p.src &&
          t.insideLocalPort === probe.ident &&
          t.insideGlobalPort === segment.ident &&
          t.outside === p.dst,
      );
    const next: Trace = {
      path: [...prior.path, to],
      through: prior.through || l.cut.has(e.tx.linkId),
      pat: prior.pat || pat,
    };
    probe.paths.set(to, next);
    const receiver = l.net.devices.get(to);
    if (
      probe.row.target
        ? to === probe.row.target.id
        : infra(receiver) &&
          (receiver.stack.isLocalIp(p.dst) ||
            receiver.standby.rows().some((r) => r.vip === p.dst && r.role === "Active"))
    ) {
      probe.answer = next;
      probe.end = to;
    }
  });
  try {
    for (const row of rows) {
      const { client, target, ip } = row;
      const h = client.host;
      if (
        !row.eligible ||
        !online(h) ||
        h.active.ip !== client.ip ||
        h.active.gateway !== client.gateway ||
        (target && (!online(target) || target.active.ip !== ip))
      )
        continue;
      const q: Probe = { row, paths: new Map([[h.id, { path: [h.id], through: false, pat: false }]]) };
      probes.push(q);
      sources.set(key(h.id, ip), q);
      if (web) {
        h.stack.tcpRequest(
          ip,
          80,
          "GET / HTTP/1.0\r\n\r\n",
          (r) => {
            q.ok = r.ok && /^HTTP\/1\.[01] 200\b/.test(String(r.data));
          },
          3300,
        );
      } else {
        q.ident = h.stack.newEchoIdent();
        h.stack.sendEcho(ip, { ident: q.ident, seq: ++l.serial, ttl: 20, timeout: 1400 }, (r) => {
          q.ok = r.kind === "reply" && r.from === ip;
        });
      }
      l.advance(12);
    }
    l.advance(web ? 3350 : 1450);
  } finally {
    stop();
  }
  if (!score) return;
  for (const q of probes) {
    if (!q.ok || !q.answer) continue;
    const s = q.row.history.at(-1)!;
    s.ok++;
    if (q.answer.pat) s.pat++;
    if (q.answer.through) s.through++;
    if (!s.path.length || q.answer.through) {
      s.path = q.answer.path;
      s.end = q.end;
    }
  }
}

function measure(l: Lab, rows: Flow[]) {
  for (const d of l.net.devices.values()) if (d instanceof Host) d.stack.clearArp();
  for (const row of rows) row.history.push({ ok: 0, pat: 0, through: 0, path: [] });
  const icmp = rows.filter((r) => r.kind !== "http"),
    web = rows.filter((r) => r.kind === "http");
  for (let i = 0; i < 3 + attempts; i++) batch(l, icmp, false, i >= 3);
  if (web.length) for (let i = 0; i < 3; i++) batch(l, web, true, true);
}

// Physical connectivity after isolation is only an annotation. A path can
// still exist on paper when VLAN forwarding or a learned route disappears.
function annotate(net: Network, rows: Flow[]) {
  const neighbors = new Map<string, Set<string>>();
  function add(a: string, b: string) {
    if (!neighbors.has(a)) neighbors.set(a, new Set());
    neighbors.get(a)!.add(b);
  }
  for (const edge of net.links.values()) {
    if (edge.cable === "console") continue;
    const a = edge.a.device.id,
      b = edge.b.device.id;
    add(a, b);
    add(b, a);
  }
  const reach = new Map<string, Set<string>>();
  for (const row of rows) {
    const to = row.history[0].end;
    if (!to) continue;
    if (!reach.has(to)) {
      const group = new Set([to]);
      for (const v of group) for (const n of neighbors.get(v) ?? []) group.add(n);
      reach.set(to, group);
    }
    row.alternate = reach.get(to)!.has(row.client.host.id);
  }
}

function metric(l: Lab, kind: Kind, rows: Flow[]): FaultMetric {
  const ok = (f: Flow, i: number) =>
    (kind === "pat" ? f.history[i].pat : f.history[i].ok) === (kind === "http" ? 3 : attempts);
  const base = rows.filter((f) => ok(f, 0));
  const losses = base.filter((f) => !ok(f, 1));
  const representative =
    losses.find((r) => r.alternate && r.history[0].through) ||
    losses.find((r) => r.history[0].through) ||
    losses[0] ||
    base.find((r) => r.history[0].through) ||
    base[0];
  const targets = new Set(base.map((f) => f.history[0].end));
  const target = targets.size === 1 && base[0].history[0].end;
  const unique = (xs: Flow[]) => [...new Set(xs.map((x) => l.names.get(x.client.host.id)!))].slice(0, 50);
  const path = representative?.history[0].path ?? [];
  return {
    kind,
    ...(target ? { target: l.names.get(target) } : {}),
    total: base.length,
    down: base.filter((f) => ok(f, 1)).length,
    restored: base.filter((f) => ok(f, 2)).length,
    excluded: rows.length - base.length,
    lost: unique(losses),
    extra: unique(losses.filter((f) => f.alternate)),
    path: path.length <= 20 ? path.map((id) => l.names.get(id)!) : [],
  };
}

function reportMetrics(l: Lab, rows: Flow[]) {
  const out: FaultMetric[] = [];
  for (const kind of ["gateway", "internal", "external", "http", "pat"] as const) {
    const group = rows.filter((f) => f.kind === (kind === "pat" ? "external" : kind));
    if (!group.length) continue;
    const m = metric(l, kind, group);
    if (kind === "pat" && !m.total) continue;
    out.push(m);
  }
  return out;
}

export function designFault(xml: string, req: FaultRequest): FaultReport {
  const out: FaultReport = {
    device: idOk(req?.device) ? req.device : "",
    ...(idOk(req?.peer) ? { peer: req.peer } : {}),
    ...(portOk(req?.port) ? { port: req.port } : {}),
    state: "unsupported",
    reason: "工程或设备不支持本次隔离试验。",
    removed: 0,
    wait: 0,
    metrics: [],
  };
  // The event cap limits actual work. Slow devices may take more wall time,
  // especially with other worker tabs open. Keep below the outer worker limit.
  const deadline = performance.now() + 20000;
  let remaining = 1000000;
  const check = () => requireValid(performance.now() < deadline && remaining > 0, budget);
  try {
    requireValid(
      typeof xml === "string" && xml.length && xml.length <= 18 * 1024 * 1024 && !/<!DOCTYPE|<!ENTITY/i.test(xml),
    );
    requireValid(
      req &&
        Array.isArray(req.ids) &&
        req.ids.length &&
        req.ids.length <= 160 &&
        req.ids.every(idOk) &&
        new Set(req.ids).size === req.ids.length &&
        req.ids.includes(out.device) &&
        (req.peer === undefined || (out.peer && out.peer !== out.device && req.ids.includes(out.peer))) &&
        (req.port === undefined || (out.port && out.peer)),
    );
    const root = parseXml(xml),
      scene = child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK");
    requireValid(
      scene &&
        kids(child(scene, "DEVICES"), "DEVICE").length === req.ids.length &&
        kids(child(scene, "LINKS"), "LINK").length <= 224,
    );
    check();
    const { project, report } = convertPacketTracerXml(xml, "Fault copy", { tryAmbiguousDhcp: false });
    requireValid(!report.skippedLinks.length && !report.skippedDevices.length);
    const { net } = loadProject(project);
    installAsaDhcp(net, scene);
    const names = new Map(req.ids.map((id, i) => ["pt" + i, id]));
    requireValid(net.devices.size === req.ids.length && [...net.devices.keys()].every((id) => names.has(id)));
    const d = net.devices.get("pt" + req.ids.indexOf(req.device));
    const peer = req.peer ? net.devices.get("pt" + req.ids.indexOf(req.peer)) : undefined;
    requireValid(infra(d) && d.powered && (!req.peer || infra(peer)));
    const advance = (ms: number) => {
      const until = net.time + ms;
      for (;;) {
        check();
        const cap = Math.min(1500, remaining);
        const n = net.runUntil(until, cap);
        remaining -= n;
        if (net.stormWarning) throw budget;
        if (n < cap) break;
      }
    };
    advance(settle * 1000);
    const links = affectedLinks(d, peer, req.port, report);
    const l: Lab = { net, advance, names, cut: new Set(links.map((w) => w.id)), serial: 0 };
    const { rows, limited, hasExit } = workload(l, d);
    measure(l, rows);
    requireValid(
      rows.some((r) => r.history[0].ok === (r.kind === "http" ? 3 : attempts)),
      unavailable,
    );
    for (const link of links) net.disconnect(link.id);
    out.removed = links.length;
    advance(settle * 1000);
    out.wait = settle;
    requireValid(
      links.every((w) => !w.a.link && !w.b.link),
      wrongLink,
    );
    annotate(net, rows);
    measure(l, rows);
    for (const w of links) net.connect(w.a, w.b, w.cable, w.id);
    advance(settle * 1000);
    requireValid(
      links.every((w) => w.a.link?.id === w.id && w.b.link?.id === w.id),
      wrongLink,
    );
    measure(l, rows);
    check();
    const metrics = reportMetrics(l, rows);
    const restored = metrics.every((x) => x.restored === x.total);
    const used = rows.some((r) => r.history[0].through && r.history[0].ok === (r.kind === "http" ? 3 : attempts));
    const full =
      used &&
      restored &&
      !limited &&
      !metrics.some((m) => !m.total) &&
      (!hasExit || metrics.some((m) => m.kind === "external"));
    return {
      ...out,
      metrics,
      state: full ? "tested" : "partial",
      reason: !restored
        ? "部分基线业务在复接后仍未恢复，请单独复查。"
        : !used
          ? "未观测到基线请求经过隔离点，尚不能证明备用路径有效。"
          : full
            ? "已复接并复测，仅覆盖有基线应答的样本。"
            : "已复测可用样本，部分业务缺少可比基线或超出抽样范围。",
    };
  } catch (e) {
    return {
      ...out,
      reason:
        e === budget
          ? "试验超出时间或事件预算，未形成完整对照。"
          : e === wrongLink
            ? "未能唯一确认连线或端口已断开。"
            : e === unavailable
              ? "未取得稳定的基线应答，无法推断故障影响。"
              : out.reason,
    };
  }
}
