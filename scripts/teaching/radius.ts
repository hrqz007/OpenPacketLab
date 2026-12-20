// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// All datagrams are in-memory OPL frames. Test policy outcomes with anonymous
// markers. Do not perform logins, read credentials or persist addresses.
import { isValidIp } from "../../src/engine/addr";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import { ImportBoundary } from "../../src/engine/devices/boundary";
import type { Network } from "../../src/engine/network";
import { installAsaRadius } from "../../src/interop/asaDhcp";
import { child, kids, parseXml, textAt, type XNode } from "../../src/interop/xml";

export interface RadiusRow {
  device: string;
  list: number;
  entry: "vpn" | "line" | "both" | "unused";
  fallback: boolean;
  local: boolean;
  server?: string;
  boundary?: string;
  path: "roundtrip" | "oneway" | "unreached" | "unknown" | "limited";
  service: "ready" | "off" | "port" | "client" | "unknown";
  users: boolean;
  accept: "permit" | "untested";
  reject: "deny" | "untested";
  timeout: "local" | "empty" | "deny" | "untested";
  overflow?: true;
}

type Target = { ip: string; port: number };
type Candidate = { row: RadiusRow; target?: Target; source?: string };
const MAX = 12, MAX_LIST = 2048;

function entries(engine: XNode, device: string): Candidate[] {
  const lists: { name: string; methods: string }[] = [];
  const clients = new Map<string, string>();
  const applied = new Set<string>(), logins = new Set<string>();
  const addresses = new Map<string, string>();
  const targets: Target[] = [];
  let enabled = false, local = false, unknown = false, inLine = false;
  let iface = "", sourceIf = "", binding = "";
  function endSection() {
    if (inLine) logins.add(binding || "default");
    inLine = false;
    binding = iface = "";
  }
  for (const n of kids(child(engine, "RUNNINGCONFIG"), "LINE")) {
    if (/^\s*username\s+\S+/i.test(n.text)) { local = true; continue; }
    // Only the client address and explicit port are relevant here.
    if (/^\s*radius-server\s+host\b/i.test(n.text)) {
      const m = /^\s*radius-server\s+host\s+(\S+)\s+auth-port\s+(\d{1,5})(?:\s|$)/i.exec(n.text);
      if (m && isValidIp(m[1]) && +m[2] > 0 && +m[2] <= 65535 && !/^(?:0|127|22[4-9]|23\d|24\d|25\d)\./.test(m[1]))
        targets.push({ ip: m[1], port: +m[2] });
      else unknown = true;
      continue;
    }
    if (!/^\s*(?:aaa|no|ip|radius|line|login|interface|crypto\s+map|!|end|exit)(?:\s|$)/i.test(n.text)) continue;
    const v = n.text.trim().replace(/\s+/g, " ");
    let m;
    if (v === "!" || /^(?:exit|end|interface |line )/i.test(v)) endSection();
    if (/^aaa new-model$/i.test(v)) enabled = true;
    else if (/^(?:no (?:username|aaa|radius-server|crypto map)|radius server |aaa group server radius|ip radius source-interface .+ )/i.test(v)) unknown = true;
    else if ((m = /^aaa authentication login (\S+) (.+)$/i.exec(v))) {
      if (lists.length < MAX_LIST) lists.push({ name: m[1], methods: m[2] });
      else unknown = true;
    }
    else if ((m = /^ip radius source-interface (\S+)$/i.exec(v))) sourceIf = m[1];
    else if ((m = /^interface (\S+)$/i.exec(v))) iface = m[1];
    else if (iface && (m = /^ip address ([\d.]+) [\d.]+$/i.exec(v))) addresses.set(iface, m[1]);
    else if (/^line /i.test(v)) inLine = true;
    else if (inLine && (m = /^login authentication (\S+)$/i.exec(v))) binding = m[1];
    else if (inLine && /^login local$/i.test(v)) inLine = false;
    else if ((m = /^crypto map (\S+) client authentication list (\S+)$/i.exec(v))) clients.set(m[1], m[2]);
    else if (iface && (m = /^crypto map (\S+)$/i.exec(v))) applied.add(m[1]);
  }
  endSection();
  const vpn = new Set([...applied].map(name => clients.get(name)));
  const counts = new Map<string, number>();
  for (const l of lists) counts.set(l.name, (counts.get(l.name) ?? 0) + 1);
  const result: Candidate[] = [];
  const source = addresses.get(sourceIf);
  for (const [i, l] of lists.entries()) {
    if (!/\bgroup radius\b/i.test(l.methods)) continue;
    const fallback = /\blocal(?:-case)?$/i.test(l.methods);
    const line = logins.has(l.name), client = vpn.has(l.name);
    const row: RadiusRow = {
      device, list: i + 1, fallback, local, users: false,
      entry: line ? client ? "both" : "line" : client ? "vpn" : "unused",
      path: "unknown", service: "unknown", accept: "untested", reject: "untested", timeout: "untested",
    };
    const supported = enabled && row.entry !== "unused" && !unknown && counts.get(l.name) === 1 &&
      (!sourceIf || !!source) && targets.length === 1 && /^group radius(?: local(?:-case)?)?$/i.test(l.methods);
    result.push({ row, target: supported ? targets[0] : undefined, source });
    if (result.length > MAX) break;
  }
  return result;
}

type Budget = { events: number; end: number };
const exhausted = (b: Budget) => b.events <= 0 || Date.now() >= b.end;

function probe(
  net: Network, nodes: XNode[], { row, target, source }: Candidate,
  markers: Set<string>, modeled: Set<string>, budget: Budget, seq: number,
) {
  const client = net.devices.get(row.device);
  if (!target || !(client instanceof Router || client instanceof Switch) || !client.powered) return;
  const stack = client.stack;
  const { ip, port } = target;
  if (source && !client.stack.activeIfs().some(i => i.ip === source)) return;
  const matches = [...net.devices.values()].filter(
    d => (d instanceof Router || d instanceof Switch || d instanceof Host) && d.stack.isLocalIp(ip),
  );
  const server = matches[0];
  if (matches.length !== 1 || !(server instanceof Host) || server.kind !== "server" || !/^pt\d+$/.test(server.id)) return;
  row.server = server.id;
  const acs = child(child(nodes[+server.id.slice(2)], "ENGINE"), "ACS_SERVER");
  if (!acs) return;
  const enabled = textAt(acs, "ENABLED");
  const portText = textAt(acs, "RADIUS_SETTINGS/AUTH_PORT");
  const registry = child(acs, "ACS_CLIENTS");
  row.users = kids(child(acs, "USERS"), "USER").length > 0;
  if (!server.powered || /^(?:0|false)$/i.test(enabled)) row.service = "off";
  else if (!/^(?:1|true)$/i.test(enabled) || !/^\d+$/.test(portText) || !registry) return;
  else if (+portText !== port) row.service = "port";
  const clients = kids(registry, "CLIENT");
  const registered = new Set(clients.filter(c => /^radius$/i.test(textAt(c, "SERVER_TYPE")))
    .map(c => textAt(c, "HOST_IP")).filter(isValidIp));
  const complete = clients.every(c => !!textAt(c, "SERVER_TYPE") && isValidIp(textAt(c, "HOST_IP")));
  const srcPort = 50160 + seq;
  if (client.stack.udp.has(srcPort) || server.stack.udp.has(port)) return;
  const hop = client.stack.lookup(ip);
  let limited = false, reached = false, returned = false;
  let received = false, replied = false;
  let ask = "", answer = "";
  const off = net.on(event => {
    if (event.type !== "delivered" || event.tx.status !== "delivered") return;
    const frame = event.tx.frame.payload;
    const related = frame.kind === "arp" ? event.tx.from === row.device && frame.targetIp === hop?.nextHop :
      frame.kind === "ipv4" && frame.payload.kind === "udp" && frame.payload.data.kind === "raw" && markers.has(frame.payload.data.text);
    if (!related) return;
    const d = net.devices.get(event.tx.to);
    if (d instanceof ImportBoundary && d.kind === "firewall" && /^pt\d+$/.test(d.id)) {
      row.boundary ??= d.id;
      if (!modeled.has(d.id)) limited = true;
    }
  });
  // Registration is checked against the source observed by the simulated
  // server, including NAT and an explicit source interface where applicable.
  server.stack.udp.set(port, (pkt, udp) => {
    if (pkt.dst !== ip || udp.data.kind !== "raw" || udp.data.text !== ask) return;
    received = reached = true;
    if (row.service === "off" || row.service === "port") return;
    const service = registered.has(pkt.src) ? "ready" : complete ? "client" : "unknown";
    if (row.service !== "unknown" && row.service !== service) limited = true;
    row.service = service;
    if (row.service !== "ready" || !answer) return;
    server.stack.sendUdp(pkt.src, port, udp.srcPort, { kind: "raw", text: answer });
  });
  client.stack.udp.set(srcPort, (pkt, udp) => {
    if (answer && received && pkt.src === ip && udp.srcPort === port && udp.data.kind === "raw" && udp.data.text === answer)
      replied = returned = true;
  });
  // No passwords or actual RADIUS packets. Policy events are supplied by
  // the fixture at the server and must traverse both simulated data paths.
  function trial(action: "accept" | "reject" | "silence") {
    received = replied = false;
    markers.clear();
    ask = "AAA-test-" + seq + "-" + action;
    answer = action === "silence" ? "" : ask + "-reply";
    markers.add(ask);
    if (answer) markers.add(answer);
    // Retry cold ARP resolution, but never inject routes, warm ARP entries or alter ACLs.
    for (let i = 0; i < 4 && !exhausted(budget); i++) {
      stack.sendUdp(ip, srcPort, port, { kind: "raw", text: ask }, { src: source });
      const stop = net.time + 700;
      while (!replied && net.time < stop && !exhausted(budget)) {
        budget.events -= net.runUntil(Math.min(stop, net.time + 80), Math.min(800, budget.events));
      }
      if (replied || (received && (!answer || row.service !== "ready"))) break;
    }
    return replied;
  }
  try {
    if (row.users && trial("accept")) row.accept = "permit";
    if (trial("reject")) row.reject = "deny";
    // No local fall-through on an explicit rejection. In a separate trial,
    // withhold the server's reply and observe the next configured method.
    trial("silence");
    if (limited || exhausted(budget)) {
      row.path = "limited";
      row.accept = row.reject = "untested";
      return;
    }
    row.path = returned ? "roundtrip" : reached ? "oneway" : "unreached";
    row.timeout = row.fallback ? row.local ? "local" : "empty" : "deny";
  } finally {
    markers.clear();
    off();
    client.stack.udp.delete(srcPort);
    server.stack.udp.delete(port);
  }
}

/** Run after convergence on an isolated, disposable OPL network. */
export function radiusStudy(xml: string, net: Network): RadiusRow[] {
  if (xml.length > 40 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml) || !/aaa\s+authentication\s+login\b/i.test(xml)) return [];
  const root = parseXml(xml);
  const scene = child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK");
  const nodes = kids(child(scene, "DEVICES"), "DEVICE");
  if (!scene || nodes.length > 512) return [];
  const candidates: Candidate[] = [];
  for (const [i, n] of nodes.entries()) {
    const engine = child(n, "ENGINE");
    const d = net.devices.get("pt" + i);
    if (engine && (d instanceof Router || d instanceof Switch)) candidates.push(...entries(engine, d.id));
    if (candidates.length > MAX) break;
  }
  if (!candidates.length) return [];
  const markers = new Set<string>();
  const modeled = installAsaRadius(net, scene, markers);
  const budget = { events: 65000, end: Date.now() + 2000 };
  const rows: RadiusRow[] = [];
  for (const c of candidates.slice(0, MAX)) {
    probe(net, nodes, c, markers, modeled, budget, rows.length);
    rows.push(c.row);
  }
  if (candidates.length > MAX) rows[MAX - 1].overflow = true;
  return rows;
}
