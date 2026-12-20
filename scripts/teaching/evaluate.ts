// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { decodePacketTracer } from "../../src/interop/pktcodec";
import { convertPacketTracerXml } from "../../src/interop/packettracer";
import { child, kids, parseXml } from "../../src/interop/xml";
import { loadProject } from "../../src/engine/project";
import { Host } from "../../src/engine/devices/host";
import { Switch } from "../../src/engine/devices/switch";
import { Router } from "../../src/engine/devices/router";
import { ImportBoundary } from "../../src/engine/devices/boundary";
import { installAsaDhcp } from "../../src/interop/asaDhcp";
import type { Route } from "../../src/engine/ipstack";
import { observeDhcpRelays, runServices } from "./probes";
import { ospfObservations } from "./ospf";
import { accessStudy } from "./access";

const row = (r: Route) => ({
  code: r.code,
  subtype: r.subtype ?? "",
  destination: r.network + "/" + r.prefix,
  via: r.nextHop ?? "",
  out: r.iface ?? "",
  metric: r.metric,
  ad: r.ad,
});
const ordered = (rows: Route[]) =>
  rows
    .filter((r) => r.code !== "L")
    .map(row)
    .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
/** Private comparison record. Contains lab addresses. Never pass this to a model; use the supervised CLI. */
export async function simulate(input: Buffer, assume: boolean | "restore" = false, coldArp = false) {
  if (!input.length || input.length > 8388608) throw Error("input");
  const xml = await decodePacketTracer(new Uint8Array(input));
  const { createHash } = await import("node:crypto");
  return { ...simulateXml(xml, assume, coldArp), sha256: createHash("sha256").update(input).digest("hex") };
}

/** Only for a dedicated offline worker. The host must validate and de-identify the result before use. */
export function simulateXml(xml: string, assume: boolean | "restore" = false, coldArp = false,
  withoutPat?: { device: string; deadline: number }) {
  if (xml.length > 40 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml)) throw Error("format");
  const root = parseXml(xml);
  const scene = child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK");
  const devices = kids(child(scene, "DEVICES"), "DEVICE").length,
    links = kids(child(scene, "LINKS"), "LINK").length;
  if (!devices || devices > 512 || links > 512) throw Error("size");
  const { project, report } = convertPacketTracerXml(xml, "Teaching copy", { tryAmbiguousDhcp: assume });
  // Snapshot before starting any DHCP, NAT, fault or service traffic. A failed
  // optional scenario must never invalidate the ordinary saved observations.
  // A startup-only map may refer to an entirely different, earlier design.
  const inspect = {radius: false, vpn: false};
  if (!assume && !coldArp && !withoutPat) {
    for (const d of kids(child(scene, "DEVICES"), "DEVICE")) {
      for (const line of kids(child(child(d, "ENGINE"), "RUNNINGCONFIG"), "LINE")) {
        if (/^\s*aaa\s+authentication\s+login\s+\S+\s+.*\bgroup\s+radius\b/i.test(line.text)) inspect.radius = true;
        if (/^\s*crypto\s+(?:dynamic-)?map\s+/i.test(line.text)) inspect.vpn = true;
      }
    }
  }
  const clean = inspect.radius || inspect.vpn ? structuredClone(project) : undefined;
  const { net } = loadProject(project);
  // Attach the restricted relay data path before the first DHCP event.
  const asaDhcp = installAsaDhcp(net, scene);
  const relays = observeDhcpRelays(net);
  const all = [...net.devices.values()];
  // A fresh load has no sessions. Change only one overload rule in this
  // private copy. Keep interface roles and the ACL for the same path test.
  if (withoutPat) {
    const candidates = all.filter((d): d is Router => d instanceof Router &&
      !!(d.cfg.nat.rules.length || d.cfg.nat.statics.length));
    const r = candidates[0];
    if (assume || coldArp || candidates.length !== 1 || r.id !== withoutPat.device ||
        r.cfg.nat.rules.length !== 1 || !r.cfg.nat.rules[0].overload ||
        r.cfg.nat.statics.length || r.natTable.length ||
        Object.values(r.cfg.interfaces).filter(i => i.nat === "outside").length !== 1)
      throw Error("ambiguous PAT");
    r.cfg.nat.rules = [];
  }
  const clients = all.filter((d): d is Host => d instanceof Host && d.ipConfig.mode === "dhcp");
  const l3 = all.filter((d): d is Router | Switch => d instanceof Router || (d instanceof Switch && d.layer3));
  // Optional sensitivity experiment: discard (instead of buffering) packets while
  // a multilayer switch resolves a next hop. Never change the ordinary saved run.
  if (coldArp) for (const d of l3) if (d instanceof Switch) d.stack.dropOnArpMiss = true;
  const read = () =>
    l3.map((d) => ({
      device: d.id,
      forwarding: d.stack.forwarding,
      powered: d.powered,
      routes: d.stack.forwarding ? ordered(d.stack.routingTable()) : [],
    }));
  let events = 0,
    previous = "";
  const times = [];
  const limit = 250000;
  for (const t of [45000, 120000, 180000, 240000]) {
    if (withoutPat) {
      while (net.time < t && events < limit) {
        if (Date.now() >= withoutPat.deadline) throw Error("PAT budget");
        events += net.runUntil(Math.min(t, net.time + 10000), Math.min(limit - events, 2000));
      }
    } else events += net.runUntil(t, limit - events);
    const snap = read(),
      signature = JSON.stringify(snap);
    times.push({
      ms: Math.floor(net.time),
      unchanged: signature === previous,
      routes: snap.reduce((n, v) => n + v.routes.length, 0),
      // Sampling a client is cheap and non-invasive. Only the later service
      // check also verifies the binding held by the corresponding server.
      clientLeases: clients.filter((d) => d.dhcp.state === "bound" && d.dhcp.lease && d.dhcp.lease.ip === d.active.ip).length,
    });
    previous = signature;
    if (events >= limit) break;
  }
  const truncated = events >= limit || net.time < 240000;
  const routes = read(),
    stable = !truncated && times.slice(-2).every((s) => s.unchanged);
  const candidates = l3.map((d) => ({ device: d.id, routes: ordered(d.routing.ospfCandidates ?? []) }));
  const ports = report.physicalPorts ?? {};
  const ospf = ospfObservations(l3, ports);
  const hsrp = l3.flatMap((d) => d.standby.rows().map((x) => ({
    device: d.id, ...x, sourcePort: ports[d.id]?.[x.name],
    tracking: x.tracking.map(t => ({ ...t, sourcePort: ports[d.id]?.[t.iface] })),
  })));
  const standbyIssues = l3.flatMap((d) => d.standby.diagnostics().map((x) => ({
    device: d.id, ...x, sourcePort: ports[d.id]?.[x.name],
  })));
  const channels = all.flatMap((d) =>
    d instanceof Switch
      ? d.etherChannels().map((c) => ({
          device: d.id,
          group: c.group,
          routed: c.routed,
          protocol: c.protocol,
          up: c.port.isUp,
          stp: c.port.stpState,
          issues: c.port.diagnostics(),
          members: c.members.map((m) => ({
            port: m.port.name, sourcePort: ports[d.id]?.[m.port.name], state: m.state,
            reason: m.reason, mode: d.portCfg(m.port).channelMode,
            peer: m.port.peer?.device.id, peerPort: m.port.peer?.name,
            peerSourcePort: m.port.peer && ports[m.port.peer.device.id]?.[m.port.peer.name],
          })),
        }))
      : [],
  );
  const inferred = new Map(report.dhcpCandidates.flatMap(({ device, evidence }) => evidence ? [[device, evidence] as const] : []));
  if (truncated) relays.stop();
  const services = truncated ? null : runServices(net, inferred, relays, withoutPat?.deadline);
  const bindings = all.flatMap((d) =>
    (d instanceof Switch || d instanceof Host || d instanceof Router || d instanceof ImportBoundary) && d.dhcpServer?.enabled
      ? [...d.dhcpServer.bindings.values()].filter((b) => b.expires > net.time).map((b) => ({ server: d.id, ip: b.ip }))
      : [],
  );
  const boundary = all.filter((d) => d instanceof ImportBoundary).map((d) => ({ device: d.id, kind: d.kind }));
  const physicalLinks = [...net.links.values()].filter((l) => l.cable !== "wireless");
  const missing = Array.from({ length: devices }, (_, i) => "pt" + i).filter((k) => !net.devices.has(k));
  const clientFlags = report.dhcpCandidates.map((d) => d.device);
  const topics = {
    hsrp: /^standby /i, channels: /^(?:channel-group|channel-protocol|lacp|pagp) /i, dhcp: /^ip dhcp /i, nat: /^ip nat /i,
    ospf: /^(?:(?:ip |router )?ospf |(?:network .* area |maximum-paths |auto-cost |default-information originate))/i,
  };
  // Only bounded counts leave the simulation. Do not copy rejected CLI or its arguments.
  const coverage = { cefOff: report.dormant?.cefOff ?? 0, pvstIdle: report.dormant?.pvstIdle ?? 0,
    identity: 0, vpn: 0, telephony: 0, platform: 0, ospfv3: 0, qos: 0, other: 0 };
  const phones = new Set(report.unsupportedCommands.filter(c => /^(?:telephony-service|ephone(?:-dn)? )/i.test(c.command)).map(c => c.device));
  for (const {device,command} of report.unsupportedCommands) {
    if (/^(?:username|aaa|radius-server)\s/i.test(command)) coverage.identity++;
    else if (/^(?:crypto |encr |authentication |group |key |pool |netmask |set |reverse-route\b|match address |ip local pool )/i.test(command)) coverage.vpn++;
    else if (phones.has(device) && /^(?:telephony-service|max-ephones |max-dn |ip source-address |auto assign |ephone(?:-dn)? |number |device-security-mode |type |button |mac-address )/i.test(command)) coverage.telephony++;
    else if (/^(?:license udi |no profinet\b)/i.test(command)) coverage.platform++;
    else if (/^ipv6 ospf /i.test(command)) coverage.ospfv3++;
    else if (/^(?:mls qos|class-map |match access-group |policy-map |class )/i.test(command)) coverage.qos++;
    else coverage.other++;
  }
  const rejected = Object.fromEntries(
    Object.entries(topics).map(([name, re]) => [name, report.unsupportedCommands.filter((c) => re.test(c.command)).length]),
  );
  return {
    schema: "opl-teaching/1",
    profile: withoutPat ? "without-pat" : assume === "restore" ? "restore" : assume ? "hypothesis" : coldArp ? "cold-arp" : "saved",
    officialRuntime: false,
    gradeAllowed: false,
    source: {
      version: /^\d{1,2}(?:\.\d{1,5}){1,3}$/.test(report.sourceVersion) ? report.sourceVersion : "unknown",
      devices,
      links,
    },
    imported: {
      devices: net.devices.size,
      links: physicalLinks.length,
      active: physicalLinks.filter((l) => l.isUp).length,
      wireless: report.wireless,
      asaDhcp,
      missing,
      infrastructureOnly: report.notes.filter(n => n.includes(": infrastructure only,")).length,
      boundary,
      clientFlags,
      inferredDhcp: [...inferred.keys()],
      rejected,
      unsupported: report.unsupportedCommands.length,
      coverage,
      modelMdix: report.notes.filter((n) => n.includes("Auto-MDIX")).length,
    },
    clock: { times, stable, truncated, events, serviceEndMs: Math.floor(net.time) },
    routes,
    candidates,
    ospf,
    hsrp,
    standbyIssues,
    access: clean ? accessStudy(xml, clean, report.physicalPorts, stable, inspect) : undefined,
    channels,
    services,
    bindings,
  };
}

// Consistent labels allow a teacher to compare multiple devices without sending IPs, names or credentials to a model.
export function redact(obs: Awaited<ReturnType<typeof simulate>>) {
  const ips = new Map<string, string>();
  const label = (ip: string) => {
    if (!ips.has(ip)) ips.set(ip, "A" + (ips.size + 1));
    return ips.get(ip)!;
  };
  return JSON.parse(
    JSON.stringify(obs, (_k, v) => (typeof v === "string" ? v.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, label) : v)),
  );
}
