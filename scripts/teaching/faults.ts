// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// Independent, disposable wired LAN experiments. Never operate on the saved-run network.
import { broadcastOf, isValidIp, isValidMask, networkOf, sameSubnet } from "../../src/engine/addr";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import type { Device, Network, Port } from "../../src/engine/network";
import { loadProject } from "../../src/engine/project";
import { installAsaDhcp } from "../../src/interop/asaDhcp";
import { convertPacketTracerXml } from "../../src/interop/packettracer";
import { child, kids, parseXml } from "../../src/interop/xml";

type Scope = "none" | "sampled" | "limited" | "baseline" | "unsupported";
type Zone = { key: string; sw: Switch; hosts: Host[]; vlan: number; uplinks: Port[] };
type Advance = (ms: number) => void;
type Trial = NonNullable<ReturnType<typeof experiment>>;
type Summary = { faults: Trial[]; faultScope: Scope };
const budget = new Error("fault budget");
const ident = 38129;

function infrastructure(d?: Device): d is Switch | Router {
  return d instanceof Switch || d instanceof Router;
}
function interconnect(p: Port) {
  return p.isUp && p.media !== "wireless" && p.media !== "console" && p.peer?.device !== p.device &&
    infrastructure(p.peer?.device);
}
function usable(h: Host) {
  const { ip, mask, gateway } = h.active;
  return h.powered && h.nic.isUp && h.nic.media !== "wireless" && !h.ipConflict &&
    (h.ipConfig.mode !== "dhcp" || (h.dhcp.state === "bound" && h.dhcp.lease?.ip === ip)) &&
    isValidIp(ip) && isValidMask(mask) && mask !== "0.0.0.0" && isValidIp(gateway) &&
    ip !== gateway && sameSubnet(ip, gateway, mask) &&
    ![networkOf(ip, mask), broadcastOf(ip, mask)].some(a => a === ip || a === gateway);
}

// A single-homed access switch can reach its gateway over a bundle farther
// upstream. Search only forwarding L2 ports. The ICMP trace must then confirm
// the chosen bundle actually carried all requests before cutting a member.
function transitBundle(start: Switch, vlan: number, target: string) {
  type Hop = { sw: Switch; uplinks: Port[] };
  const seen = new Set<Switch>([start]);
  const pending: { sw: Switch; bundle?: Hop }[] = [{ sw: start }];
  for (const { sw, bundle } of pending) {
    if (sw.id === target) return bundle;
    for (const p of sw.ports) {
      const peer = p.peer?.device;
      if (!(peer instanceof Switch) || seen.has(peer) || !interconnect(p)) continue;
      const po = sw.channels.get(sw.portCfg(p).channelGroup ?? -1);
      const other = peer.channels.get(peer.portCfg(p.peer!).channelGroup ?? -1);
      if ((po && !po.active.includes(p)) || (other && !other.active.includes(p.peer!)) ||
        sw.stpStateFor(po ?? p, vlan) !== "forwarding" || peer.stpStateFor(other ?? p.peer!, vlan) !== "forwarding" ||
        !sw.portVlans(po ?? p).includes(vlan) || !peer.portVlans(other ?? p.peer!).includes(vlan)) continue;
      const found = po && po.active.length >= 2 ? { sw, uplinks: po.active.slice() } : bundle;
      seen.add(peer);
      pending.push({ sw: peer, bundle: found });
    }
  }
}

// A physical second path is only a candidate. In particular, do not assume it
// carries this VLAN. Exclude downstream switches with no other way out.
function zones(net: Network) {
  const grouped = new Map<string, Zone>();
  const channels = [...net.devices.values()].some(d => d instanceof Switch && [...d.channels.values()].some(c => c.active.length >= 2));
  for (const h of net.devices.values()) {
    if (!(h instanceof Host) || !["server", "pc", "laptop", "printer"].includes(h.kind) || !usable(h)) continue;
    const access = h.nic.peer;
    const sw = access?.device;
    if (!access || !(sw instanceof Switch) || sw.opMode(access) !== "access") continue;
    const vlan = sw.portCfg(access).accessVlan;
    const key = [sw.id, vlan, h.active.gateway, h.active.mask].join("|");
    if (!grouped.has(key)) {
      const uplinks = sw.ports.filter(p => {
        if (!interconnect(p) || sw.opMode(p) === "routed") return false;
        const peer = p.peer!.device;
        return peer instanceof Router || (peer instanceof Switch &&
          (peer.layer3 || peer.ports.some(q => q !== p.peer && interconnect(q))));
      });
      grouped.set(key, { key, sw, hosts: [], vlan, uplinks });
    }
    grouped.get(key)!.hosts.push(h);
  }
  const ordered: Zone[] = [];
  for (const z of grouped.values()) {
    if (new Set(z.hosts.map(h => h.active.ip)).size !== z.hosts.length) continue;
    if (z.uplinks.length >= 2) ordered.push(z);
    else if (channels && z.uplinks.length) {
      const gateway = owner(net, z.hosts[0].active.gateway);
      const hop = gateway && transitBundle(z.sw, z.vlan, gateway.device);
      if (hop) ordered.push({ ...z, ...hop });
    }
  }
  const score = (z: Zone) => (z.hosts.some(h => h.kind === "server") ? 100 : 0) +
    (z.uplinks.some(p => z.sw.portCfg(p).channelGroup) ? 20 : 0) +
    (z.uplinks.some(p => {
      const d = p.peer?.device;
      return infrastructure(d) && d.standby.rows().some(r => r.vip === z.hosts[0].active.gateway);
    }) ? 20 : 0) + Math.min(5, z.hosts.length);
  for (const z of ordered) z.hosts.sort((a, b) => Number(b.kind === "server") - Number(a.kind === "server"));
  return ordered.sort((a, b) => score(b) - score(a));
}

function owner(net: Network, gateway: string) {
  const l3 = [...net.devices.values()].filter(infrastructure).filter(d => d instanceof Router || d.layer3);
  const direct = l3.filter(d => d.stack.activeIfs().some(i => i.ip === gateway));
  const rows = () => l3.flatMap(d => d.standby.rows().filter(r => r.vip === gateway).map(r => ({ ...r, device: d.id })));
  const standby = rows();
  if (!standby.length && direct.length === 1) return { device: direct[0].id };
  if (direct.length || !standby.length) return;
  const group = standby[0].group;
  const active = () => {
    const matches = rows().filter(r => r.role === "Active");
    return matches.length === 1 && matches[0].group === group ? matches[0].device : "";
  };
  const device = active();
  if (!device || !standby.every(r => r.group === group && r.version === standby[0].version)) return;
  return { device, active, group, peers: standby.filter(r => r.role === "Standby" && r.peers).map(r => r.device) };
}

function experiment(net: Network, z: Zone, advance: Advance, physical: (p: Port) => string) {
  const { sw, uplinks, vlan } = z;
  const hosts = z.hosts.slice(0, 5);
  const { gateway, mask } = hosts[0].active;
  const addresses = hosts.map(h => h.active.ip);
  const gw = owner(net, gateway);
  if (!gw || gw.device === sw.id) return;
  const stable = () => hosts.every((h, i) => usable(h) && h.active.ip === addresses[i] &&
    h.active.mask === mask && h.active.gateway === gateway);
  let seq = 0;
  function probe(h: Host, target: string, attempts = 4) {
    let replies = 0;
    for (let k = 0; k < attempts; k++) {
      h.stack.sendEcho(target, { ident, seq: ++seq, timeout: 1500, ttl: 20 }, r => {
        if (r.kind === "reply" && r.from === target) replies++;
      });
      advance(1550);
    }
    return replies;
  }
  const replies: number[] = [], control: number[] = [];
  function sample() {
    // Measure reachability after convergence, with identical fresh ARP
    // resolution at each stage. Keep static entries and all network-device
    // caches intact. This is not a measure of transient failover loss.
    for (const h of hosts) h.stack.clearArp();
    replies.push(hosts.reduce((n, h) => n + probe(h, gateway), 0));
    if (hosts.length > 1) control.push(probe(hosts[1], addresses[0]));
    return stable();
  }
  // Identify an actual forwarding port from *delivered*
  // ICMP requests for this gateway. A nearby cable need not be the uplink.
  const traffic = new Map<string, number>();
  const off = net.on(e => {
    if (e.type !== "delivered" || e.tx.status !== "delivered" || e.tx.from !== sw.id) return;
    const ip = e.tx.frame.payload;
    if (ip.kind === "ipv4" && ip.dst === gateway && ip.payload.kind === "icmp" &&
      ip.payload.type === "echo-request" && ip.payload.ident === ident) {
      traffic.set(e.tx.linkId, (traffic.get(e.tx.linkId) ?? 0) + 1);
    }
  });
  const baseline = sample();
  off();
  if (!baseline || replies[0] !== hosts.length * 4 || (control.length && control[0] !== 4) ||
    (gw.active && gw.active() !== gw.device)) return;
  const count = (p: Port) => traffic.get(p.link!.id) ?? 0;
  const main = uplinks.filter(p => count(p)).sort((a, b) => count(b) - count(a))[0];
  if (!main) return;
  const bundle = sw.channels.get(sw.portCfg(main).channelGroup ?? -1);
  const channel = bundle?.active.includes(main) && bundle.active.length >= 2 ? bundle : undefined;
  // Ignore flooded or ambiguously learned unicast. One bundle may hash
  // different hosts onto different physical members.
  if (traffic.size > 1 && (!channel || [...traffic.keys()].some(id => !channel.active.some(p => p.link?.id === id)))) return;
  if ([...traffic.values()].reduce((n, x) => n + x, 0) !== replies[0]) return;
  // Disconnecting one access link rarely stops an SVI on a multiport
  // gateway. Only exercise power loss with an observed Active and Standby.
  const virtual = !channel && gw.peers?.length && main.peer!.device.id === gw.device ? gw : undefined;
  const incumbent = virtual && net.devices.get(virtual.device);
  const alternatives = uplinks.filter(p => p !== main);
  const spare = channel ? alternatives.find(p => channel.active.includes(p) && p.peer!.device === main.peer!.device)
    : alternatives.find(p => gw.peers?.includes(p.peer!.device.id)) ?? alternatives[0];
  if (!spare) return;
  const cable = main.link!;
  const ports = {
    device: sw.id, port: physical(main), peer: main.peer!.device.id, remote: physical(main.peer!),
    alternate: spare.peer!.device.id, altPort: physical(spare), altRemote: physical(spare.peer!),
  };
  const joined: number[] = [], active: string[] = [];
  const snapshot = () => {
    if (channel) joined.push(channel.active.length);
    if (virtual?.active) active.push(virtual.active());
  };
  snapshot();
  if (incumbent) incumbent.setPower(false);
  else net.disconnect(cable.id);
  advance(90000);
  if (!sample()) return;
  snapshot();
  if (incumbent) incumbent.setPower(true);
  else net.connect(cable.a, cable.b, cable.cable, cable.id);
  advance(90000);
  if (!sample()) return;
  snapshot();
  return {
    ...ports, kind: channel ? "channel" : virtual ? "hsrp" : "uplink",
    action: incumbent ? "power" : "link",
    sources: hosts.map(h => h.id), gateway: gw.device, vlan, replies,
    ...(control.length ? { control } : {}),
    ...(channel ? { group: channel.group, joined } : {}),
    ...(virtual ? { group: virtual.group, active } : {}),
  };
}

export function faultExperiments(xml: string): Summary {
  const faults: Trial[] = [];
  const done = (faultScope: Scope): Summary => ({ faults, faultScope });
  const end = performance.now() + 4000;
  let remaining = 320000;
  const check = () => { if (performance.now() >= end || remaining <= 0) throw budget; };
  try {
    if (!xml || /<!DOCTYPE|<!ENTITY/i.test(xml)) return done("unsupported");
    if (xml.length > 18 * 1024 * 1024) return done("limited");
    const root = parseXml(xml);
    const scene = child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK");
    if (!scene) return done("unsupported");
    if (kids(child(scene, "DEVICES"), "DEVICE").length > 160 ||
      kids(child(scene, "LINKS"), "LINK").length > 224) return done("limited");
    check();
    const { project, report } = convertPacketTracerXml(xml, "Fault copy", { tryAmbiguousDhcp: false });
    const physical = (p: Port) => report.physicalPorts?.[p.device.id]?.[p.name] || p.name;
    let keys: string[] = [], limited = false;
    // One independent configuration clone per trial. A failed baseline,
    // spanning-tree changes or sticky HSRP elections never carry over.
    for (let i = 0; i < 3; i++) {
      check();
      const { net } = loadProject(structuredClone(project));
      installAsaDhcp(net, scene);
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
      advance(240000);
      const candidates = zones(net);
      if (!i) {
        // Sample distinct switches first, at most once per aggregation
        // group. Multiple VLANs may share the same upstream bundle.
        const seen = new Set<string>();
        for (const z of candidates) {
          const groups = new Set(z.uplinks.map(p => z.sw.portCfg(p).channelGroup));
          const group = groups.size === 1 ? z.sw.portCfg(z.uplinks[0]).channelGroup : undefined;
          const signature = group ? z.sw.id + "/" + group : z.key;
          if (!seen.has(signature)) keys.push(z.key);
          seen.add(signature);
        }
        if (!keys.length) return done("none");
        limited = keys.length > 3 || keys.length < candidates.length || candidates.some(z => z.hosts.length > 5);
      }
      const zone = candidates.find(z => z.key === keys[i]);
      const trial = zone && experiment(net, zone, advance, physical);
      if (trial) faults.push(trial);
      if (i + 1 >= keys.length) break;
    }
    return done(!faults.length ? "baseline" : limited || faults.length < keys.length ? "limited" : "sampled");
  } catch (e) {
    return done(e === budget || faults.length ? "limited" : "unsupported");
  }
}
