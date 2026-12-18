// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { broadcastOf, inNetwork, isMulticast, isValidIp, isValidMask, networkOf } from "../engine/addr";
import { ImportBoundary } from "../engine/devices/boundary";
import { IpStack, type L3If, type StaticRoute } from "../engine/ipstack";
import type { Network, Port } from "../engine/network";
import type { EthernetFrame } from "../engine/packets";
import { child, kids, textAt, type XNode } from "./xml";

/** A limited forwarding observation, not a claim that an entire ASA is simulated. */
export type AsaDhcpObservation = {
  device: string;
  status: "modeled" | "unsupported";
  reason: "relay-only" | "configuration" | "interfaces" | "acl" | "route";
  forwarded: number;
  denied: number;
};

type Endpoint = { ip: string; mask: string };
type Zone = { port: Port; address: Endpoint; name: string; security: number };
type Rule = { permit: boolean; source: Endpoint; destination: Endpoint };

// ASA uses subnet masks, not IOS wildcard masks. Only traffic between DHCP
// relay and server (UDP 67 to 67) will ever reach this policy.
function endpoint(words: string[]): Endpoint | undefined {
  const ip = words.shift();
  if (ip === "any" || ip === "any4") return { ip: "0.0.0.0", mask: "0.0.0.0" };
  const address = ip === "host" ? words.shift() : ip;
  const mask = ip === "host" ? "255.255.255.255" : words.shift();
  if (!address || !mask || !isValidIp(address) || !isValidMask(mask)) return;
  return { ip: address, mask };
}

function usable(ip: string, subnet: Endpoint) {
  return isValidIp(ip) && !isMulticast(ip) && !/^(0|127)\./.test(ip)
    && inNetwork(ip, subnet.ip, subnet.mask)
    && ip !== networkOf(subnet.ip, subnet.mask) && ip !== broadcastOf(subnet.ip, subnet.mask);
}

function addRule(acls: Map<string, Rule[]>, line: string) {
  const [, name, kind, action, protocol, ...rest] = line.split(" ");
  if (kind === "remark") return true;
  if (kind !== "extended" || !["permit", "deny"].includes(action)) return false;
  const rules = acls.get(name) ?? [];
  acls.set(name, rules);
  if (protocol === "icmp" || protocol === "tcp") return true;
  if (protocol !== "udp" && protocol !== "ip") return false;
  const source = endpoint(rest);
  const destination = endpoint(rest);
  if (!source || !destination) return false;
  if (rest.length && (protocol !== "udp" || !/^eq (?:bootps|67)$/.test(rest.join(" ")))) return false;
  rules.push({ permit: action === "permit", source, destination });
  return true;
}

function install(device: ImportBoundary, config: string[], obs: AsaDhcpObservation) {
  const ports = new Map<string, string>();
  const interfaces = new Map<string, { name?: string; security?: number; address?: Endpoint }>();
  const disabled = new Set<string>();
  const acls = new Map<string, Rule[]>();
  const bindings = new Map<string, string>();
  const routes: StaticRoute[] = [];
  let section = "";
  if (!config.length || config.length > 2048) return;
  for (const raw of config) {
    const line = raw.trim().replace(/\s+/g, " ");
    if (!line || /^(?:!|:)/.test(line)) { section = ""; continue; }
    const [key, value, arg, a, b, c] = line.split(" ");
    if (/^(?:ASA Version |hostname |names$|description |telnet timeout |ssh timeout |end$)/.test(line)) continue;
    if (/^interface (Ethernet\d+\/\d+|Vlan\d+)$/.test(line)) {
      section = value;
      if (interfaces.has(section)) return;
      interfaces.set(section, {});
      continue;
    }
    const iface = interfaces.get(section);
    if (line === "shutdown" && iface) { disabled.add(section); continue; }
    if (line === "no shutdown" && iface) continue;
    if (/^switchport access vlan \d+$/.test(line) && section.startsWith("Ethernet")) {
      if (ports.has(section) || +a < 1 || +a > 4094) return;
      ports.set(section, "Vlan" + a);
      continue;
    }
    if (iface && section.startsWith("Vlan")) {
      if (line === "no nameif" && !iface.name) continue;
      if (line === "no security-level" && iface.security === undefined) continue;
      if (/^nameif [\w.-]+$/.test(line) && !iface.name) { iface.name = value; continue; }
      if (/^security-level \d+$/.test(line) && +value <= 100 && iface.security === undefined) {
        iface.security = +value;
        continue;
      }
      if (/^ip address \S+ \S+$/.test(line) && !iface.address && isValidIp(arg) && isValidMask(a)) {
        iface.address = { ip: arg, mask: a };
        continue;
      }
    }
    if (key === "access-list") {
      if (!addRule(acls, line)) { obs.reason = "acl"; return; }
    } else if (/^access-group \S+ in interface \S+$/.test(line)) {
      if (bindings.has(b)) { obs.reason = "acl"; return; }
      bindings.set(b, value);
    } else if (/^route \S+ \S+ \S+ \S+( \d+)?$/.test(line)) {
      const ad = c === undefined ? 1 : +c;
      if (!isValidIp(arg) || !isValidMask(a) || !isValidIp(b) || networkOf(arg, a) !== arg || ad < 1 || ad > 254
        || routes.some(r => r.network === arg && r.mask === a)) { obs.reason = "route"; return; }
      routes.push({ iface: value, network: arg, mask: a, nextHop: b, ad });
    } else if (!/^dhcpd (?:auto_config \S+|enable)$/.test(line)) {
      // NAT, inspections, objects, dynamic routing, other ACL forms, trunks
      // or unknown commands: do not install an optimistic forwarding path.
      return;
    }
  }
  obs.reason = "interfaces";
  if (!device.powered || device.ports.length !== 2) return;
  const zones: Zone[] = [];
  for (const port of device.ports) {
    const svi = ports.get(port.name);
    if (!svi || !port.link || disabled.has(svi) || disabled.has(port.name)) return;
    const cfg = interfaces.get(svi);
    if (!cfg?.name || cfg.security === undefined || !cfg.address || !usable(cfg.address.ip, cfg.address)) return;
    zones.push({ port, name: cfg.name, address: cfg.address, security: cfg.security });
  }
  if (zones[0].name === zones[1].name || zones[0].security === zones[1].security
    || [...interfaces.values()].filter(i => i.name).length !== 2
    || zones.some((z, i) => inNetwork(zones[1 - i].address.ip, z.address.ip, z.address.mask))) return;
  // Require explicit policies on both ingress zones. Stateful return permits
  // and default level-based exceptions are deliberately not inferred.
  obs.reason = "acl";
  if (bindings.size !== 2 || zones.some(z => !acls.has(bindings.get(z.name) ?? ""))) return;
  obs.reason = "route";
  for (const route of routes) {
    const out = zones.find(z => z.name === route.iface);
    if (!out || !route.nextHop || route.nextHop === out.address.ip || !usable(route.nextHop, out.address)) return;
  }

  const l3: L3If[] = zones.map(({ port, address, name }) => ({
    ...address, name, mac: port.mac, isUp: () => port.isUp,
    output(frame: EthernetFrame) {
      if (frame.payload.kind === "ipv4") {
        if (!isRelay(frame) || !port.isUp) return;
        obs.forwarded++;
      }
      device.send(port, frame);
    },
  }));
  const stack = new IpStack(device, true, () => l3);
  stack.staticRoutes = routes;
  stack.hooks.filter = (direction, iface, pkt) => {
    if (direction === "out") return true;
    const rule = acls.get(bindings.get(iface.name)!)!.find(r =>
      inNetwork(pkt.src, r.source.ip, r.source.mask) && inNetwork(pkt.dst, r.destination.ip, r.destination.mask));
    if (!rule?.permit) obs.denied++;
    return !!rule?.permit;
  };
  // This is per-instance state on a disposable teaching copy. Keep the
  // original boundary for all other traffic and for saved, editable projects.
  const boundary = device.receive.bind(device);
  device.receive = (port, frame) => {
    const iface = l3[zones.findIndex(z => z.port === port)];
    if (!iface?.isUp() || frame.vlan !== undefined) return boundary(port, frame);
    if (frame.payload.kind === "arp") return stack.receive(iface, frame);
    if (frame.payload.kind !== "ipv4" || !isRelay(frame)) return boundary(port, frame);
    const path = stack.lookup(frame.payload.dst);
    if (!path || path.iface === iface || stack.isLocalIp(frame.payload.dst)) return boundary(port, frame);
    stack.receive(iface, frame);
  };
  obs.status = "modeled";
  obs.reason = "relay-only";
}

function isRelay(frame: EthernetFrame) {
  const ip = frame.payload;
  if (ip.kind !== "ipv4" || ip.protocol !== "udp" || ip.payload.kind !== "udp") return false;
  const udp = ip.payload;
  if (udp.srcPort !== 67 || udp.dstPort !== 67 || udp.data.kind !== "dhcp" || !udp.data.relayIp) return false;
  return ["discover", "request"].includes(udp.data.type) ? ip.src === udp.data.relayIp : ip.dst === udp.data.relayIp;
}

export function installAsaDhcp(net: Network, scene?: XNode): AsaDhcpObservation[] {
  const results: AsaDhcpObservation[] = [];
  kids(child(scene, "DEVICES"), "DEVICE").forEach((d, i) => {
    const e = child(d, "ENGINE");
    if (textAt(e, "TYPE").toLowerCase() !== "asa") return;
    const device = net.devices.get("pt" + i);
    if (!(device instanceof ImportBoundary) || device.kind !== "firewall") return;
    const obs: AsaDhcpObservation = { device: device.id, status: "unsupported", reason: "configuration", forwarded: 0, denied: 0 };
    results.push(obs);
    install(device, kids(child(e, "RUNNINGCONFIG"), "LINE").map(l => l.text), obs);
  });
  return results;
}
