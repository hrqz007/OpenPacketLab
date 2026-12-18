// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
// Conditional L2 associations for the teaching model. This does not model RF
// coverage, mobility, interference, association timing or WAN forwarding.
import { broadcastOf, inNetwork, ipToInt, isValidIp, isValidMac, isValidMask, networkOf, normalizeMac, reserveMac } from "../engine/addr";
import { ImportBoundary, validRadioLan, type RadioLan } from "../engine/devices/boundary";
import { Host } from "../engine/devices/host";
import type { Network } from "../engine/network";
import { child, descendants, kids, textAt, type XNode } from "./xml";

export interface WirelessObservation {
  device: string;
  ap?: string;
  state: "bridged" | "local" | "powered-off" | "no-match" | "incompatible" | "ambiguous" | "unsupported";
  reason?: "power" | "radio" | "ssid" | "security" | "policy" | "pool" | "hardware" | "uplink" | "ambiguous";
  savedLease: boolean;
  /** Unique saved lease owner, not the result of the new DHCP exchange. */
  server?: string;
}

interface Entry {
  engine: XNode;
  index: number;
  type: string;
}

const ports = (e: XNode) => descendants(e, "PORT").filter(p => textAt(p, "TYPE"));
const powered = (n?: XNode) => /^(?:true|1)$/i.test(textAt(n, "POWER"));
const off = (n: XNode) => /^(?:false|0)$/i.test(textAt(n, "POWER"));
const radio = (p: XNode) => /^eHostWireless/i.test(textAt(p, "TYPE"));
const clientSettings = (e: XNode) => child(child(e, "WIRELESS_CLIENT"), "WIRELESS_COMMON");
const currentProfile = (e: XNode) => child(child(child(e, "WIRELESS_CLIENT"), "CURRENT_PROFILE"), "WIRELESS_PROFILE");
const key = (n?: XNode) => child(child(n, "WEP_PROCESS"), "KEY")?.text ?? "";
const ssid = (n?: XNode) => child(n, "SSID")?.text ?? "";
const enabled = (s: string) => /^(?:1|true)$/i.test(s);

function unicast(s: string) {
  if (!isValidMac(s)) return "";
  const m = normalizeMac(s);
  return m !== "00:00:00:00:00:00" && !(parseInt(m.slice(0, 2), 16) & 1) ? m : "";
}

function leaseIndex(entries: Entry[]) {
  const records = new Map<string, { server: string; ip: string; gateway: string } | null>();
  for (const { engine, index } of entries) {
    for (const pool of descendants(engine, "DHCP_SERVER").flatMap(server => descendants(server, "POOL"))) {
      const first = textAt(pool, "START_IP"), mask = textAt(pool, "MASK"), max = Number(textAt(pool, "MAX_USERS"));
      const gateway = textAt(pool, "DEFAULT_ROUTER");
      if (!isValidIp(first) || !isValidMask(mask) || !Number.isSafeInteger(max) || max <= 0) continue;
      for (const l of descendants(pool, "DHCP_POOL_LEASE")) {
        const mac = unicast(textAt(l, "MAC_ADDRESS")), ip = textAt(l, "IP_ADDRESS");
        if (!mac || !isValidIp(ip) || !inNetwork(ip, first, mask) || ipToInt(ip) < ipToInt(first)
            || ipToInt(ip) - ipToInt(first) >= max || ip === gateway || ip === networkOf(first, mask)
            || ip === broadcastOf(first, mask) || /^(?:0\.|127\.|169\.254\.)/.test(ip)) continue;
        records.set(mac, records.has(mac) ? null : { server: "pt" + index, ip, gateway });
      }
    }
  }
  return records;
}

/** Retain the local pool only when it belongs to the saved LAN. A wireless
 * router's Internet interface often has an entirely different address. */
function readLan(engine: XNode): RadioLan | undefined {
  const dhcp = child(engine, "DHCP_SERVER");
  if (!dhcp || !enabled(textAt(dhcp, "ENABLED")) || child(dhcp, "DHCP_RESERVATIONS")?.children.length) return;
  const pools = descendants(dhcp, "POOL");
  if (pools.length !== 1) return;
  const p = pools[0];
  const ms = textAt(p, "LEASE_TIME");
  const lan: RadioLan = {
    ip: textAt(engine, "LAN_IP_ADDRESS"), mask: textAt(engine, "LAN_SUBNET_MASK"),
    start: textAt(p, "START_IP"), max: Number(textAt(p, "MAX_USERS")), gateway: textAt(p, "DEFAULT_ROUTER"),
    dns: textAt(p, "DNS_SERVER"), lease: ms ? Number(ms) / 1000 : undefined,
  };
  const end = textAt(p, "END_IP");
  if (textAt(p, "MASK") !== lan.mask || !validRadioLan(lan)
      || (end && (!isValidIp(end) || ipToInt(end) !== ipToInt(lan.start) + lan.max - 1))) return;
  return lan;
}

function compatible(client: XNode, access: XNode) {
  return ["AUTHEN_TYPE", "ENCRYPT_TYPE"].every(f => textAt(client, f) === textAt(access, f))
    && (textAt(client, "AUTHEN_TYPE") === "0" || key(client) === key(access));
}

function supported(c: XNode) {
  const auth = textAt(c, "AUTHEN_TYPE"), cipher = textAt(c, "ENCRYPT_TYPE");
  if (["SSID", "ENCRYPT_TYPE", "AUTHEN_TYPE"].some(field => kids(c, field).length !== 1)) return false;
  return (auth === "0" && cipher === "0")
    || (auth === "4" && cipher === "4" && !!key(c).trim() && kids(c, "WEP_PROCESS").length === 1
      && kids(child(c, "WEP_PROCESS"), "KEY").length === 1 && !textAt(c, "WEP_PROCESS/USERID"));
}

export function associateWireless(net: Network, entries: Entry[], cabled: Set<string>): WirelessObservation[] {
  const radios = entries.flatMap(({ engine, index, type }) => {
    const ap = net.devices.get("pt" + index);
    const server = child(engine, "WIRELESS_SERVER");
    const config = child(server, "WIRELESS_COMMON");
    if (!(ap instanceof ImportBoundary) || ap.kind !== "ap" || !config || !server) return [];
    const hardware = ports(engine);
    const rf = hardware.filter(p => /^eAccessPointWireless/i.test(textAt(p, "TYPE")));
    return [{ engine, ap, config, server, rf, hardware, local: /^wirelessrouter$/i.test(type.replace(/[\s_-]/g, "")) }];
  });
  const clients = entries.flatMap(({ engine, index }) => {
    const host = net.devices.get("pt" + index);
    if (!(host instanceof Host) || cabled.has(host.id)) return [];
    const nics = ports(engine);
    const adapters = nics.filter(p => radio(p) && enabled(textAt(p, "PORT_DHCP_ENABLE")));
    if (!adapters.length) return [];
    const nic = adapters[0];
    return [{ engine, host, nic, nics, mac: unicast(textAt(nic, "MACADDRESS")) }];
  });
  if (!clients.length) return [];
  const leases = leaseIndex(entries);
  const macCounts = new Map<string, number>();
  for (const e of entries) for (const p of ports(e.engine)) {
    const mac = unicast(textAt(p, "MACADDRESS"));
    if (mac) macCounts.set(mac, (macCounts.get(mac) ?? 0) + 1);
  }
  return clients.map(({ engine, host, nic, nics, mac }) => {
    const profile = currentProfile(engine), config = clientSettings(engine);
    const lease = leases.get(mac);
    const current = textAt(profile, "IP_ADDRESS") || textAt(nic, "IP");
    const gateway = textAt(engine, "GATEWAY") || textAt(nic, "PORT_GATEWAY");
    const savedLease = !!lease && macCounts.get(mac) === 1 && (!current || current === lease.ip)
      && (!gateway || gateway === lease.gateway);
    const base = { device: host.id, savedLease, ...(savedLease ? { server: lease.server } : {}) };
    if (nics.filter(radio).length !== 1 || nics.some(p => p !== nic && powered(p) && !/bluetooth/i.test(textAt(p, "TYPE")))) {
      return { ...base, state: "ambiguous", reason: "hardware" };
    }
    // This host has exactly one active NIC and no physical cable. An inactive
    // Bluetooth adapter with an address must not override its wireless mode.
    host.nic.media = "wireless";
    host.ipConfig = { mode: "dhcp", ip: "", mask: "", dns: "", gateway: "" };
    host.applyConfig();
    if (!host.powered || off(engine) || off(nic)) return { ...base, state: "powered-off", reason: "power" };
    if (!powered(engine) || !powered(nic) || !mac || macCounts.get(mac) !== 1) return { ...base, state: "unsupported", reason: "hardware" };
    host.nic.mac = mac;
    reserveMac(mac);
    const dhcpPort = textAt(engine, "DHCP_CLIENT/PORT_DATA_MAP/PORT_DATA_ENTRY/PORT");
    if (!config || !ssid(config).trim() || kids(child(engine, "WIRELESS_CLIENT"), "WIRELESS_COMMON").length !== 1
        || (dhcpPort && !/^Wireless0$/i.test(dhcpPort))
        || (profile && (!enabled(textAt(profile, "DHCP_ENABLED")) || ssid(profile) !== ssid(config)
          || ["AUTHEN_TYPE", "ENCRYPT_TYPE"].some(f => textAt(profile, f) !== textAt(config, f))
          || (textAt(config, "AUTHEN_TYPE") !== "0" && child(profile, "WEP_KEY")?.text !== key(config))
          || !["", "1"].includes(textAt(profile, "VLAN"))))) {
      return { ...base, state: "unsupported", reason: "policy" };
    }
    const same = radios.filter(a => ssid(a.config) === ssid(config));
    if (!same.length) return { ...base, state: "no-match", reason: "ssid" };
    if (same.length !== 1) return { ...base, state: "ambiguous", reason: "ambiguous" };
    const { engine: e, ap, config: auth, rf, hardware, server, local } = same[0];
    const row = { ...base, ap: ap.id };
    if (rf.length !== 1 || kids(server, "WIRELESS_COMMON").length !== 1) return { ...row, state: "unsupported", reason: "hardware" };
    if (!ap.powered || off(e) || off(rf[0])) return { ...row, state: "powered-off", reason: "radio" };
    if (!powered(e) || !powered(rf[0])) return { ...row, state: "unsupported", reason: "radio" };
    if (!supported(config) || !supported(auth) || !/^(?:0|false)$/i.test(textAt(server, "MAC_FILTER_ENABLED"))) {
      return { ...row, state: "unsupported", reason: "policy" };
    }
    if (!compatible(config, auth)) return { ...row, state: "incompatible", reason: "security" };
    if (textAt(config, "RADIO_BAND") !== "0" || textAt(auth, "RADIO_BAND") !== "0"
      || !["", "7"].includes(textAt(config, "NETWORK_MODE")) || !["", "3", "7"].includes(textAt(auth, "NETWORK_MODE"))
      || !/^eHostWirelessN$/i.test(textAt(nic, "TYPE")) || !/^eAccessPointWireless[GN]$/i.test(textAt(rf[0], "TYPE"))) {
      return { ...row, state: "unsupported", reason: "radio" };
    }
    let lan: RadioLan | undefined;
    if (local) {
      lan = readLan(e);
      if (!lan) return { ...row, state: "unsupported", reason: "pool" };
    } else {
      const wired = hardware.filter(p => /Copper.*Ethernet/i.test(textAt(p, "TYPE")));
      if (wired.length !== 1 || !powered(wired[0]) || ap.ports[0]?.media !== "copper" || !ap.ports[0].isUp) {
        return { ...row, state: "unsupported", reason: "uplink" };
      }
    }
    const port = ap.addStation(lan);
    if (!port) return { ...row, state: "unsupported", reason: "hardware" };
    net.connect(host.nic, port, "wireless");
    return { ...row, state: local ? "local" : "bridged" };
  });
}
