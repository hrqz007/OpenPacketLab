// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Imports Packet Tracer files (.pkt, .pka) into an OpenPacketLab project: devices, positions,
// cabling, IOS configurations and host IP settings. Anything without an equivalent is listed in
// the import report instead of being dropped silently.
import { Network, type CableType, type Device, type DeviceKind } from "../engine/network";
import { createDevice, serializeProject, type ProjectFile } from "../engine/project";
import { ImportBoundary } from "../engine/devices/boundary";
import { broadcastOf, inNetwork, isValidIp, isValidMac, isValidMask, networkOf, normalizeMac, reserveMac } from "../engine/addr";
import { Router } from "../engine/devices/router";
import { Switch } from "../engine/devices/switch";
import { Host } from "../engine/devices/host";
import { IosDevice } from "../engine/devices/ios";
import { CliSession } from "../engine/cli/session";
import { expandVlans } from "../engine/cli/parser";
import { decodePacketTracer } from "./pktcodec";
import { child, descendants, kids, parseXml, textAt, type XNode } from "./xml";
import { associateWireless, type WirelessObservation } from "./wireless";

export interface ImportReport {
  sourceVersion: string;
  devices: number;
  links: number;
  configLines: number;
  skippedDevices: string[];
  skippedLinks: string[];
  unsupportedCommands: { device: string; command: string }[];
  /** Saved inactive defaults are kept separate from supported runtime behavior. */
  dormant?: { cefOff: number; pvstIdle: number };
  /** Physical PT port names, keyed by device ID and the mapped port name. */
  physicalPorts?: Record<string, Record<string, string>>;
  /** Ambiguous client flags. Local option values must not be copied into the public report. */
  dhcpCandidates: { device: string; evidence?: { gateway: string; dns: string } }[];
  /** Conditional associations do not count towards physical cable coverage. */
  wireless: WirelessObservation[];
  notes: string[];
}

export interface ImportOptions {
  /** Explicit sensitivity run only. A saved client entry may conflict with the NIC flag. */
  tryAmbiguousDhcp?: boolean | "restore";
}

interface PtDevice {
  engine: XNode;
  index: number;
  ref: string;
  type: string;
  model: string;
  name: string;
  powered: boolean;
  x: number;
  y: number;
  running: string[];
  startup: string[];
  ip: string;
  mask: string;
  dhcp: boolean;
  gateway: string;
  dns: string;
}

interface PtLink {
  from: string;
  fromPort: string;
  to: string;
  toPort: string;
  cable: string;
}

const HOST_KINDS: Record<string, DeviceKind> = {
  pc: "pc",
  laptop: "laptop",
  server: "server",
  printer: "printer",
  tabletpc: "tablet",
  pda: "phone",
  smartphone: "phone",
  ipphone: "phone",
  homevoip: "phone",
  analogphone: "phone",
  tv: "iot",
  wirelessenddevice: "laptop",
  wiredenddevice: "pc",
  thing: "iot",
  mcu: "iot",
  sbc: "iot",
};

function kindFor(type: string): DeviceKind | null {
  const t = type.toLowerCase().replace(/[\s_-]/g, "");
  if (t === "accesspoint" || t === "wirelessrouter") return "ap";
  if (t === "asa") return "firewall";
  if (t === "router") return "router";
  if (t === "switch" || t === "bridge") return "switch";
  if (t === "multilayerswitch") return "l3switch";
  if (t === "hub" || t === "repeater") return "hub";
  return HOST_KINDS[t] ?? null;
}

function cableFor(type: string): { cable: CableType; dceAtFrom?: boolean } | null {
  switch (type) {
    case "eStraightThrough":
      return { cable: "straight" };
    case "eCrossOver":
      return { cable: "crossover" };
    case "eFiber":
      return { cable: "fiber" };
    case "eSerialDCE":
      return { cable: "serial", dceAtFrom: true };
    case "eSerialDTE":
      return { cable: "serial", dceAtFrom: false };
    case "eConsole":
      return { cable: "console" };
    case "eAutoCable":
    case "":
      return { cable: "straight" };
    default:
      return null;
  }
}

function lines(n: XNode | undefined): string[] {
  return kids(n, "LINE").map((l) => l.text.replace(/\r/g, ""));
}

function readDevices(net: XNode): PtDevice[] {
  return kids(child(net, "DEVICES"), "DEVICE").map((d, index) => {
    const engine = child(d, "ENGINE");
    const typeNode = child(engine, "TYPE");
    // The first port that carries an address is the host's NIC.
    const ports = descendants(engine ?? d, "PORT");
    const nic = ports.find((p) => textAt(p, "IP")) ?? ports.find((p) => textAt(p, "PORT_DHCP_ENABLE") === "true") ?? ports[0];
    const num = (s: string) => (Number.isFinite(parseFloat(s)) ? parseFloat(s) : 0);
    return {
      index,
      engine: engine ?? d,
      ref: textAt(engine, "SAVE_REF_ID"),
      type: typeNode?.text.trim() ?? "",
      model: typeNode?.attrs.model ?? "",
      name: textAt(engine, "NAME") || `Device${index}`,
      powered: textAt(engine, "POWER") !== "false",
      x: num(textAt(d, "WORKSPACE/LOGICAL/X")),
      y: num(textAt(d, "WORKSPACE/LOGICAL/Y")),
      running: lines(child(engine, "RUNNINGCONFIG")),
      startup: lines(child(engine, "STARTUPCONFIG")),
      ip: textAt(nic, "IP"),
      mask: textAt(nic, "SUBNET"),
      dhcp: textAt(nic, "PORT_DHCP_ENABLE") === "true",
      gateway: textAt(engine, "GATEWAY") || textAt(nic, "PORT_GATEWAY"),
      dns: textAt(engine, "DNS_CLIENT/SERVER_IP") || textAt(nic, "PORT_DNS"),
    };
  });
}

function readLinks(net: XNode): PtLink[] {
  return kids(child(net, "LINKS"), "LINK").map((l) => {
    const cable = child(l, "CABLE");
    const ports = kids(cable, "PORT");
    const types = kids(cable, "TYPE");
    let cableType = types.at(-1)?.text.trim() || textAt(l, "TYPE");
    if (cableType === "eSerial") {
      const dce = textAt(cable, "DCEDEV"), port = textAt(cable, "DCEPORT");
      const end = [textAt(cable, "FROM"), textAt(cable, "TO")].indexOf(dce);
      if (dce && end !== -1 && (!port || port === ports[end]?.text.trim())) cableType = end === 0 ? "eSerialDCE" : "eSerialDTE";
    }
    return {
      from: textAt(cable, "FROM"),
      fromPort: ports[0]?.text.trim() ?? "",
      to: textAt(cable, "TO"),
      toPort: ports[1]?.text.trim() ?? "",
      cable: cableType,
    };
  });
}

// ------------------------------------------------------------------ interface names

const naturalKey = (s: string) => s.replace(/\d+/g, (d) => d.padStart(4, "0"));
const IF_RE = /\b((?:Fast|Gigabit|TenGigabit|TwoGigabit|FortyGigabit)?Ethernet|Serial)(\d+(?:\/\d+)*)/g;

function interfacesIn(lines: string[], extra: string[]): string[] {
  const set = new Set<string>();
  for (const s of [...lines, ...extra]) for (const m of s.matchAll(IF_RE)) set.add(m[1] + m[2]);
  return [...set];
}

/** Maps Packet Tracer interface names onto this device's ports. */
function portMap(dev: Device, ptNames: string[], serialSlots: Set<string>): Map<string, string> {
  const map = new Map<string, string>();
  const ours = dev.ports.filter((p) => p.media !== "console").map((p) => p.name);
  const has = (n: string) => ours.includes(n);
  for (const n of ptNames) if (has(n)) map.set(n, n);

  if (dev instanceof Switch && dev.layer3) {
    for (const n of ptNames) {
      if (map.has(n)) continue;
      const fa = /^(?:Fast|Gigabit)Ethernet0\/(\d+)$/.exec(n);
      if (/^FastEthernet0\/\d+$/.test(n) && fa && has(`GigabitEthernet1/0/${fa[1]}`)) map.set(n, `GigabitEthernet1/0/${fa[1]}`);
      else if (/^GigabitEthernet0\/\d+$/.test(n) && fa && has(`GigabitEthernet1/1/${fa[1]}`)) map.set(n, `GigabitEthernet1/1/${fa[1]}`);
    }
  } else if (dev instanceof Switch) {
    for (const n of ptNames) {
      if (map.has(n)) continue;
      const m = /^(?:Fast|Gigabit)Ethernet1\/0\/(\d+)$/.exec(n);
      if (m && has(`FastEthernet0/${m[1]}`)) map.set(n, `FastEthernet0/${m[1]}`);
      const up = /^GigabitEthernet1\/1\/(\d+)$/.exec(n);
      if (up && has(`GigabitEthernet0/${up[1]}`)) map.set(n, `GigabitEthernet0/${up[1]}`);
    }
  } else if (dev instanceof Host) {
    for (const n of ptNames) if (!map.has(n) && /Ethernet/.test(n)) map.set(n, dev.nic.name);
  }

  // Whatever is left (routers, odd models): pair remaining names with free ports of the same family, in order.
  const used = new Set(map.values());
  // Never let a malformed module port borrow a routed interface, or vice versa.
  const banks = dev instanceof Router ? new Set(dev.fabric?.ports.map(p => p.name.split("/")[0])) : new Set<string>();
  const left = ptNames.filter((n) => !map.has(n) && !banks.has(n.split("/")[0])).sort((a, b) => naturalKey(a).localeCompare(naturalKey(b)));
  for (const family of ["eth", "serial"] as const) {
    const free = ours.filter((o) => !used.has(o) && !banks.has(o.split("/")[0]) && (family === "serial" ? /^Serial/.test(o) : /Ethernet|^Port/.test(o)));
    for (const n of left.filter((x) => (family === "serial" ? /^Serial/.test(x) : /Ethernet/.test(x)))) {
      let target = free.shift();
      // A modular chassis can have more serial ports than the base model.
      // Only physical interface stanzas and wire endpoints establish a slot.
      if (!target && family === "serial" && dev instanceof Router && serialSlots.has(n) && dev.addSerialPort(n)) target = n;
      if (!target) continue;
      map.set(n, target);
      used.add(target);
    }
  }
  return map;
}

function renameInterfaces(line: string, map: Map<string, string>): string {
  return line.replace(IF_RE, (whole, a: string, b: string) => map.get(a + b) ?? whole);
}

/** A routed FastEthernet ID by itself never creates a switchport. Require
 * a matching saved module plus a slot in its stanzas, or the complete 16-port
 * bank with explicit switchport configuration on a chassis without model tags. */
function etherSwitchPorts(d: PtDevice, cfg: string[]): string[] {
  const modules = descendants(d.engine, "MODEL").filter(n => /^(?:NM-ESW-16\d*|NM-16ESW(?:-[A-Z0-9]+)?)$/i.test(n.text.trim()));
  const banks = new Map<number, Set<number>>();
  let current: RegExpMatchArray | null = null;
  for (const raw of cfg) {
    const line = raw.trim();
    if (/^(?:!|interface |end$)/i.test(line)) current = line.match(/^interface FastEthernet(\d{1,2})\/(\d{1,2})$/i);
    if (!current || !/^switchport(?: |$)/i.test(line)) continue;
    const slot = Number(current[1]), n = Number(current[2]);
    if (n >= 16) continue;
    if (!banks.has(slot)) banks.set(slot, new Set());
    banks.get(slot)!.add(n);
  }
  const ports: string[] = [];
  for (const [slot, listed] of banks) {
    if (listed.size !== 16 && (!modules.length || modules.length < banks.size)) continue;
    for (let i = 0; i < 16; i++) ports.push("FastEthernet" + slot + "/" + i);
  }
  return ports;
}

// ------------------------------------------------------------------ configs

const SKIP = [/^!/, /^version\s/, /^end$/, /^Building configuration/, /^Current configuration/, /^\s*$/];

function applyIos(dev: IosDevice, cfg: string[], map: Map<string, string>, report: ImportReport, d: PtDevice) {
  const s = new CliSession(dev);
  s.attach(() => {});
  s.mode = "priv";
  s.input("configure terminal");
  const ports = descendants(d.engine, "PORT");
  let skipBlock = false;
  for (const [i, raw] of cfg.entries()) {
    const trimmed = raw.trim();
    // Never apply a rejected interface's commands to the preceding interface.
    if (/^(?:!|interface |router |line |ip (?:route |nat (?:pool |inside source )|dhcp (?:pool |excluded-address |snooping(?:$| vlan ))|access-list )|access-list |end$)/i.test(trimmed)) {
      skipBlock = false;
      if (String(s.mode) !== "config") {
        s.input("end");
        s.input("configure terminal");
      }
    }
    if (SKIP.some((r) => r.test(trimmed))) continue;
    const line = renameInterfaces(trimmed, map).replace(/^interface (Vlan|Port-channel)\s+(\d+)$/i, "interface $1$2");
    if (skipBlock) {
      report.unsupportedCommands.push({ device: dev.hostname, command: line });
      continue;
    }
    const before = s.buffer.length;
    s.input(line);
    report.configLines++;
    const failed = /%\s*(Invalid|Incomplete|Ambiguous|Unrecognized|Unknown)/i.test(s.buffer.slice(before));
    if (failed) report.unsupportedCommands.push({ device: dev.hostname, command: line });
    else if (dev instanceof Router) {
      const defaults = report.dormant ??= { cefOff: 0, pvstIdle: 0 };
      if (/^no ipv6 cef$/i.test(line) && dev.cfg.ipv6CefDisabled) defaults.cefOff++;
      if (/^spanning-tree mode pvst$/i.test(line) && dev.cfg.pvstDefault && !dev.fabric) defaults.pvstIdle++;
    }
    // Unsupported authentication/timers cannot be treated as a successful election.
    if (/^standby\b/i.test(line) && (failed || /\b(?:authentication|msec|delay)\b/i.test(line))
        && (dev instanceof Switch || dev instanceof Router)) {
      const group = Number(/^standby\s+(\d+)\b/i.exec(line)?.[1] ?? 0);
      for (const name of s.ctx.ifaces) {
        dev.cfg.standby ??= {};
        const config = dev.cfg.standby[name] ??= { version:1, groups:{} };
        const record = config.groups[group] ??= {};
        record.unsupported = true;
      }
    }
    if (/^interface /i.test(line)) {
      skipBlock = failed || !["if", "range", "subif"].includes(String(s.mode));
      if (skipBlock || line.includes(".")) continue;
      const initialSvi = dev instanceof Switch && /^interface Vlan1$/i.test(line);
      if (!(dev instanceof Router) && !initialSvi) continue;
      // IOS omits a default no-shutdown. Require a unique, powered, matching saved port.
      let explicit = false, pair: RegExpMatchArray | null = null;
      for (let k = i + 1; k < cfg.length; k++) {
        const cmd = cfg[k].trim();
        if (/^(?:!|interface |router |end$)/i.test(cmd)) break;
        if (/^(?:no )?shutdown$/i.test(cmd)) explicit = true;
        pair ??= cmd.match(/^ip address ([\d.]+) ([\d.]+)$/i);
      }
      if (!pair || explicit) continue;
      if (initialSvi) {
        // In an IOS running configuration a disabled SVI carries its own shutdown line.
        // The simulator starts Vlan1 administratively down, unlike other imported SVIs.
        s.input("no shutdown");
        continue;
      }
      if (!/^interface (?:\w*Ethernet|Serial)/i.test(line)) continue;
      const matches = ports.filter(p => textAt(p, "IP") === pair![1] && textAt(p, "SUBNET") === pair![2]
        && /serial/i.test(line) === /serial/i.test(textAt(p, "TYPE")));
      if (matches.length === 1 && textAt(matches[0], "POWER") === "true") s.input("no shutdown");
    }
  }
  s.input("end");
  s.detach();
}

// ------------------------------------------------------------------ import

// The interactive CLI's base tree has one priority. In imported PVST labs
// different VLANs can deliberately elect opposite distribution switches.
// Reconstruct the explicit instances on every participating bridge, including
// switches with default priority. Never derive a root from the expected route.
function importPvst(net: Network, entries: PtDevice[], report: ImportReport) {
  const instances = new Set<number>();
  const switches = new Map<Switch, Map<number, number>>();
  for (const d of entries) {
    const chassis = net.devices.get("pt" + d.index);
    const sw = chassis instanceof Router ? chassis.fabric : chassis;
    if (!(sw instanceof Switch)) continue;
    const priorities = new Map<number, number>();
    switches.set(sw, priorities);
    const addr = textAt(d.engine, "BUILD_IN_ADDR");
    if (isValidMac(addr)) {
      const mac = normalizeMac(addr);
      if (mac !== "00:00:00:00:00:00" && !(parseInt(mac.slice(0, 2), 16) & 1)) {
        sw.cfg.stp.bridgeMac = mac;
        reserveMac(mac);
      }
    }
    for (const line of d.running.length ? d.running : d.startup) {
      const m = /^spanning-tree vlan (\d{1,4}(?:[-,]\d{1,4})*) (?:priority (\d{1,5})|root (primary|secondary))$/i.exec(line.trim());
      if (!m || m[1].length > 256) continue;
      const priority = m[2] ? Number(m[2]) : m[3].toLowerCase() === "primary" ? 24576 : 28672;
      if (priority % 4096 || priority > 61440) continue;
      for (const vlan of expandVlans(m[1])) {
        if (vlan < 1 || vlan > 4094) continue;
        priorities.set(vlan, priority);
        instances.add(vlan);
        if (instances.size > 64) {
          report.notes.push("PVST exceeds the 64-instance teaching limit. Per-VLAN forwarding is unverified.");
          return;
        }
      }
    }
  }
  if (!instances.size) return;
  for (const [sw, priorities] of switches) {
    sw.cfg.stp.priority = priorities.get(1) ?? 32768;
    const table: Record<number, number> = {};
    for (const vlan of instances) if (vlan in sw.cfg.vlans) table[vlan] = priorities.get(vlan) ?? 32768;
    sw.cfg.stp.vlanPriorities = table;
  }
}

// Evaluate after matching links and reading *all* pools, including those stored
// after the host. A stale client map alone must never override a static address.
function recoverClients(net: Network, candidates: { host: Host; entry: PtDevice; port: XNode }[], report: ImportReport, mode: ImportOptions["tryAmbiguousDhcp"]) {
  if (!candidates.length) return;
  const pools = [...net.devices.values()].flatMap((d) =>
    (d instanceof Host || d instanceof Router || d instanceof Switch) && d.powered && d.dhcpServer?.enabled
      ? d.dhcpServer.pools : []);
  const usable = (ip: string) => isValidIp(ip) && !/^(?:0\.|127\.|169\.254\.|22[4-9]\.|23\d\.|24\d\.|25\d\.)/.test(ip);
  for (const { host, entry, port } of candidates) {
    if (!host.nic.link) continue;
    const gateway = textAt(entry.engine, "GATEWAY"), dns = textAt(entry.engine, "DNS_CLIENT/SERVER_IP");
    const portGateway = textAt(port, "PORT_GATEWAY");
    const matches = usable(gateway) && usable(dns) && (!portGateway || portGateway === gateway) && textAt(port, "PORT_DNS") === dns
      && pools.some(p => p.defaultRouter === gateway && p.dns === dns && isValidIp(p.network) && isValidMask(p.mask)
        && inNetwork(gateway, p.network, p.mask) && gateway !== networkOf(p.network, p.mask) && gateway !== broadcastOf(p.network, p.mask));
    report.dhcpCandidates.push({ device: host.id, evidence: matches ? { gateway, dns } : undefined });
    if (mode === true || (mode === "restore" && matches)) {
      report.notes.push(host.id + ": assumption: retry DHCP on conflicting client record." + (matches ? " Saved gateway and DNS match pool options." : ""));
      host.ipConfig = { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" };
      host.applyConfig();
    } else {
      report.notes.push(host.id + ": DHCP client record conflicts with port flag. No lease assumed.");
    }
  }
}

/** Converts Packet Tracer XML into an OpenPacketLab project. */
export function convertPacketTracerXml(xml: string, name = "Imported lab", options: ImportOptions = {}): { project: ProjectFile; report: ImportReport } {
  const root = parseXml(xml);
  const pt = child(root, "PACKETTRACER5") ?? root.children[0];
  const network = child(pt, "NETWORK");
  if (!network) throw new Error("The file has no network in it.");
  const report: ImportReport = { sourceVersion: textAt(pt, "VERSION"), devices: 0, links: 0, configLines: 0, skippedDevices: [], skippedLinks: [], unsupportedCommands: [], dhcpCandidates: [], wireless: [], notes: [] };
  const candidates: { host: Host; entry: PtDevice; port: XNode }[] = [];
  const ptDevices = readDevices(network);
  const ptLinks = readLinks(network);
  const net = new Network();
  const byRef = new Map<string, { pt: PtDevice; dev: Device; map: Map<string, string> }>();

  // Place devices so the top-left one sits near the canvas origin.
  const placed = ptDevices.filter((d) => kindFor(d.type));
  const minX = Math.min(...placed.map((d) => d.x), 0);
  const minY = Math.min(...placed.map((d) => d.y), 0);
  const names = new Set<string>();

  for (const d of ptDevices) {
    const kind = kindFor(d.type);
    if (!kind) {
      if (/power distribution|patch panel|wall mount|rack|shelf/i.test(d.type))
        report.notes.push("pt" + d.index + ": infrastructure only, excluded from the forwarding model.");
      else report.skippedDevices.push(`${d.name} (${d.model || d.type})`);
      continue;
    }
    const linkPorts = ptLinks.flatMap((l) => [l.from === d.ref || l.from === String(d.index) ? l.fromPort : "", l.to === d.ref || l.to === String(d.index) ? l.toPort : ""]).filter(Boolean);
    const cfg = d.running.length ? d.running : d.startup;
    const ifNames = interfacesIn(cfg, linkPorts);
    let variant: string | undefined;
    if (kind === "router") {
      const eth = ifNames.filter((n) => /Ethernet/.test(n)).length;
      variant = eth > 3 ? "isr" : "router";
    }
    let hostname = d.name.replace(/\s+/g, "-");
    while (names.has(hostname)) hostname += "_";
    names.add(hostname);
    const id = `pt${d.index}`;
    if (kind === "ap" || kind === "firewall") variant = d.type;
    const dev = createDevice(kind, id, hostname, variant);
    if (dev instanceof Router) {
      const ports = etherSwitchPorts(d, cfg);
      if (ports.length && !dev.installModule(ports)) report.notes.push(id + ": unsupported switch module layout.");
    }
    dev.x = Math.round(d.x - minX + 80);
    dev.y = Math.round(d.y - minY + 80);
    dev.powered = d.powered;
    net.add(dev);
    const serialSlots = new Set([...linkPorts, ...cfg.flatMap((line) => {
      const m = /^interface\s+(Serial\d+(?:\/\d+){1,2})$/.exec(line.trim());
      return m ? [m[1]] : [];
    })]);
    const map = portMap(dev, ifNames, serialSlots);
    if (dev instanceof Switch || dev instanceof Router) {
      const source: Record<string, string> = {};
      const ambiguous = new Set<string>();
      for (const [original, target] of map) {
        if (target in source) ambiguous.add(target);
        source[target] = original;
      }
      for (const key of ambiguous) delete source[key];
      // Port names in the small virtual chassis may be Gigabit aliases.
      // Preserve the actual source speed for negotiation and OSPF costing;
      // configuring "bandwidth" or forcing duplex here would change the lab.
      const fast = Object.keys(source).filter(n => n.startsWith("GigabitEthernet") && /^FastEthernet\d/.test(source[n]));
      if (fast.length) {
        dev.cfg.fastEthernetPorts = fast;
        dev.applyConfig();
      }
      (report.physicalPorts ??= {})[id] = source;
      dev.loadPortNames(source);
    }
    byRef.set(d.ref || String(d.index), { pt: d, dev, map });
    if (d.ref) byRef.set(String(d.index), { pt: d, dev, map });

    if (dev instanceof ImportBoundary) {
      dev.setPorts(linkPorts);
    }
    if (dev instanceof Switch) {
      // A mapped GigabitEthernet0/x uplink is not necessarily an SFP. Only
      // override the simulator's fiber slots when the saved chassis inventory
      // is unambiguous. Never infer a port medium from the cable attached to it.
      if (dev.layer3) {
        const gigabit = descendants(d.engine, "PORT").map(p => textAt(p, "TYPE"))
          .filter(t => /GigabitEthernet$/i.test(t) && !/TenGigabitEthernet$/i.test(t));
        const uplinks = [...map].filter(([original, target]) =>
          /^GigabitEthernet0\/\d+$/.test(original) && target.startsWith("GigabitEthernet1/1/"));
        if (uplinks.length && gigabit.length >= uplinks.length &&
            gigabit.every(t => /^eCopperGigabitEthernet$/i.test(t)) &&
            uplinks.every(([n]) => +n.split("/")[1] <= gigabit.length)) {
          dev.cfg.copperUplinks = uplinks.map(([, n]) => n);
          report.notes.push(id + ": preserved " + uplinks.length + " copper Gigabit uplink(s) from saved port types.");
        }
      }
      for (const v of kids(child(d.engine, "VLANS"), "VLAN")) {
        const vid = Number(v.attrs.number);
        if (Number.isInteger(vid) && vid > 0 && vid < 4095) dev.cfg.vlans[vid] ??= "VLAN" + String(vid).padStart(4, "0");
      }
      if (/^(?:2960|3560|3650)(?:-|$)/i.test(d.model)) {
        dev.cfg.autoMdix = true;
        report.notes.push(id + ": using model Auto-MDIX default, subject to port settings.");
      }
      dev.applyConfig();
    }
    if (dev instanceof Router && dev.fabric) {
      for (const v of kids(child(d.engine, "VLANS"), "VLAN")) {
        const vid = Number(v.attrs.number);
        if (Number.isInteger(vid) && vid > 0 && vid < 4095) dev.fabric.cfg.vlans[vid] ??= "VLAN" + String(vid).padStart(4, "0");
      }
    }
    if (dev instanceof IosDevice && cfg.length) {
      applyIos(dev, cfg, map, report, d);
      // Packet Tracer shows its own device name on the canvas; keep it when the config uses a default hostname.
      if (/^(Router|Switch)$/i.test(dev.hostname)) dev.hostname = hostname;
      if (d.startup.length) {
        const s = new CliSession(dev);
        s.attach(() => {});
        s.mode = "priv";
        s.input("copy running-config startup-config");
        s.input("");
        s.detach();
      }
    } else if (dev instanceof Host) {
      if (d.type.toLowerCase() === "ipphone" && linkPorts.includes("Switch")) map.set("Switch", dev.nic.name);
      const client = child(d.engine, "DHCP_CLIENT");
      const requests = client ? descendants(client, "PORT_DATA_ENTRY") : [];
      const ports = descendants(d.engine, "PORT").filter(p => textAt(p, "TYPE"));
      const wired = ports.filter(p => /Copper.*Ethernet/i.test(textAt(p, "TYPE")));
      // A generated host identity can falsely trip an imported sticky secure
      // port. Use only an explicit unicast MAC from a single wired NIC. Never
      // copy the allow-list onto a client or substitute a radio adapter's MAC.
      const address = wired.length === 1 ? textAt(wired[0], "MACADDRESS") : "";
      if (isValidMac(address)) {
        const mac = normalizeMac(address);
        if (mac !== "00:00:00:00:00:00" && !(parseInt(mac.slice(0, 2), 16) & 1)) {
          dev.nic.mac = mac;
          reserveMac(mac);
        }
      }
      const ambiguous = d.powered && !d.dhcp && !d.ip && !d.mask && ports.length === 1 && wired.length === 1 && textAt(wired[0], "POWER") === "true"
        && requests.length === 1 && textAt(requests[0], "PORT") === dev.nic.name && linkPorts.includes(dev.nic.name);
      if (ambiguous) candidates.push({ host: dev, entry: d, port: wired[0] });
      if (dev.services) {
        const server = descendants(d.engine, "DHCP_SERVER").filter(x => !!child(x, "POOLS"));
        dev.services.dhcp.enabled = server.length === 1 && /^(1|true)$/i.test(textAt(server[0], "ENABLED"));
        dev.services.dhcp.pools = server.length !== 1 ? [] : descendants(server[0], "POOL").map(p => ({
          name: textAt(p, "NAME"), defaultRouter: textAt(p, "DEFAULT_ROUTER"), dns: textAt(p, "DNS_SERVER"),
          start: textAt(p, "START_IP"), mask: textAt(p, "MASK"), max: Number(textAt(p, "MAX_USERS")),
        })).filter(p => isValidIp(p.start) && isValidMask(p.mask) && Number.isSafeInteger(p.max) && p.max > 0);
        dev.services.http.enabled = /^(1|true)$/i.test(textAt(d.engine, "HTTP_SERVER/ENABLED"));
        dev.services.http.https = /^(1|true)$/i.test(textAt(d.engine, "HTTPS_SERVER/ENABLED"));
        dev.syncServices();
      }
      dev.ipConfig = d.dhcp ? { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" } : { mode: "static", ip: d.ip, mask: d.mask, gateway: d.gateway, dns: d.dns };
      dev.applyConfig();
    }
    report.devices++;
  }

  importPvst(net, ptDevices, report);
  for (const l of ptLinks) {
    const a = byRef.get(l.from);
    const b = byRef.get(l.to);
    const label = `${a?.pt.name ?? "?"} ${l.fromPort} ↔ ${b?.pt.name ?? "?"} ${l.toPort}`;
    if (!a || !b) {
      report.skippedLinks.push(`${label} (device not imported)`);
      continue;
    }
    const c = cableFor(l.cable);
    if (!c) {
      report.skippedLinks.push(`${label} (${l.cable.replace(/^e/, "")} cable)`);
      continue;
    }
    const pa = a.dev.port(a.map.get(l.fromPort) ?? l.fromPort);
    const pb = b.dev.port(b.map.get(l.toPort) ?? l.toPort);
    if (!pa || !pb || pa.link || pb.link) {
      report.skippedLinks.push(`${label} (no matching port)`);
      continue;
    }
    try {
      if (c.cable === "serial" && c.dceAtFrom === false) net.connect(pb, pa, c.cable);
      else net.connect(pa, pb, c.cable);
      report.links++;
    } catch (e) {
      report.skippedLinks.push(`${label} (${(e as Error).message})`);
    }
  }

  const renamed = [...byRef.values()].filter((v, i, all) => all.findIndex((x) => x.dev === v.dev) === i).filter((v) => [...v.map].some(([k, val]) => k !== val));
  if (renamed.length) report.notes.push(`Interfaces were renamed to match OpenPacketLab models on: ${renamed.map((r) => r.dev.hostname).join(", ")}.`);

  const cabled = new Set(ptLinks.flatMap(l => [l.from, l.to].map(ref => byRef.get(ref)?.dev.id ?? "")));
  report.wireless = associateWireless(net, ptDevices, cabled);
  for (const dev of net.devices.values()) {
    if (dev instanceof ImportBoundary && dev.radioMode === "boundary") {
      report.notes.push(dev.id + ": wired topology only (" + dev.model + "). Radio and firewall forwarding are unverified.");
    }
  }
  if (report.wireless.length) report.notes.push("Wireless links are conditional on the recorded settings. Test RF reachability in the source lab.");
  recoverClients(net, candidates, report, options.tryAmbiguousDhcp);
  const project = serializeProject(net, { name, description: `Imported from Packet Tracer ${report.sourceVersion}`.trim() });
  return { project, report };
}

export async function importPacketTracer(file: Uint8Array, filename: string) {
  const xml = await decodePacketTracer(file);
  const name = filename.replace(/\.(pkt|pka|pkz|xml)$/i, "") || "Imported lab";
  return convertPacketTracerXml(xml, name);
}

export function isPacketTracerFile(name: string) {
  return /\.(pkt|pka|pkz)$/i.test(name);
}
