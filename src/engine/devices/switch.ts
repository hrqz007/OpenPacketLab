// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Modified 2026 by the BTTC teaching team: logical EtherChannels, member failover and Auto-MDIX.
// Layer 2 access switch and multilayer switch: MAC learning, VLANs, 802.1Q
// trunks, spanning tree (802.1D), port security, SVIs and optional routing.

import { BROADCAST_MAC, isValidIp, isValidMask, macDotted, type MAC } from "../addr";
import { Standby, type StandbyConfig } from "./standby";
import { IpStack, type L3If, type StaticRoute } from "../ipstack";
import { Device, Port, type DeviceConfig, type DeviceKind } from "../network";
import { frameBytes, nextUid, type Bpdu, type EthernetFrame } from "../packets";
import { IosDevice, LLDP_MAC, STP_MAC, defaultIos, isBroadcastOrMulticast, type IosCommon } from "./ios";
import { RoutingProcesses, type RoutingConfig, type OspfInterfaceSettings, defaultRouting } from "./routing";
import { DhcpServer, type DhcpPool, relayDhcp, relayDhcpReply } from "../services";
import { AclEngine, type AclConfig } from "./acl";
import { CHANNEL_PERIOD, ChannelPort, type ChannelMode } from "./channel";
import { DhcpSnooping, type SnoopingConfig } from "./dhcpSnooping";

export interface SwitchPortConfig extends OspfInterfaceSettings {
  mode: "access" | "trunk" | "dynamic";
  accessVlan: number;
  voiceVlan?: number;
  dhcpSnoopingTrust?: boolean;
  nativeVlan: number;
  allowed: number[] | "all";
  shutdown: boolean;
  description: string;
  portfast: boolean;
  bpduguard: boolean;
  /** Multilayer only: routed port. */
  routed: boolean;
  ip?: string;
  mask?: string;
  security: {
    enabled: boolean;
    max: number;
    sticky: boolean;
    violation: "shutdown" | "restrict" | "protect";
    macs: MAC[];
  };
  stpCost?: number;
  channelGroup?: number;
  lacpPriority?: number;
  channelMode?: ChannelMode;
  /** Automatically created Port-channel follows its first configured member. */
  channelInherited?: boolean;
  autoMdix?: boolean;
  speed: "auto" | "10" | "100" | "1000";
  duplex: "auto" | "full" | "half";
  /** err-disabled by port security or BPDU guard. */
  errDisabled?: string;
}

export interface SviConfig extends OspfInterfaceSettings {
  ip?: string;
  mask?: string;
  /** Explicit interface address. Does not replace the chassis or STP bridge ID. */
  mac?: MAC;
  shutdown: boolean;
  description: string;
  helpers: string[];
  aclIn?: string;
  aclOut?: string;
}

export interface SwitchConfig extends DeviceConfig {
  /** Original FastEthernet ports mapped to the virtual Gigabit chassis. */
  fastEthernetPorts?: string[];
  autoMdix?: boolean;
  /** Physical inventory of a mapped PT chassis, independent of cable choice. */
  copperUplinks?: string[];
  lacpPriority?: number;
  dhcpPools: DhcpPool[];
  dhcpExcluded: { from: string; to: string }[];
  standby?: StandbyConfig;
  serviceDhcp?: boolean;
  dhcpSnooping?: SnoopingConfig;
  hostname: string;
  ios: IosCommon;
  vlans: Record<number, string>;
  ports: Record<string, SwitchPortConfig>;
  svis: Record<number, SviConfig>;
  defaultGateway?: string;
  stp: {
    enabled: boolean; priority: number; mode: "pvst" | "rapid-pvst";
    /** Imported bridge identity and explicitly modeled per-VLAN elections. */
    bridgeMac?: MAC;
    vlanPriorities?: Record<number, number>;
  };
  ipRouting: boolean;
  routes: StaticRoute[];
  routing: RoutingConfig;
  vtp: { mode: "server" | "client" | "transparent"; domain: string };
  macAging: number;
  /** `system mtu`: largest frame payload the switch accepts (1500, up to 9198 for jumbo frames). */
  mtu?: number;
  acls: AclConfig;
  macs: Record<string, MAC>;
}

export function defaultPortConfig(): SwitchPortConfig {
  return {
    mode: "dynamic",
    accessVlan: 1,
    nativeVlan: 1,
    allowed: "all",
    shutdown: false,
    description: "",
    portfast: false,
    bpduguard: false,
    routed: false,
    security: { enabled: false, max: 1, sticky: false, violation: "shutdown", macs: [] },
    speed: "auto",
    duplex: "auto",
  };
}

interface MacEntry {
  port: Port;
  time: number;
  type: "dynamic" | "static" | "secure";
}

interface StpPortInfo {
  state?: Port["stpState"];
  role: "root" | "designated" | "alternate" | "disabled";
  best?: Bpdu & { age: number };
  timer?: { cancel(): void };
  id: number;
}

const DEFAULT_VLANS: Record<number, string> = {
  1: "default",
  1002: "fddi-default",
  1003: "token-ring-default",
  1004: "fddinet-default",
  1005: "trnet-default",
};

export class Switch extends IosDevice {
  readonly kind: DeviceKind;
  readonly model: string;
  override readonly mdi = "mdix" as const;
  override autoMdix = false;
  readonly channels = new Map<number, ChannelPort>();
  private channelTimer?: { cancel(): void };
  readonly layer3: boolean;
  get capabilities() {
    return this.layer3 && this.cfg.ipRouting ? "R S" : "S";
  }
  cfg: SwitchConfig;
  macTable = new Map<string, MacEntry>(); // key `${vlan}|${mac}`
  stp = new Map<Port, StpPortInfo>();
  private vlanTrees = new Map<number, Map<Port, StpPortInfo>>();
  sviMacs = new Map<number, MAC>();
  stack: IpStack;
  routing: RoutingProcesses;
  standby: Standby;
  dhcpServer: DhcpServer;
  readonly snooping = new DhcpSnooping();
  acl: AclEngine;
  private sviIfs = new Map<number, L3If>();
  private routedIfs = new Map<string, L3If>();
  forwardDelay = 15000;
  helloTime = 2000;
  maxAge = 20000;

  // Optional chassis attachment. Reuse the bridge, CAM and STP engines,
  // but terminate SVI traffic on the owning router's IP stack.
  private static readonly modules = new WeakMap<Port, Switch>();
  private embedded?: { stack: IpStack; standby: Standby };
  static fabricFor(port: Port) {
    return port.device instanceof Switch ? port.device : Switch.modules.get(port);
  }

  constructor(id: string, hostname: string, layer3 = false, portCount = 24,
      module?: { ports: Port[]; stack: IpStack; standby: Standby }) {
    super(id, hostname);
    this.layer3 = layer3;
    this.kind = layer3 ? "l3switch" : "switch";
    this.model = layer3 ? "Multilayer Switch 24G" : "Access Switch 24";
    if (module) {
      this.embedded = module;
      for (const port of module.ports) {
        this.ports.push(port);
        Switch.modules.set(port, this);
      }
    } else if (layer3) {
      for (let i = 1; i <= portCount; i++) this.ports.push(new Port(this, `GigabitEthernet1/0/${i}`, `Gi1/0/${i}`, "copper", 1000));
      for (let i = 1; i <= 4; i++) this.ports.push(new Port(this, `GigabitEthernet1/1/${i}`, `Gi1/1/${i}`, "fiber", 1000));
    } else {
      for (let i = 1; i <= portCount; i++) this.ports.push(new Port(this, `FastEthernet0/${i}`, `Fa0/${i}`, "copper", 100));
      for (let i = 1; i <= 2; i++) this.ports.push(new Port(this, `GigabitEthernet0/${i}`, `Gi0/${i}`, "copper", 1000));
    }
    if (!module) this.ports.push(new Port(this, "Console", "Con0", "console", 0));
    this.cfg = this.defaultConfig();
    this.stack = new IpStack(this, false, () => this.l3Interfaces());
    this.stack.dropOnArpMiss = false;
    this.routing = new RoutingProcesses(this, this.stack, () => this.cfg.routing);
    this.routing.ospfSettings = (n) => n.startsWith("Vlan") ? this.cfg.svis[Number(n.slice(4))] : this.cfg.ports[n];
    this.routing.speedOf = (n) => this.port(n)?.oper.speed ?? 100;
    this.dhcpServer = new DhcpServer(this.stack);
    this.standby = new Standby(this.stack, () => this.cfg.standby ?? {});
    this.acl = new AclEngine(() => this.cfg.acls);
    this.stack.hooks.filter = (dir, iface, pkt) => {
      const vlan = Number(iface.name.replace(/^Vlan/, ""));
      const svi = this.cfg.svis[vlan];
      const name = dir === "in" ? svi?.aclIn : svi?.aclOut;
      return name ? this.acl.permits(name, pkt) : true;
    };
    this.stack.hooks.onConflict = (ip, mac, iface) => this.log(`%IP-4-DUPADDR: Duplicate address ${ip} on ${iface.name}, sourced by ${macDotted(mac)}`);
    this.stack.hooks.onBroadcast = (iface, pkt) => {
      const vlan = Number(iface.name.replace(/^Vlan/, ""));
      const helpers = this.cfg.svis[vlan]?.helpers ?? [];
      if (this.cfg.serviceDhcp !== false && helpers.length && this.cfg.ipRouting) relayDhcp(this.stack, iface, pkt, helpers);
    };
    this.stack.udp.set(67, (pkt, udp, iface) => {
      if (udp.data.kind !== "dhcp") return;
      if (relayDhcpReply(this.stack, udp.data)) return;
      this.dhcpServer.handle(iface, pkt, udp.data);
    });
    this.applyConfig();
  }

  defaultConfig(): SwitchConfig {
    const ports: Record<string, SwitchPortConfig> = {};
    for (const p of this.ports) if (p.media !== "console") ports[p.name] = defaultPortConfig();
    return {
      hostname: this.hostname,
      ios: defaultIos(),
      dhcpPools: [],
      dhcpExcluded: [],
      vlans: { ...DEFAULT_VLANS },
      ports,
      svis: { 1: { shutdown: true, description: "", helpers: [] } },
      stp: { enabled: true, priority: 32768, mode: "pvst" },
      ipRouting: false,
      routes: [],
      routing: defaultRouting(),
      vtp: { mode: "server", domain: "" },
      macAging: 300,
      acls: {},
      macs: {},
    };
  }

  portCfg(p: Port | string): SwitchPortConfig {
    const name = typeof p === "string" ? p : p.name;
    let c = this.cfg.ports[name];
    if (!c) c = this.cfg.ports[name] = defaultPortConfig();
    return c;
  }

  override port(name: string): Port | undefined {
    const m = /^(?:po|port-channel)(\d+)$/i.exec(name);
    return m ? this.channels.get(Number(m[1])) : super.port(name);
  }

  override send(port: Port, frame: EthernetFrame) {
    if (port instanceof ChannelPort) port.transmit(frame);
    else super.send(port, frame);
  }

  /** STP, MAC learning and routing see a single port per bundle, even while suspended. */
  forwardingPorts(): Port[] {
    if (!this.channels.size) return this.ports;
    return [...this.ports.filter(p => !this.cfg.ports[p.name]?.channelGroup), ...this.channels.values()];
  }

  portNumber(p: Port) {
    return p instanceof ChannelPort ? this.ports.length + p.group : this.ports.indexOf(p) + 1;
  }

  etherChannels() {
    return [...this.channels.values()].map(port => ({
      group: port.group, port, routed: this.portCfg(port).routed, protocol: port.protocol, members: port.states,
    }));
  }

  private retirePort(p: Port) {
    for (const tree of [this.stp, ...this.vlanTrees.values()]) {
      tree.get(p)?.timer?.cancel();
      tree.delete(p);
    }
    this.routedIfs.delete(p.name);
    for (const [key, entry] of this.macTable) if (entry.port === p && entry.type === "dynamic") this.macTable.delete(key);
  }

  private configureChannels() {
    const members = new Map<number, Port[]>();
    for (const p of this.ports) {
      const c = this.cfg.ports[p.name];
      if (!c?.channelGroup) continue;
      const group = c.channelGroup;
      if (!members.has(group)) members.set(group, []);
      members.get(group)!.push(p);
      const n = "Port-channel" + group;
      const logical = this.cfg.ports[n] ??= { ...defaultPortConfig(), channelInherited: true };
      if (logical.channelInherited && members.get(group)!.length === 1) Object.assign(logical, {
        routed: c.routed, mode: c.mode, accessVlan: c.accessVlan, voiceVlan: c.voiceVlan,
        nativeVlan: c.nativeVlan, allowed: structuredClone(c.allowed), stpCost: c.stpCost,
      });
      if (this.stp.has(p) || this.routedIfs.has(p.name)) this.retirePort(p);
    }
    for (const [g, po] of this.channels) {
      if (this.cfg.ports[po.name]) continue;
      this.retirePort(po);
      this.channels.delete(g);
    }
    for (const n of Object.keys(this.cfg.ports)) {
      const match = /^Port-channel([1-9]|[1-3][0-9]|4[0-8])$/.exec(n);
      if (!match) continue;
      const g = Number(match[1]);
      let po = this.channels.get(g);
      if (!po) this.channels.set(g, po = new ChannelPort(this, g));
      po.members = members.get(g) ?? [];
      if (this.cfg.macs[n]) po.mac = this.cfg.macs[n];
      po.refresh();
      this.mirrorMembers(po);
    }
    this.scheduleChannels();
  }

  private scheduleChannels(delay = 10) {
    if (this.channelTimer || !this.channels.size || !this.powered || !this.net) return;
    this.channelTimer = this.schedule(delay, () => {
      this.channelTimer = undefined;
      this.refreshChannels();
      for (const po of this.channels.values()) po.hello();
      this.scheduleChannels(CHANNEL_PERIOD);
    });
  }

  private mirrorMembers(po: ChannelPort) {
    for (const m of po.states) m.port.stpState = m.state === "P" ? (this.portCfg(po).routed ? "forwarding" : po.stpState)
      : m.state === "s" || m.state === "H" ? "blocking" : "disabled";
  }

  refreshChannels() {
    let changed = false;
    for (const po of this.channels.values()) {
      if (po.refresh()) changed = true;
      this.mirrorMembers(po);
    }
    if (changed && this.net && this.powered) {
      this.recomputeStp();
      this.routing.linkChanged();
    }
  }

  /** Effective operational mode, resolving dynamic auto/desirable negotiation. */
  opMode(p: Port): "access" | "trunk" | "routed" {
    const c = this.portCfg(p);
    if (this.layer3 && c.routed) return "routed";
    if (c.mode === "dynamic") {
      // Dynamic ports become trunks when the peer is a switch with a trunk port.
      const peer = p.peer;
      const neighbor = peer && Switch.fabricFor(peer);
      if (peer && neighbor) {
        const pc = neighbor.portCfg(peer);
        if (pc.mode === "trunk") return "trunk";
      }
      return "access";
    }
    return c.mode;
  }

  override trunkNative(p: Port): number | undefined {
    return this.opMode(p) === "trunk" ? this.portCfg(p).nativeVlan : undefined;
  }

  vlanAllowed(p: Port, vlan: number): boolean {
    const c = this.portCfg(p);
    if (!(vlan in this.cfg.vlans)) return false;
    return c.allowed === "all" || c.allowed.includes(vlan);
  }

  /** VLANs a port carries. */
  portVlans(p: Port): number[] {
    const mode = this.opMode(p);
    if (mode === "routed") return [];
    const c = this.portCfg(p);
    if (mode === "access") return [c.accessVlan, ...(c.voiceVlan ? [c.voiceVlan] : [])];
    return Object.keys(this.cfg.vlans)
      .map(Number)
      .filter((v) => this.vlanAllowed(p, v));
  }

  override portPhysicallyUp(p: Port) {
    if (p.media === "console") return true;
    const c = this.portCfg(p);
    return !c.shutdown && !c.errDisabled;
  }

  // --- configuration application --------------------------------------------

  applyConfig() {
    this.hostname = this.cfg.hostname;
    this.autoMdix = this.cfg.autoMdix ?? false;
    for (const p of this.ports) {
      if (p.media === "console") continue;
      if (p.name.startsWith("GigabitEthernet") && this.cfg.fastEthernetPorts?.includes(p.name)) p.speed = 100;
      if (this.layer3 && p.name.startsWith("GigabitEthernet1/1/"))
        p.media = this.cfg.copperUplinks?.includes(p.name) ? "copper" : "fiber";
      const c = this.portCfg(p);
      p.adminUp = !c.shutdown;
      p.description = c.description;
      p.speedSetting = c.speed === "auto" ? "auto" : (Number(c.speed) as 10 | 100 | 1000);
      p.duplexSetting = c.duplex;
      p.autoMdix = c.autoMdix;
      p.mtu = this.cfg.mtu ?? 1500;
      if (this.cfg.macs[p.name]) p.mac = this.cfg.macs[p.name];
    }
    this.dhcpServer.pools = this.cfg.dhcpPools;
    this.dhcpServer.excluded = this.cfg.dhcpExcluded;
    this.dhcpServer.enabled = this.layer3 && this.cfg.serviceDhcp !== false;
    this.configureChannels();
    this.snooping.configure(this);
    this.stack.forwarding = this.layer3 && this.cfg.ipRouting;
    this.stack.defaultGateway = !this.stack.forwarding && this.cfg.defaultGateway && isValidIp(this.cfg.defaultGateway) ? this.cfg.defaultGateway : undefined;
    this.stack.staticRoutes = this.layer3 ? this.cfg.routes : [];
    this.routing.apply();
  }

  sviBaseMac(vlan: number): MAC {
    let m = this.sviMacs.get(vlan);
    if (!m) {
      const base = this.ports[0].mac.split(":");
      base[5] = ((parseInt(base[5], 16) + 0x40 + vlan) & 255).toString(16).padStart(2, "0");
      base[4] = ((parseInt(base[4], 16) + 0x80) & 255).toString(16).padStart(2, "0");
      m = base.join(":");
      this.sviMacs.set(vlan, m);
    }
    return m;
  }

  sviUp(vlan: number): boolean {
    const s = this.cfg.svis[vlan];
    if (!s || s.shutdown || !(vlan in this.cfg.vlans)) return false;
    return this.forwardingPorts().some((p) => p.media !== "console" && p.isUp && this.stpStateFor(p, vlan) === "forwarding" && this.portVlans(p).includes(vlan));
  }

  l3Interfaces(): L3If[] {
    const out: L3If[] = [];
    for (const [k] of Object.entries(this.cfg.svis)) {
      const vlan = Number(k);
      let i = this.sviIfs.get(vlan);
      if (!i) {
        const self = this;
        i = {
          name: `Vlan${vlan}`,
          get ip() {
            const s = self.cfg.svis[vlan];
            return s && isValidIp(s.ip) ? s.ip : undefined;
          },
          get mask() {
            const s = self.cfg.svis[vlan];
            return s && isValidMask(s.mask) ? s.mask : undefined;
          },
          get mac() {
            return self.cfg.svis[vlan]?.mac ?? self.sviBaseMac(vlan);
          },
          isUp: () => this.sviUp(vlan),
          output: (f) => this.sviOutput(vlan, f),
        };
        this.sviIfs.set(vlan, i);
      }
      out.push(i);
    }
    if (this.layer3) {
      for (const p of this.forwardingPorts()) {
        const c = this.cfg.ports[p.name];
        if (!c?.routed) continue;
        let i = this.routedIfs.get(p.name);
        if (!i) {
          const self = this;
          i = {
            name: p.name,
            get ip() {
              const cc = self.cfg.ports[p.name];
              return cc && isValidIp(cc.ip) ? cc.ip : undefined;
            },
            get mask() {
              const cc = self.cfg.ports[p.name];
              return cc && isValidMask(cc.mask) ? cc.mask : undefined;
            },
            get mac() {
              return p.mac;
            },
            isUp: () => p.isUp && !!self.cfg.ports[p.name]?.routed,
            output: (f) => this.send(p, f),
          };
          this.routedIfs.set(p.name, i);
        }
        out.push(i);
      }
    }
    return out;
  }

  override mgmtIp() {
    for (const i of this.l3Interfaces()) if (i.ip && i.isUp()) return i.ip;
    return undefined;
  }

  // --- forwarding -----------------------------------------------------------

  override receive(port: Port, frame: EthernetFrame) {
    if (port.media === "console") return;
    const group = this.portCfg(port).channelGroup;
    if (frame.payload.kind === "channel") {
      if (group) this.channels.get(group)?.receiveControl(port, frame.payload);
      return;
    }
    if (group && frame.dst !== LLDP_MAC) {
      const po = this.channels.get(group);
      if (!po || !po.active.includes(port)) {
        this.drop(frame, "EtherChannel member is suspended");
        return;
      }
      po.stats.inPackets++;
      po.stats.inBytes += frameBytes(frame);
      if (frame.dst === BROADCAST_MAC) po.stats.inBroadcasts++;
      port = po;
    }
    if (frame.dst === STP_MAC) {
      if (frame.payload.kind === "bpdu") this.handleBpdu(port, frame.payload, frame.vlan);
      return;
    }
    if (frame.dst === LLDP_MAC) {
      this.handleLldp(port, frame);
      return;
    }
    const mode = this.opMode(port);
    if (mode === "routed") {
      const i = this.routedIfs.get(port.name);
      if (i) this.stack.receive(i, frame);
      return;
    }
    const c = this.portCfg(port);
    let vlan: number;
    if (mode === "access") {
      if (frame.vlan !== undefined && frame.vlan !== c.voiceVlan) {
        this.drop(frame, "Tagged frame received on access port");
        return;
      }
      vlan = frame.vlan ?? c.accessVlan;
    } else {
      vlan = frame.vlan ?? c.nativeVlan;
      if (!this.vlanAllowed(port, vlan)) {
        this.drop(frame, `VLAN ${vlan} not allowed on trunk ${port.short}`);
        return;
      }
    }
    if (!(vlan in this.cfg.vlans)) {
      this.drop(frame, `VLAN ${vlan} does not exist`);
      return;
    }
    const state = this.stpStateFor(port, vlan);
    if (state !== "forwarding" && state !== "learning") {
      this.drop(frame, `Port ${port.short} is in spanning-tree ${state} state`);
      return;
    }
    if (!this.checkSecurity(port, frame.src)) {
      this.drop(frame, `Port security violation on ${port.short}`);
      return;
    }
    // Learn.
    if (!isBroadcastOrMulticast(frame.src)) {
      const key = `${vlan}|${frame.src}`;
      const prev = this.macTable.get(key);
      if (!prev || prev.type === "dynamic") this.macTable.set(key, { port, time: this.net?.time ?? 0, type: "dynamic" });
    }
    if (state === "learning") return;
    const reason = this.snooping.inspect(vlan, port.name, !!c.dhcpSnoopingTrust, frame, this.net?.time ?? 0);
    if (reason) return this.drop(frame, reason);
    const inner: EthernetFrame = frame.vlan !== undefined ? { ...frame, vlan: undefined } : frame;
    // To the switch itself?
    const svi = this.cfg.svis[vlan] && this.sviIfs.get(vlan);
    const owner = this.embedded ?? this;
    const toSelf = svi && (frame.dst === svi.mac || owner.standby.accepts(svi, frame.dst) || this.ports.some((p) => p.mac === frame.dst));
    if (toSelf) {
      if (svi.isUp()) owner.stack.receive(svi, { ...inner, dst: svi.mac });
      return;
    }
    if (isBroadcastOrMulticast(frame.dst) && svi && svi.isUp()) owner.stack.receive(svi, inner);
    this.forwardInVlan(vlan, inner, port);
  }

  private forwardInVlan(vlan: number, frame: EthernetFrame, ingress?: Port) {
    const now = this.net?.time ?? 0;
    if (!isBroadcastOrMulticast(frame.dst)) {
      const e = this.macTable.get(`${vlan}|${frame.dst}`);
      if (e && (e.type !== "dynamic" || now - e.time < this.cfg.macAging * 1000)) {
        if (e.port === ingress) {
          this.drop(frame, "Destination is on the ingress port (filtered)");
          return;
        }
        this.egress(e.port, vlan, frame);
        return;
      }
    }
    for (const p of this.forwardingPorts()) {
      if (p === ingress || p.media === "console" || !p.isUp) continue;
      if (!this.portVlans(p).includes(vlan)) continue;
      this.egress(p, vlan, frame);
    }
  }

  private egress(p: Port, vlan: number, frame: EthernetFrame) {
    if (this.stpStateFor(p, vlan) !== "forwarding") return;
    const mode = this.opMode(p);
    if (mode === "routed") return;
    const c = this.portCfg(p);
    if (mode === "access") {
      if (vlan === c.voiceVlan) return this.send(p, { ...frame, vlan });
      if (vlan !== c.accessVlan) return;
      return this.send(p, frame.vlan === undefined ? frame : { ...frame, vlan: undefined });
    }
    if (!this.vlanAllowed(p, vlan)) return;
    this.send(p, vlan === c.nativeVlan ? { ...frame, vlan: undefined } : { ...frame, vlan });
  }

  private sviOutput(vlan: number, frame: EthernetFrame) {
    this.snooping.inspect(vlan, "Vlan" + vlan, true, frame, this.net?.time ?? 0);
    this.forwardInVlan(vlan, frame);
  }

  private checkSecurity(port: Port, src: MAC): boolean {
    const c = this.portCfg(port);
    const s = c.security;
    if (!s.enabled || this.opMode(port) !== "access") return true;
    if (s.macs.includes(src)) return true;
    if (s.macs.length < s.max) {
      s.macs.push(src);
      return true;
    }
    if (s.violation === "shutdown") {
      c.errDisabled = "psecure-violation";
      this.log(`%PM-4-ERR_DISABLE: psecure-violation error detected on ${port.name}, putting ${port.name} in err-disable state`);
      this.log(`%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address ${macDotted(src)} on port ${port.name}.`);
      if (port.link) this.net?.linkChanged(port.link);
    }
    return false;
  }

  // --- spanning tree ----------------------------------------------------------

  bridgeId(vlan = 0): string {
    const cfg = this.cfg.stp;
    const priority = cfg.vlanPriorities?.[vlan] ?? cfg.priority;
    return `${priority + (vlan || 1)}.${macDotted(cfg.bridgeMac ?? this.ports[0].mac)}`;
  }

  private bidKey(id: string): string {
    const [pri, mac] = id.split(".", 2).length === 2 ? [id.split(".")[0], id.slice(id.indexOf(".") + 1)] : ["0", id];
    return pri.padStart(6, "0") + mac;
  }

  private portCost(p: Port): number {
    const c = this.portCfg(p);
    if (c.stpCost) return c.stpCost;
    return p.speed >= 1000 ? 4 : p.speed >= 100 ? 19 : 100;
  }

  // VLAN 0 is the legacy tree. Only imported switches with explicit PVST
  // instances need additional state on inter-switch segments. Hosts and APs
  // cannot send BPDUs and keep the physical port's ordinary transition timer.
  private interSwitch(p: Port) {
    const peer = p.peer?.device;
    return (!!p.peer && !!Switch.fabricFor(p.peer)) || peer?.kind === "hub";
  }

  private instances() {
    return [0, ...Object.keys(this.cfg.stp.vlanPriorities ?? {}).map(Number).filter(v => v > 0 && v <= 4094 && v in this.cfg.vlans).slice(0, 64)];
  }

  stpStateFor(p: Port, vlan: number) {
    if (this.cfg.stp.vlanPriorities?.[vlan] === undefined || !this.interSwitch(p)) return p.stpState;
    return this.vlanTrees.get(vlan)?.get(p)?.state ?? "disabled";
  }

  private carries(p: Port, vlan: number) {
    return this.opMode(p) === "trunk" ? this.vlanAllowed(p, vlan) : this.portCfg(p).accessVlan === vlan;
  }

  private stpPorts(vlan = 0): Port[] {
    return this.forwardingPorts().filter((p) => p.media !== "console" && this.opMode(p) !== "routed"
      && (!vlan || (this.interSwitch(p) && this.carries(p, vlan))));
  }

  /** Compares BPDU vectors; negative if a is better. */
  private cmpVec(a: { rootId: string; rootCost: number; bridgeId: string; portId: number }, b: { rootId: string; rootCost: number; bridgeId: string; portId: number }) {
    const ra = this.bidKey(a.rootId);
    const rb = this.bidKey(b.rootId);
    if (ra !== rb) return ra < rb ? -1 : 1;
    if (a.rootCost !== b.rootCost) return a.rootCost - b.rootCost;
    const ba = this.bidKey(a.bridgeId);
    const bb = this.bidKey(b.bridgeId);
    if (ba !== bb) return ba < bb ? -1 : 1;
    return a.portId - b.portId;
  }

  rootInfo(vlan = 0): { rootId: string; rootCost: number; rootPort?: Port } {
    const now = this.net?.time ?? 0;
    const tree = vlan ? this.vlanTrees.get(vlan) : this.stp;
    const self = this.bridgeId(vlan);
    let best: { rootId: string; rootCost: number; bridgeId: string; portId: number } = { rootId: self, rootCost: 0, bridgeId: self, portId: 0 };
    let rootPort: Port | undefined;
    for (const p of this.stpPorts(vlan)) {
      const info = tree?.get(p);
      const b = info?.best;
      if (!info || !b || !p.isUp || now - b.age > this.maxAge) continue;
      const vec = { rootId: b.rootId, rootCost: b.rootCost + this.portCost(p), bridgeId: b.bridgeId, portId: b.portId };
      if (this.cmpVec(vec, best) < 0 && this.bidKey(b.rootId) < this.bidKey(self)) {
        best = vec;
        rootPort = p;
      } else if (rootPort && this.cmpVec(vec, best) === 0 && info.id < tree!.get(rootPort)!.id) {
        rootPort = p;
      }
    }
    return { rootId: best.rootId, rootCost: rootPort ? best.rootCost : 0, rootPort };
  }

  private recomputeStp(vlan?: number) {
    if (vlan === undefined) {
      for (const v of this.instances()) this.recomputeStp(v);
      return;
    }
    if (!this.cfg.stp.enabled) {
      for (const p of this.stpPorts(vlan)) {
        this.setStpState(p, p.isUp ? "forwarding" : "disabled", vlan);
        const info = this.stpInfo(p, vlan);
        info.role = p.isUp ? "designated" : "disabled";
      }
      return;
    }
    const now = this.net?.time ?? 0;
    const { rootId, rootCost, rootPort } = this.rootInfo(vlan);
    const myBid = this.bridgeId(vlan);
    for (const p of this.stpPorts(vlan)) {
      const info = this.stpInfo(p, vlan);
      if (!p.isUp) {
        info.role = "disabled";
        info.timer?.cancel();
        info.best = undefined;
        this.setStpState(p, "disabled", vlan);
        continue;
      }
      let role: StpPortInfo["role"];
      if (p === rootPort) role = "root";
      else {
        const b = info.best && now - info.best.age <= this.maxAge ? info.best : undefined;
        const mine = { rootId, rootCost, bridgeId: myBid, portId: info.id };
        role = !b || this.cmpVec(mine, b) < 0 ? "designated" : "alternate";
      }
      const prevRole = info.role;
      info.role = role;
      if (role === "alternate") {
        this.setStpState(p, "blocking", vlan);
      } else if (prevRole !== role || this.stpStateFor(p, vlan) === "disabled" || this.stpStateFor(p, vlan) === "blocking") {
        if (this.stpStateFor(p, vlan) !== "forwarding" || prevRole === "alternate" || prevRole === "disabled") this.beginTransition(p, vlan);
      }
    }
  }

  private stpInfo(p: Port, vlan: number): StpPortInfo {
    if (vlan && !this.vlanTrees.has(vlan)) this.vlanTrees.set(vlan, new Map());
    const tree = vlan ? this.vlanTrees.get(vlan)! : this.stp;
    let i = tree.get(p);
    if (!i) {
      i = { role: "disabled", id: 128 * 256 + this.portNumber(p) };
      tree.set(p, i);
    }
    return i;
  }

  private beginTransition(p: Port, vlan: number) {
    const info = this.stpInfo(p, vlan);
    info.timer?.cancel();
    const c = this.portCfg(p);
    if (c.portfast && this.opMode(p) === "access") {
      this.setStpState(p, "forwarding", vlan);
      return;
    }
    const fast = this.cfg.stp.mode === "rapid-pvst";
    const fd = fast ? Math.min(this.forwardDelay, 1500) : this.forwardDelay;
    this.setStpState(p, "listening", vlan);
    info.timer = this.schedule(fd, () => {
      if (info.role === "alternate" || !p.isUp) return;
      this.setStpState(p, "learning", vlan);
      info.timer = this.schedule(fd, () => {
        if (info.role === "alternate" || !p.isUp) return;
        this.setStpState(p, "forwarding", vlan);
      });
    });
  }

  private setStpState(p: Port, s: Port["stpState"], vlan: number) {
    const old = this.stpStateFor(p, vlan);
    if (old === s) return;
    const wasForwarding = old === "forwarding";
    if (vlan) this.stpInfo(p, vlan).state = s;
    else {
      p.stpState = s;
      if (p instanceof ChannelPort) this.mirrorMembers(p);
    }
    if (wasForwarding && s !== "forwarding") {
      for (const [k, e] of this.macTable) if (e.port === p && e.type === "dynamic" && (!vlan || k.startsWith(vlan + "|"))) this.macTable.delete(k);
    }
    if (p.link) this.net?.emit({ type: "link", link: p.link });
  }

  private sendBpdus(vlan?: number) {
    if (!this.cfg.stp.enabled) return;
    if (vlan === undefined) {
      for (const v of this.instances()) this.sendBpdus(v);
      return;
    }
    const { rootId, rootCost } = this.rootInfo(vlan);
    for (const p of this.stpPorts(vlan)) {
      if (!p.isUp) continue;
      const info = this.stpInfo(p, vlan);
      if (info.role !== "designated") continue;
      const bpdu: Bpdu = { kind: "bpdu", rootId, rootCost, bridgeId: this.bridgeId(vlan), portId: info.id };
      this.send(p, { uid: nextUid(), src: p.mac, dst: STP_MAC, type: "stp", payload: bpdu, vlan: vlan || undefined });
    }
  }

  private handleBpdu(p: Port, b: Bpdu, vlan = 0) {
    if (!this.cfg.stp.enabled || this.opMode(p) === "routed") return;
    if (vlan && (this.cfg.stp.vlanPriorities?.[vlan] === undefined || !this.carries(p, vlan))) return;
    const c = this.portCfg(p);
    if (c.bpduguard && c.portfast) {
      c.errDisabled = "bpduguard";
      this.log(`%SPANTREE-2-BLOCK_BPDUGUARD: Received BPDU on port ${p.name} with BPDU Guard enabled. Disabling port.`);
      this.log(`%PM-4-ERR_DISABLE: bpduguard error detected on ${p.name}, putting ${p.name} in err-disable state`);
      if (p.link) this.net?.linkChanged(p.link);
      return;
    }
    const info = this.stpInfo(p, vlan);
    const prevRoot = this.rootInfo(vlan).rootId;
    info.best = { ...b, age: this.net?.time ?? 0 };
    this.recomputeStp(vlan);
    const nowRoot = this.rootInfo(vlan);
    if (nowRoot.rootId !== prevRoot || nowRoot.rootPort === p) {
      // Relay superior information promptly instead of waiting for the hello.
      if (nowRoot.rootId !== prevRoot) this.sendBpdus(vlan);
    }
  }

  // --- lifecycle --------------------------------------------------------------

  override start() {
    if (!this.embedded) super.start();
    this.refreshChannels();
    this.scheduleChannels();
    for (const p of this.stpPorts()) {
      const info = this.stpInfo(p, 0);
      info.role = "disabled";
      p.stpState = "disabled";
    }
    this.recomputeStp();
    this.every(this.helloTime, () => {
      this.recomputeStp();
      this.sendBpdus();
    });
    if (!this.embedded) {
      this.routing.start();
      this.standby.start();
    }
  }

  override stop() {
    super.stop();
    this.macTable.clear();
    this.channelTimer?.cancel();
    this.channelTimer = undefined;
    for (const tree of this.vlanTrees.values()) for (const info of tree.values()) info.timer?.cancel();
    this.vlanTrees.clear();
    for (const po of this.channels.values()) po.reset();
    for (const i of this.stp.values()) {
      i.timer?.cancel();
      i.best = undefined;
    }
    this.stack.reset();
    this.standby.stop();
    this.dhcpServer.reset();
    this.snooping.reset();
    this.routing.stop();
  }

  override onLinkChange(port: Port) {
    if (!this.embedded) super.onLinkChange(port);
    if (port.media === "console") return;
    const group = this.portCfg(port).channelGroup;
    if (group) this.refreshChannels();
    if (!port.isUp) {
      this.snooping.forgetPort(port.name);
      for (const [k, e] of this.macTable) if (e.port === port && e.type === "dynamic") this.macTable.delete(k);
      for (const tree of [this.stp, ...this.vlanTrees.values()]) {
        const info = tree.get(port);
        if (info) {
          info.best = undefined;
          info.timer?.cancel();
          info.role = "disabled";
          info.state = "disabled";
        }
      }
    }
    if (this.net) {
      this.recomputeStp();
      if (port.isUp) this.schedule(5, () => this.sendBpdus());
    }
    this.routing.linkChanged();
  }

  // --- persistence ------------------------------------------------------------

  serializeRunning(): DeviceConfig {
    const macs: Record<string, MAC> = {};
    for (const p of this.ports) macs[p.name] = p.mac;
    for (const po of this.channels.values()) macs[po.name] = po.mac;
    return structuredClone({ ...this.cfg, hostname: this.hostname, ios: this.ios, macs });
  }

  loadRunning(cfg: DeviceConfig) {
    this.snooping.reset();
    for (const po of this.channels.values()) po.reset();
    const base = this.defaultConfig();
    const c = cfg as Partial<SwitchConfig>;
    this.cfg = {
      ...base,
      ...structuredClone(c),
      ports: { ...base.ports },
      routing: { ...base.routing, ...(c.routing ?? {}) },
    } as SwitchConfig;
    for (const [k, v] of Object.entries(c.ports ?? {})) this.cfg.ports[k] = { ...defaultPortConfig(), ...v, security: { ...defaultPortConfig().security, ...(v.security ?? {}) } };
    if (c.ios) this.ios = { ...defaultIos(), ...structuredClone(c.ios) };
    if (c.macs) for (const p of this.ports) if (c.macs[p.name]) p.mac = c.macs[p.name];
    this.sviMacs.clear();
    this.sviIfs.clear();
    this.routedIfs.clear();
    this.applyConfig();
  }

  factoryReset() {
    this.snooping.reset();
    this.cfg = { ...this.defaultConfig(), copperUplinks: this.cfg.copperUplinks, fastEthernetPorts: this.cfg.fastEthernetPorts };
    this.ios = defaultIos();
    this.hostname = this.layer3 ? "Switch" : "Switch";
    this.cfg.hostname = this.hostname;
    this.sviIfs.clear();
    this.routedIfs.clear();
    this.applyConfig();
  }

  macTableEntries(): { vlan: number; mac: MAC; type: string; port: string }[] {
    const now = this.net?.time ?? 0;
    const out: { vlan: number; mac: MAC; type: string; port: string }[] = [];
    for (const [k, e] of this.macTable) {
      if (e.type === "dynamic" && now - e.time >= this.cfg.macAging * 1000) continue;
      const [v, mac] = k.split("|");
      out.push({ vlan: Number(v), mac, type: e.type.toUpperCase(), port: e.port.short });
    }
    return out.sort((a, b) => a.vlan - b.vlan || a.port.localeCompare(b.port, undefined, { numeric: true }));
  }

  clearMacTable() {
    for (const [k, e] of this.macTable) if (e.type === "dynamic") this.macTable.delete(k);
  }

  /** Re-enables an err-disabled port (shutdown/no shutdown). */
  clearErrDisable(p: Port) {
    const c = this.portCfg(p);
    if (c.errDisabled) {
      c.errDisabled = undefined;
      if (c.security.enabled && !c.security.sticky) c.security.macs = [];
    }
  }
}

// ---------------------------------------------------------------------------

/** A hub repeats every frame out of every other port. */
export class Hub extends Device {
  readonly kind = "hub" as const;
  readonly model = "Hub 8";
  override readonly mdi = "mdix" as const;
  /** Total collisions seen on this collision domain. */
  collisions = 0;
  private busyUntil = 0;
  constructor(id: string, hostname: string) {
    super(id, hostname);
    for (let i = 0; i < 8; i++) {
      const p = new Port(this, `Port${i}`, `P${i}`, "copper", 10);
      p.halfOnly = true;
      p.mtu = 65535; // a repeater does not look at frame size
      this.ports.push(p);
    }
  }
  override receive(port: Port, frame: EthernetFrame) {
    const now = this.net?.time ?? 0;
    if (now < this.busyUntil) {
      // Shared medium already carrying a frame: CSMA/CD collision. Both
      // senders see it, jam, back off a random time and try again.
      this.collisions++;
      port.stats.collisions++;
      if (port.peer) port.peer.stats.collisions++;
      this.schedule(0.05 + Math.random() * 0.4, () => this.receive(port, frame));
      return;
    }
    // 10 Mbps: 0.8 µs per byte on the wire.
    this.busyUntil = now + (frameBytes(frame) * 8) / 10000;
    for (const p of this.ports) if (p !== port && p.isUp) this.send(p, frame);
  }
  override serialize(): DeviceConfig {
    return { hostname: this.hostname, macs: this.ports.map((p) => p.mac) };
  }
  override load(cfg: DeviceConfig) {
    if (typeof cfg.hostname === "string") this.hostname = cfg.hostname;
  }
}

export { BROADCAST_MAC };
