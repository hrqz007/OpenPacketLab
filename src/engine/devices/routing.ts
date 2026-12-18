// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Dynamic routing: RIPv2 and OSPF (single LSDB, point-to-point and broadcast
// segments), plus EIGRP (simplified distance vector with composite metric).

import { classfulMask, inNetwork, ipToInt, matchesWildcard, maskToPrefix, networkOf, wildcardToMask } from "../addr";
import type { IpStack, L3If, Route } from "../ipstack";
import type { Device } from "../network";
import { nextIpId, type EigrpPacket, type Ipv4Packet, type OspfLsa, type OspfPacket, type RipMessage } from "../packets";

export interface RipConfig {
  maximumPaths?: number;
  version: 1 | 2;
  networks: string[];
  passive: string[];
  autoSummary: boolean;
  defaultOriginate: boolean;
  redistributeStatic: boolean;
  redistributeConnected: boolean;
}

export interface OspfConfig {
  maximumPaths?: number;
  passiveDefault?: boolean;
  activeExceptions?: string[];
  pid: number;
  routerId?: string;
  networks: { network: string; wildcard: string; area: number }[];
  passive: string[];
  defaultOriginate: boolean;
  refBandwidth: number; // Mbps
}

/** Interface-level OSPF participation takes precedence over network statements. */
export interface OspfInterfaceSettings {
  ospf?: { pid: number; area: number };
  ospfCost?: number;
  ospfHello?: number;
  ospfDead?: number;
  bandwidth?: number; // kilobits per second, distinct from the wire speed
}

type Rejection = "area" | "mask" | "subnet" | "timers" | "duplicateRouterId";
interface RejectedHello {
  reason: Rejection;
  iface: string;
  rid: string;
  src: string;
  expires: number;
}

export interface EigrpConfig {
  asn: number;
  routerId?: string;
  networks: { network: string; wildcard?: string }[];
  passive: string[];
  autoSummary: boolean;
  redistributeStatic: boolean;
}

export interface RoutingConfig {
  rip?: RipConfig;
  ospf?: OspfConfig;
  eigrp?: EigrpConfig;
}

export function defaultRouting(): RoutingConfig {
  return {};
}

export function defaultRip(): RipConfig {
  return { version: 1, networks: [], passive: [], autoSummary: true, defaultOriginate: false, redistributeStatic: false, redistributeConnected: false };
}

export function defaultOspf(pid: number): OspfConfig {
  return { pid, networks: [], passive: [], defaultOriginate: false, refBandwidth: 100 };
}

export function defaultEigrp(asn: number): EigrpConfig {
  return { asn, networks: [], passive: [], autoSummary: false, redistributeStatic: false };
}

// Lab profile defaults. The installation limit does not change the SPF graph.
export const OSPF_DEFAULT_PATHS = 6;
export const RIP_DEFAULT_PATHS = 4;

function byHop(a: Route, b: Route) {
  return ipToInt(a.nextHop!) - ipToInt(b.nextHop!) || a.iface!.localeCompare(b.iface!);
}

const RIP_GROUP = "224.0.0.9";
const OSPF_GROUP = "224.0.0.5";
const EIGRP_GROUP = "224.0.0.10";

interface OspfNeighbor {
  area: number;
  rid: string;
  ip: string;
  iface: string;
  state: "INIT" | "2WAY" | "FULL";
  lastHello: number;
  priority: number;
  fullSince: number;
  hello: number;
  dead: number;
  mask?: string;
  localIp: string;
}

interface EigrpNeighbor {
  ip: string;
  iface: string;
  lastHello: number;
  uptime: number;
  routes: NonNullable<EigrpPacket["routes"]>;
}

/** Bandwidth (kbps) and delay (tens of µs) used for the EIGRP metric. */
function eigrpIfMetric(speedMbps: number) {
  const bw = speedMbps > 0 ? speedMbps * 1000 : 1544;
  const delay = speedMbps >= 1000 ? 1 : speedMbps >= 100 ? 10 : speedMbps >= 10 ? 100 : 2000;
  return { bw, delay };
}

export class RoutingProcesses {
  /** All best OSPF first hops before the per-prefix installation limit. */
  ospfCandidates: Route[] = [];
  private ripTrigger?: { cancel(): void };
  private ripCandidates = new Map<string, Route>();
  private ripAdvertised = new Map<string, RipMessage["routes"]>();
  ospfNeighbors = new Map<string, OspfNeighbor>(); // key iface|rid
  ospfSettings: (name: string) => OspfInterfaceSettings | undefined = () => undefined;
  private rejectedHellos = new Map<string, RejectedHello>();
  private helloDue = new Map<string, number>();
  private helloTimer?: { cancel(): void };
  lsdb = new Map<string, OspfLsa>();
  private ospfIfSig = "";
  private ospfSeq = 1;
  private spfPending?: { cancel(): void };
  eigrpNeighbors = new Map<string, EigrpNeighbor>(); // key iface|ip
  private running = false;
  /** Interface speed lookup supplied by the owning device. */
  speedOf: (iface: string) => number = () => 100;

  constructor(
    private dev: Device,
    private stack: IpStack,
    private cfg: () => RoutingConfig,
  ) {
    stack.udp.set(520, (pkt, udp, iface) => {
      if (udp.data.kind === "rip") this.onRip(iface, pkt, udp.data);
    });
    stack.hooks.onProtocol = (iface, pkt) => this.onOspfOrEigrp(iface, pkt);
  }

  get now() {
    return this.dev.net?.time ?? 0;
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.dev.every(30000, () => this.ripPeriodic(), 2000);
    this.dev.every(1000, () => this.ripAge());
    this.dev.every(5000, () => this.eigrpHello(), 200);
    this.apply();
  }

  stop() {
    this.running = false;
    this.spfPending?.cancel();
    this.spfPending = undefined;
    this.ripCandidates.clear();
    this.ripAdvertised.clear();
    this.ripTrigger?.cancel();
    this.ripTrigger = undefined;
    this.ospfIfSig = "";
    this.helloTimer?.cancel();
    this.helloDue.clear();
    this.rejectedHellos.clear();
    this.ospfCandidates = [];
    this.stack.dynamic.set("rip", []);
    this.stack.dynamic.set("ospf", []);
    this.stack.dynamic.set("eigrp", []);
    this.ospfNeighbors.clear();
    this.lsdb.clear();
    this.eigrpNeighbors.clear();
  }

  /** Called after configuration changes. */
  apply() {
    const c = this.cfg();
    if (c.rip) {
      this.stack.groups.add(RIP_GROUP);
      this.selectRip();
    } else {
      this.ripCandidates.clear();
      this.ripAdvertised.clear();
      this.stack.groups.delete(RIP_GROUP);
      this.stack.dynamic.set("rip", []);
    }
    if (c.ospf && this.stack.forwarding) this.stack.groups.add(OSPF_GROUP);
    else {
      this.helloTimer?.cancel();
      this.helloDue.clear();
      this.rejectedHellos.clear();
      this.stack.groups.delete(OSPF_GROUP);
      this.ospfCandidates = [];
      this.stack.dynamic.set("ospf", []);
      this.ospfNeighbors.clear();
      this.lsdb.clear();
    }
    if (c.eigrp) this.stack.groups.add(EIGRP_GROUP);
    else {
      this.stack.groups.delete(EIGRP_GROUP);
      this.stack.dynamic.set("eigrp", []);
      this.eigrpNeighbors.clear();
    }
    if (!this.running || !this.dev.net) return;
    if (c.rip) this.triggerRip();
    if (c.ospf && this.stack.forwarding) {
      this.scheduleHello(50, true);
      this.originateLsa();
    }
    if (c.eigrp) this.dev.schedule(50, () => this.eigrpHello());
  }

  linkChanged() {
    if (!this.running) return;
    const c = this.cfg();
    if (c.rip) {
      this.selectRip();
      this.triggerRip();
    }
    if (c.ospf && this.stack.forwarding) {
      const up = new Set(this.stack.activeIfs().map((i) => i.name));
      for (const [k, n] of this.ospfNeighbors) if (!up.has(n.iface)) this.ospfNeighbors.delete(k);
      this.originateLsa();
      this.scheduleHello(50);
    }
    if (c.eigrp) {
      const up = new Set(this.stack.activeIfs().map((i) => i.name));
      for (const [k, n] of this.eigrpNeighbors) if (!up.has(n.iface)) this.eigrpNeighbors.delete(k);
      this.eigrpCompute();
      this.dev.schedule(20, () => this.eigrpUpdate());
    }
  }

  // ---------------------------------------------------------------- RIP

  private ripIfs(): L3If[] {
    const c = this.cfg().rip;
    if (!c) return [];
    return this.stack.activeIfs().filter((i) =>
      c.networks.some((n) => inNetwork(i.ip!, n, classfulMask(n)) || inNetwork(i.ip!, n, classfulMask(i.ip!))),
    );
  }

  private triggerRip() {
    if (this.ripTrigger) return;
    this.ripTrigger = this.dev.schedule(800 + Math.random() * 400, () => {
      this.ripTrigger = undefined;
      this.ripSend();
    });
  }

  private ripPeriodic() {
    if (this.cfg().rip) this.ripSend();
  }

  private ripSend() {
    const c = this.cfg().rip;
    if (!c) return;
    const ifs = this.ripIfs();
    const learned = this.stack.dynamic.get("rip") ?? [];
    for (const out of ifs) {
      if (c.passive.includes(out.name)) continue;
      const routes: RipMessage["routes"] = [];
      const seen = new Map<string, number>();
      const add = (network: string, mask: string, metric: number) => {
        let net = network;
        let m = mask;
        if (c.autoSummary || c.version === 1) {
          const cm = classfulMask(network);
          if (!inNetwork(out.ip!, network, cm) && maskToPrefix(mask) >= maskToPrefix(cm)) {
            net = networkOf(network, cm);
            m = cm;
          }
        }
        const k = `${net}/${m}`;
        const idx = seen.get(k);
        if (idx !== undefined) {
          routes[idx].metric = Math.min(routes[idx].metric, metric);
          return;
        }
        seen.set(k, routes.length);
        routes.push({ network: net, mask: m, metric });
      };
      for (const i of ifs) add(networkOf(i.ip!, i.mask!), i.mask!, 1);
      if (c.redistributeConnected)
        for (const i of this.stack.activeIfs()) add(networkOf(i.ip!, i.mask!), i.mask!, 1);
      // Poison reverse on all interfaces from which a best path was learned.
      const reverse = new Set(learned.filter((r) => r.iface === out.name).map((r) => r.network + "/" + r.mask));
      for (const r of learned) {
        add(r.network, r.mask, reverse.has(r.network + "/" + r.mask) ? 16 : Math.min(16, r.metric + 1));
      }
      const table = this.stack.routingTable();
      if (c.redistributeStatic) for (const r of table) if (r.code === "S" && r.prefix > 0) add(r.network, r.mask, 1);
      if (c.defaultOriginate && table.some((r) => r.code === "S" && r.prefix === 0)) add("0.0.0.0", "0.0.0.0", 1);
      // Send a triggered withdrawal for destinations that disappeared since
      // the previous advertisement, including disconnected local networks.
      const previous = this.ripAdvertised.get(out.name);
      this.ripAdvertised.set(out.name, routes.filter((r) => r.metric < 16));
      for (const old of previous ?? []) {
        if (!seen.has(old.network + "/" + old.mask)) routes.push({ ...old, metric: 16 });
      }
      if (!routes.length) continue;
      this.stack.sendUdp(RIP_GROUP, 520, 520, { kind: "rip", command: "response", version: 2, routes }, { iface: out, src: out.ip, ttl: 1 });
    }
  }

  private onRip(iface: L3If, pkt: Ipv4Packet, msg: RipMessage) {
    const c = this.cfg().rip;
    if (!c || msg.command !== "response") return;
    if (!this.ripIfs().some((i) => i.name === iface.name)) return;
    if (!iface.ip || !iface.mask || !inNetwork(pkt.src, iface.ip, iface.mask)) return;
    if (this.stack.isLocalIp(pkt.src)) return;
    for (const r of msg.routes) {
      const key = [r.network, r.mask, iface.name, pkt.src].join("|");
      if (r.metric >= 16) {
        this.ripCandidates.delete(key);
        continue;
      }
      if (!Number.isInteger(r.metric) || r.metric < 1) continue;
      this.ripCandidates.set(key, {
        code: "R", network: r.network, mask: r.mask, prefix: maskToPrefix(r.mask),
        ad: 120, metric: r.metric, nextHop: pkt.src, iface: iface.name, age: this.now,
        candidateDefault: r.mask === "0.0.0.0",
      });
    }
    if (this.selectRip()) this.triggerRip();
  }

  // Store paths by prefix AND sender. Poisoning or expiring one next hop
  // must not withdraw an unrelated route or leave a stale ECMP entry.
  private selectRip() {
    const ifs = new Map(this.ripIfs().map((i) => [i.name, i]));
    const connected = new Set(this.stack.connectedRoutes().map((r) => r.network + "/" + r.mask));
    const byPrefix = new Map<string, Route[]>();
    for (const [key, entry] of this.ripCandidates) {
      const iface = ifs.get(entry.iface!);
      if (!iface || !inNetwork(entry.nextHop!, iface.ip!, iface.mask!) || this.now - entry.age! >= 180000) {
        this.ripCandidates.delete(key);
        continue;
      }
      const prefix = entry.network + "/" + entry.mask;
      if (connected.has(prefix)) continue;
      const best = byPrefix.get(prefix);
      if (!best || entry.metric < best[0].metric) byPrefix.set(prefix, [entry]);
      else if (entry.metric === best[0].metric) best.push(entry);
    }
    const max = this.cfg().rip?.maximumPaths ?? RIP_DEFAULT_PATHS;
    const next = [...byPrefix.values()].flatMap((routes) => routes.sort(byHop).slice(0, max));
    const previous = this.stack.dynamic.get("rip") ?? [];
    this.stack.dynamic.set("rip", next);
    return previous.length !== next.length || previous.some((r, i) =>
      r.network !== next[i].network || r.mask !== next[i].mask || r.nextHop !== next[i].nextHop ||
      r.iface !== next[i].iface || r.metric !== next[i].metric);
  }

  private ripAge() {
    if (this.ripCandidates.size && this.selectRip()) this.triggerRip();
  }

  // ---------------------------------------------------------------- OSPF

  routerId(): string {
    const c = this.cfg();
    const explicit = c.ospf?.routerId ?? c.eigrp?.routerId;
    if (explicit) return explicit;
    const ips = this.stack
      .interfaces()
      .filter((i) => i.ip)
      .map((i) => i.ip!);
    const loop = this.stack.interfaces().filter((i) => i.ip && /^loopback/i.test(i.name)).map((i) => i.ip!);
    const pool = loop.length ? loop : ips;
    if (!pool.length) return "0.0.0.0";
    return pool.reduce((a, b) => (ipToInt(b) > ipToInt(a) ? b : a));
  }

  ospfIfs(): { iface: L3If; area: number }[] {
    const c = this.cfg().ospf;
    if (!c || !this.stack.forwarding) return [];
    const out: { iface: L3If; area: number }[] = [];
    for (const i of this.stack.activeIfs()) {
      const enabled = this.ospfSettings(i.name)?.ospf;
      const n = enabled?.pid === c.pid ? enabled : c.networks.find((n) => matchesWildcard(i.ip!, n.network, n.wildcard));
      if (n) out.push({ iface: i, area: n.area });
    }
    return out;
  }

  ospfCost(i: L3If): number {
    const settings = this.ospfSettings(i.name);
    const cost = settings?.ospfCost ?? i.ospfCost;
    if (cost) return cost;
    if (/^loopback/i.test(i.name)) return 1;
    const ref = this.cfg().ospf?.refBandwidth ?? 100;
    const kbps = settings?.bandwidth ?? this.speedOf(i.name) * 1000;
    return Math.min(65535, Math.max(1, Math.floor(ref * 1000 / Math.max(1, kbps))));
  }

  ospfPassive(name: string) {
    const c = this.cfg().ospf;
    return /^loopback/i.test(name) || !!c?.passive.includes(name) ||
      (!!c?.passiveDefault && !c.activeExceptions?.includes(name));
  }

  private timers(name: string) {
    const options = this.ospfSettings(name);
    const hello = options?.ospfHello ?? 10;
    return { hello, dead: options?.ospfDead ?? 4 * hello };
  }

  /** Counts represent distinct, recently heard peer/interface pairs, never packet totals. */
  ospfRejections() {
    const totals: Record<Rejection, number> = { area: 0, mask: 0, subnet: 0, timers: 0, duplicateRouterId: 0 };
    for (const { reason } of this.rejectedOspfPeers()) totals[reason]++;
    return totals;
  }

  rejectedOspfPeers() {
    return [...this.rejectedHellos.values()].filter(({ expires }) => expires > this.now);
  }

  private ospfSendTo(iface: L3If, p: OspfPacket) {
    this.stack.send(
      { kind: "ipv4", id: nextIpId(), src: iface.ip!, dst: OSPF_GROUP, ttl: 1, protocol: "ospf", payload: p },
      { iface },
    );
  }

  /** One scheduler per process. Each interface keeps its own interval and
   * a lost peer expires on its dead timer even if its peers are still up. */
  private scheduleHello(delay: number, reset = false) {
    this.helloTimer?.cancel();
    if (reset) this.helloDue.clear();
    this.helloTimer = this.dev.schedule(Math.max(delay, 1), () => this.ospfHello());
  }

  private ospfHello() {
    const c = this.cfg().ospf;
    if (!c || !this.running || !this.stack.forwarding) return;
    const rid = this.routerId();
    let changed = false;
    let next = this.now + 10000; // poll for newly forwarding SVIs
    for (const [key, entry] of this.rejectedHellos) if (entry.expires <= this.now) this.rejectedHellos.delete(key);
    for (const [k, n] of this.ospfNeighbors) {
      const expires = n.lastHello + n.dead * 1000;
      if (this.now >= expires) {
        this.ospfNeighbors.delete(k);
        this.dev.log(`%OSPF-5-ADJCHG: Process ${c.pid}, Nbr ${n.rid} on ${n.iface} from ${n.state} to DOWN, Neighbor Down: Dead timer expired`);
        changed = true;
      } else next = Math.min(next, expires);
    }
    // Interfaces can come up without a link event (an SVI once its VLAN
    // forwards): advertise them as soon as the hello timer notices.
    const interfaces = this.ospfIfs();
    const sig = JSON.stringify([
      interfaces.map(({ iface, area }) => [iface.name, iface.ip, iface.mask, area, this.ospfCost(iface)]),
      this.announceDefault(),
    ]);
    if (sig !== this.ospfIfSig) {
      this.ospfIfSig = sig;
      changed = true;
    }
    for (const { iface, area } of interfaces) {
      if (this.ospfPassive(iface.name)) continue;
      let due = this.helloDue.get(iface.name) ?? 0;
      if (due <= this.now) {
        const { hello, dead } = this.timers(iface.name);
        const neighbors = [...this.ospfNeighbors.values()].filter((n) => n.iface === iface.name).map((n) => n.rid);
        this.ospfSendTo(iface, {
          kind: "ospf", type: "hello", routerId: rid, area, neighbors, networkMask: iface.mask,
          helloInterval: hello, deadInterval: dead,
        });
        due = this.now + hello * 1000;
        this.helloDue.set(iface.name, due);
      }
      next = Math.min(next, due);
    }
    if (changed) this.originateLsa();
    this.scheduleHello(next - this.now);
  }

  private onOspfOrEigrp(iface: L3If, pkt: Ipv4Packet) {
    const p = pkt.payload;
    if (p.kind === "eigrp") return this.onEigrp(iface, pkt, p);
    if (p.kind !== "ospf") return;
    const c = this.cfg().ospf;
    if (!c) return;
    const mine = this.ospfIfs().find((x) => x.iface.name === iface.name);
    if (!mine || this.ospfPassive(iface.name)) return;
    const rid = this.routerId();
    const key = `${iface.name}|${p.routerId}`;
    if (p.type === "hello") {
      // RFC 2328 §10.5. An OSPF process ID is local to the device, not a
      // matching requirement. Suppress duplicate counts for periodic Hellos.
      const { hello, dead } = this.timers(iface.name);
      const rejectionKey = iface.name + "|" + pkt.src;
      const reject = (reason: Rejection) => {
        this.rejectedHellos.set(rejectionKey, {
          reason, expires: this.now + dead * 1000, iface: iface.name, rid: p.routerId, src: pkt.src,
        });
      };
      if (p.area !== mine.area) return reject("area");
      if (p.routerId === rid) return reject("duplicateRouterId");
      if (!iface.pointToPoint) {
        if (!inNetwork(pkt.src, iface.ip!, iface.mask!)) return reject("subnet");
        if (p.networkMask !== iface.mask) return reject("mask");
      }
      if (p.helloInterval !== hello || p.deadInterval !== dead) return reject("timers");
      this.rejectedHellos.delete(rejectionKey);
      let n = this.ospfNeighbors.get(key);
      const seesMe = (p.neighbors ?? []).includes(rid);
      if (!n) {
        n = { area: mine.area, rid: p.routerId, ip: pkt.src, iface: iface.name, state: "INIT", lastHello: this.now,
          priority: 1, fullSince: 0, hello, dead, localIp: iface.ip!, mask: p.networkMask };
        this.ospfNeighbors.set(key, n);
        this.helloDue.delete(iface.name);
        this.scheduleHello(5);
      }
      const moved = n.ip !== pkt.src;
      n.lastHello = this.now;
      n.ip = pkt.src;
      if (!seesMe && n.state === "FULL") {
        // The peer lost our adjacency. Do not keep forwarding until timeout.
        n.state = "INIT";
        this.originateLsa();
      } else if (seesMe && (n.state !== "FULL" || moved)) {
        n.state = "FULL";
        n.fullSince = this.now;
        this.dev.log(`%OSPF-5-ADJCHG: Process ${c.pid}, Nbr ${n.rid} on ${iface.name} from LOADING to FULL, Loading Done`);
        this.originateLsa();
        // Database synchronisation: send everything we know.
        for (const lsa of this.lsdb.values()) this.ospfSendTo(iface, { kind: "ospf", type: "lsu", routerId: rid, area: mine.area, lsa });
      }
      return;
    }
    if (p.type === "lsu" && p.lsa) {
      const sender = this.ospfNeighbors.get(key);
      if (!sender || sender.ip !== pkt.src || sender.area !== p.area) return;
      const cur = this.lsdb.get(p.lsa.routerId);
      if (p.lsa.routerId === rid) {
        // A reflected copy with the same sequence is an acknowledgement,
        // not fresh information. Fighting it causes endless reflooding in a cycle.
        if (!cur || p.lsa.seq > cur.seq) {
          this.ospfSeq = Math.max(this.ospfSeq, p.lsa.seq + 1);
          this.originateLsa();
        }
        return;
      }
      if (cur && cur.seq >= p.lsa.seq) return;
      this.lsdb.set(p.lsa.routerId, p.lsa);
      this.flood(p.lsa, iface.name);
      this.scheduleSpf();
    }
  }

  private flood(lsa: OspfLsa, except?: string) {
    const rid = this.routerId();
    for (const { iface, area } of this.ospfIfs()) {
      if (iface.name === except) continue;
      if (![...this.ospfNeighbors.values()].some((n) => n.iface === iface.name && n.state === "FULL")) continue;
      this.ospfSendTo(iface, { kind: "ospf", type: "lsu", routerId: rid, area, lsa });
    }
  }

  private announceDefault() {
    return this.cfg().ospf?.defaultOriginate && this.stack.routingTable().some((r) => r.prefix === 0 && r.code !== "O");
  }

  private originateLsa() {
    const c = this.cfg().ospf;
    if (!c) return;
    const rid = this.routerId();
    const interfaces = this.ospfIfs();
    // A passive interface remains a stub prefix but cannot be a transit path.
    for (const [key, n] of this.ospfNeighbors) {
      const local = interfaces.find(({ iface, area }) => iface.name === n.iface && area === n.area);
      const { hello, dead } = this.timers(n.iface);
      if (!local || this.ospfPassive(n.iface) || n.localIp !== local.iface.ip || n.hello !== hello || n.dead !== dead ||
          (!local.iface.pointToPoint && (local.iface.mask !== n.mask || !inNetwork(n.ip, local.iface.ip!, local.iface.mask!)))) {
        this.ospfNeighbors.delete(key);
      }
    }
    const links: OspfLsa["links"] = [];
    for (const { iface, area } of interfaces) {
      const cost = this.ospfCost(iface);
      links.push({ network: networkOf(iface.ip!, iface.mask!), mask: iface.mask!, cost });
      for (const n of this.ospfNeighbors.values())
        if (n.iface === iface.name && n.state === "FULL")
          links.push({ network: n.ip, mask: "255.255.255.255", cost, neighbor: n.rid, localIp: iface.ip, area });
    }
    if (this.announceDefault()) links.push({ network: "0.0.0.0", mask: "0.0.0.0", cost: 1 });
    const lsa: OspfLsa = { routerId: rid, seq: this.ospfSeq++, area: interfaces[0]?.area ?? 0, links };
    this.lsdb.set(rid, lsa);
    this.flood(lsa);
    this.scheduleSpf();
  }

  private scheduleSpf() {
    if (this.spfPending) return;
    this.spfPending = this.dev.schedule(50, () => {
      this.spfPending = undefined;
      this.spf();
    });
  }

  private spf() {
    const config = this.cfg().ospf;
    if (!config) return;
    const rid = this.routerId();
    const dist = new Map<string, number>([[rid, 0]]);
    // A shortest-path DAG can reach a router via several neighbours, or the
    // same neighbour via several transit links. Carry *all* unique first hops.
    const first = new Map<string, Map<string, OspfNeighbor>>();
    const done = new Set<string>();
    for (;;) {
      let u: string | undefined;
      let best = Infinity;
      for (const [k, d] of dist) if (!done.has(k) && d < best) ((best = d), (u = k));
      if (!u) break;
      done.add(u);
      const lsa = this.lsdb.get(u);
      if (!lsa) continue;
      for (const l of lsa.links) {
        if (!l.neighbor || done.has(l.neighbor)) continue;
        const peer = this.lsdb.get(l.neighbor);
        // A reverse edge on another parallel VLAN must not validate this link.
        if (!peer || !peer.links.some((x) => x.neighbor === u && x.network === l.localIp &&
          x.localIp === l.network && x.area === l.area)) continue;
        const nd = best + l.cost;
        const previous = dist.get(l.neighbor) ?? Infinity;
        if (nd > previous) continue;
        const hops = nd < previous ? new Map<string, OspfNeighbor>() : first.get(l.neighbor)!;
        if (u === rid) {
          const nb = [...this.ospfNeighbors.values()].find((n) => n.rid === l.neighbor && n.ip === l.network &&
            n.localIp === l.localIp && n.area === l.area && n.state === "FULL");
          if (!nb) continue;
          hops.set(nb.iface + "|" + nb.ip, nb);
        } else {
          for (const [key, nb] of first.get(u)!) hops.set(key, nb);
        }
        dist.set(l.neighbor, nd);
        first.set(l.neighbor, hops);
      }
    }
    const connected = new Set(this.stack.connectedRoutes().map((r) => r.network + "/" + r.mask));
    const paths = new Map<string, { cost: number; hops: Map<string, Route> }>();
    for (const [node, d] of dist) {
      if (node === rid) continue;
      for (const l of this.lsdb.get(node)!.links) {
        const prefix = l.network + "/" + l.mask;
        if (l.neighbor || connected.has(prefix)) continue;
        // In this single-area model only default-information originate
        // creates an external link. E2 advertises metric 1, with SPF distance
        // to the originating router breaking equal external metric ties.
        const external = l.mask === "0.0.0.0";
        const cost = d + l.cost;
        let group = paths.get(prefix);
        if (group && group.cost < cost) continue;
        if (!group || cost < group.cost) {
          group = { cost, hops: new Map() };
          paths.set(prefix, group);
        }
        for (const [key, nb] of first.get(node)!) {
          group.hops.set(key, {
            code: "O", network: l.network, mask: l.mask, prefix: maskToPrefix(l.mask),
            ad: 110, metric: external ? l.cost : cost, nextHop: nb.ip, iface: nb.iface,
            ...(external ? { subtype: "E2" as const, candidateDefault: true } : {}),
          });
        }
      }
    }
    this.ospfCandidates = [];
    const routeKey = (r: Route) => [r.network, r.mask, r.iface, r.nextHop, r.metric, r.subtype].join("|");
    const old = new Map((this.stack.dynamic.get("ospf") ?? []).map((r) => [routeKey(r), r.age]));
    const installed: Route[] = [];
    // Limit installation only after computing the complete SPF set. Preserve
    // valid equal-cost incumbents. Fill vacancies in adjacency order instead
    // of displacing a working path whenever a numerically lower IP recovers.
    const since = new Map([...this.ospfNeighbors.values()].map((n) => [n.iface + "|" + n.ip, n.fullSince]));
    const ready = (r: Route) => since.get(r.iface + "|" + r.nextHop) ?? Infinity;
    for (const { hops } of paths.values()) {
      const sorted = [...hops.values()].sort(byHop);
      this.ospfCandidates.push(...sorted);
      const cap = config.maximumPaths ?? OSPF_DEFAULT_PATHS;
      if (sorted.length > cap) sorted.sort((a, b) =>
        Number(old.has(routeKey(b))) - Number(old.has(routeKey(a))) || ready(a) - ready(b) || byHop(a, b));
      for (const r of sorted.slice(0, cap).sort(byHop)) {
        r.age = old.get(routeKey(r)) ?? this.now;
        installed.push(r);
      }
    }
    this.stack.dynamic.set("ospf", installed);
  }

  // ---------------------------------------------------------------- EIGRP

  private eigrpIfs(): L3If[] {
    const c = this.cfg().eigrp;
    if (!c) return [];
    return this.stack.activeIfs().filter((i) =>
      c.networks.some((n) =>
        n.wildcard ? matchesWildcard(i.ip!, n.network, n.wildcard) : inNetwork(i.ip!, n.network, classfulMask(n.network)),
      ),
    );
  }

  private eigrpSend(iface: L3If, p: EigrpPacket) {
    this.stack.send(
      { kind: "ipv4", id: nextIpId(), src: iface.ip!, dst: EIGRP_GROUP, ttl: 1, protocol: "eigrp", payload: p },
      { iface },
    );
  }

  private eigrpHello() {
    const c = this.cfg().eigrp;
    if (!c) return;
    let changed = false;
    for (const [k, n] of this.eigrpNeighbors)
      if (this.now - n.lastHello > 15000) {
        this.eigrpNeighbors.delete(k);
        this.dev.log(`%DUAL-5-NBRCHANGE: EIGRP-IPv4 ${c.asn}: Neighbor ${n.ip} (${n.iface}) is down: holding time expired`);
        changed = true;
      }
    for (const i of this.eigrpIfs()) {
      if (c.passive.includes(i.name)) continue;
      this.eigrpSend(i, { kind: "eigrp", type: "hello", asn: c.asn, routerId: this.routerId() });
    }
    if (changed) {
      this.eigrpCompute();
      this.eigrpUpdate();
    }
  }

  private eigrpUpdate() {
    const c = this.cfg().eigrp;
    if (!c) return;
    const learned = this.stack.dynamic.get("eigrp") ?? [];
    for (const out of this.eigrpIfs()) {
      if (c.passive.includes(out.name)) continue;
      const routes: NonNullable<EigrpPacket["routes"]> = [];
      for (const i of this.eigrpIfs()) {
        const { bw, delay } = eigrpIfMetric(this.speedOf(i.name));
        routes.push({ network: networkOf(i.ip!, i.mask!), mask: i.mask!, bw, delay });
      }
      for (const r of learned) if (r.iface !== out.name && r.eigrp) routes.push({ network: r.network, mask: r.mask, bw: r.eigrp.bw, delay: r.eigrp.delay });
      if (c.redistributeStatic)
        for (const s of this.stack.routingTable()) if (s.code === "S") routes.push({ network: s.network, mask: s.mask, bw: 1544, delay: 2000 });
      this.eigrpSend(out, { kind: "eigrp", type: "update", asn: c.asn, routerId: this.routerId(), routes });
    }
  }

  private onEigrp(iface: L3If, pkt: Ipv4Packet, p: EigrpPacket) {
    const c = this.cfg().eigrp;
    if (!c || p.asn !== c.asn) return;
    if (!this.eigrpIfs().some((i) => i.name === iface.name) || c.passive.includes(iface.name)) return;
    const key = `${iface.name}|${pkt.src}`;
    let n = this.eigrpNeighbors.get(key);
    if (!n) {
      n = { ip: pkt.src, iface: iface.name, lastHello: this.now, uptime: this.now, routes: [] };
      this.eigrpNeighbors.set(key, n);
      this.dev.log(`%DUAL-5-NBRCHANGE: EIGRP-IPv4 ${c.asn}: Neighbor ${pkt.src} (${iface.name}) is up: new adjacency`);
      this.dev.schedule(10, () => {
        this.eigrpHello();
        this.eigrpUpdate();
      });
    }
    n.lastHello = this.now;
    if (p.type === "update" && p.routes) {
      const before = JSON.stringify(n.routes);
      n.routes = p.routes;
      if (before !== JSON.stringify(n.routes)) {
        const changed = this.eigrpCompute();
        if (changed) this.dev.schedule(20, () => this.eigrpUpdate());
      }
    }
  }

  /** Recomputes EIGRP routes from neighbor advertisements. Returns true if changed. */
  private eigrpCompute(): boolean {
    const c = this.cfg().eigrp;
    if (!c) return false;
    const connected = this.stack.connectedRoutes();
    const best = new Map<string, Route>();
    for (const n of this.eigrpNeighbors.values()) {
      const { bw, delay } = eigrpIfMetric(this.speedOf(n.iface));
      for (const r of n.routes) {
        if (connected.some((x) => x.network === r.network && x.mask === r.mask)) continue;
        const pbw = Math.min(bw, r.bw);
        const pdelay = r.delay + delay;
        const metric = eigrpMetric(pbw, pdelay);
        const key = `${r.network}/${r.mask}`;
        const cur = best.get(key);
        if (cur && cur.metric <= metric) continue;
        if (pdelay > 0xffffff) continue;
        best.set(key, {
          code: "D",
          network: r.network,
          mask: r.mask,
          prefix: maskToPrefix(r.mask),
          ad: 90,
          metric,
          nextHop: n.ip,
          iface: n.iface,
          eigrp: { bw: pbw, delay: pdelay },
        });
      }
    }
    const next = [...best.values()];
    const prev = this.stack.dynamic.get("eigrp") ?? [];
    const changed = JSON.stringify(prev.map((r) => [r.network, r.mask, r.metric, r.nextHop])) !== JSON.stringify(next.map((r) => [r.network, r.mask, r.metric, r.nextHop]));
    this.stack.dynamic.set("eigrp", next);
    return changed;
  }
}


/** Classic EIGRP composite metric with default K values. */
export function eigrpMetric(bwKbps: number, delayTensUs: number): number {
  return Math.floor((1e7 / bwKbps + delayTensUs) * 256);
}

export { wildcardToMask };
