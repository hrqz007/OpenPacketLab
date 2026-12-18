// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
// Teaching subset of HSRP. All observations travel through simulated UDP, not a global device list.
// No binary Cisco wire encoding, authentication, BFD or millisecond timer support.
import { BROADCAST_MAC, broadcastOf, networkOf, isValidIp, inNetwork, ipToInt, type MAC } from "../addr";
import type { IpStack, L3If } from "../ipstack";
import { nextUid } from "../packets";

export type StandbyRole = "Init" | "Listen" | "Standby" | "Active";
interface Track { iface: string; decrement: number }
export interface Group {
  ip?: string;
  priority?: number;
  preempt?: boolean;
  hello?: number;
  hold?: number;
  track?: Track; // Legacy projects supported only one interface.
  tracks?: Track[];
  unsupported?: boolean;
}
const tracking = (g: Group) => g.tracks ?? (g.track ? [g.track] : []);

export function setTrack(g: Group, iface: string, decrement?: number) {
  const entries = tracking(g).filter(t => t.iface !== iface);
  if (decrement !== undefined) entries.push({ iface, decrement });
  delete g.track;
  g.tracks = entries;
}
export type StandbyConfig = Record<string, { version: 1 | 2; groups: Record<number, Group> }>;
interface Peer {
  ip: string;
  priority: number;
  role: StandbyRole;
  expires: number;
}
interface State {
  name: string;
  group: number;
  version: number;
  ip: string;
  vip: string;
  priority: number;
  preempt: boolean;
  role: StandbyRole;
  active?: string;
  standby?: string;
  peers: Map<string, Peer>;
  warnings: Map<string, number>;
  ready: number;
  next: number;
  received: number;
  mismatches: number;
}
const multicast = (v: number) => (v === 2 ? "224.0.0.102" : "224.0.0.2");
function virtualMac(v: number, group: number): MAC {
  const suffix = group.toString(16);
  const raw = v === 2 ? "00000c9ff" + suffix.padStart(3, "0") : "00000c07ac" + suffix.padStart(2, "0");
  return raw.match(/../g)!.join(":");
}
const rank = (a: Peer, b: Peer) => b.priority - a.priority || ipToInt(b.ip) - ipToInt(a.ip);

export class Standby {
  private states = new Map<string, State>();
  constructor(
    private stack: IpStack,
    private config: () => StandbyConfig,
  ) {
    for (const v of [1, 2]) stack.groups.add(multicast(v));
    stack.hooks.virtualAddress = (i, ip) => this.activeMac(i, ip);
    stack.hooks.virtualFrame = (i, mac) => this.accepts(i, mac);
    stack.udp.set(1985, (pkt, udp, iface) => {
      if (udp.srcPort !== 1985 || udp.data.kind !== "raw" || udp.data.text.length > 300) return;
      const [type, version, id, vip, priority, role, hold, hello, senderMac] = udp.data.text.split(" ");
      if (
        type !== "HSRP" ||
        (version !== "1" && version !== "2") ||
        !/^\d{1,4}$/.test(id) ||
        !isValidIp(vip) ||
        pkt.dst !== multicast(+version) ||
        !iface.mask || !iface.ip ||
        !inNetwork(pkt.src, iface.ip, iface.mask) ||
        !["Active", "Standby", "Listen"].includes(role) ||
        !Number.isInteger(+hold) ||
        +hold < 1 ||
        +hold > 255 ||
        !Number.isInteger(+priority) ||
        +priority < 0 ||
        +priority > 255
      )
        return;
      const expires = this.now + 1000 * +hold;
      for (const s of this.states.values()) {
        if (s.name !== iface.name || (s.group !== +id && s.vip !== vip)) continue;
        // Only diagnose a duplicate address with evidence of another sender,
        // never from a local Hello reflected through a switching loop.
        if (pkt.src === s.ip && (!senderMac || senderMac === iface.mac)) continue;
        const mismatch = s.group !== +id ? "group-mismatch"
          : s.version !== +version ? "version-mismatch"
          : s.vip !== vip ? "vip-mismatch"
          : pkt.src === s.ip ? "duplicate-interface-address" : "";
        if (mismatch) {
          s.mismatches++;
          s.warnings.set(mismatch, expires);
          continue;
        }
        const g = this.config()[s.name]?.groups[s.group];
        // Record a timer difference for inspection. It does not by itself
        // disqualify the sender. Peer lifetime comes from the received Hello.
        if (g && (+hold !== (g.hold ?? 10) || (hello && +hello !== (g.hello ?? 3))))
          s.warnings.set("timer-mismatch", expires);
        s.received++;
        s.peers.set(pkt.src, { ip: pkt.src, priority: +priority, role: role as StandbyRole, expires });
      }
    });
  }

  private get now() {
    return this.stack.owner.net?.time ?? 0;
  }
  private generation = 0;
  start() {
    const generation = ++this.generation;
    const tick = () => {
      if (generation !== this.generation || !this.stack.owner.powered || !this.stack.owner.net) return;
      this.tick();
      this.stack.owner.schedule(1000, tick);
    };
    this.stack.owner.schedule(1000, tick);
  }
  stop() {
    this.generation++;
    this.states.clear();
  }
  private tracked(name: string) {
    return this.stack.ifByName(name)?.isUp() ?? this.stack.owner.port(name)?.isUp;
  }
  private validAddress(vip: string, ip: string, mask: string) {
    return isValidIp(vip) && inNetwork(vip, ip, mask) && vip !== networkOf(ip, mask) && vip !== broadcastOf(ip, mask);
  }
  // Keep invalid and inactive configuration visible. Never count it as an election.
  diagnostics() {
    const issues: { name: string; group: number; issue: string }[] = [];
    for (const [name, c] of Object.entries(this.config())) {
      const i = this.stack.ifByName(name);
      for (const [id, g] of Object.entries(c.groups)) {
        const state = this.states.get(name + "/" + id);
        const issue = g.unsupported
          ? "unsupported-option"
          : !g.ip
            ? "missing-vip"
            : +id > (c.version === 1 ? 255 : 4095)
              ? "version-group"
              : !i?.ip || !i.mask
                ? "no-interface-address"
                : i.ip === g.ip
                  ? "vip-equals-local"
                  : !this.validAddress(g.ip, i.ip, i.mask)
                    ? "invalid-vip-subnet"
                    : tracking(g).some(t => this.tracked(t.iface) === undefined)
                      ? "unresolved-track"
                      : !i.isUp()
                        ? "interface-down"
                        : !state || ![...state.peers.values()].some(p => p.expires > this.now)
                          ? "no-live-peer"
                          : "";
        if (issue) issues.push({ name, group: +id, issue });
        if (state) for (const [kind, until] of state.warnings)
          if (until > this.now) issues.push({ name, group: +id, issue: kind });
      }
    }
    return issues;
  }
  rows() {
    return [...this.states.values()].map(({ peers, warnings, ready, next, ...r }) => {
      const g = this.config()[r.name]?.groups[r.group];
      return {
        ...r,
        configuredPriority: g?.priority ?? 100,
        tracking: g ? tracking(g).map(t => ({ ...t, up: this.tracked(t.iface) })) : [],
        peers: [...peers.values()].filter((p) => p.expires > this.now).length,
      };
    });
  }
  activeMac(iface: L3If, ip: string) {
    for (const s of this.states.values())
      if (s.role === "Active" && s.name === iface.name && s.vip === ip && iface.isUp()) return virtualMac(s.version, s.group);
  }
  accepts(iface: L3If, mac: MAC) {
    if (!mac.startsWith("00:00:0c:")) return false;
    for (const s of this.states.values())
      if (s.name === iface.name && s.role === "Active" && mac === virtualMac(s.version, s.group) && iface.isUp()) return true;
    return false;
  }
  private tick() {
    const valid = new Set<string>();
    const now = this.now;
    for (const [name, c] of Object.entries(this.config())) {
      const i = this.stack.ifByName(name);
      if (!i?.ip || !i.mask || !i.isUp()) continue;
      for (const [id, g] of Object.entries(c.groups)) {
        if (
          !g.ip ||
          g.ip === i.ip ||
          !this.validAddress(g.ip, i.ip, i.mask) ||
          g.unsupported ||
          tracking(g).some(t => this.tracked(t.iface) === undefined) ||
          +id > (c.version === 1 ? 255 : 4095)
        )
          continue;
        const key = name + "/" + id;
        valid.add(key);
        const hello = g.hello ?? 3,
          hold = g.hold ?? 10;
        let s = this.states.get(key);
        if (!s || s.vip !== g.ip || s.version !== c.version || s.ip !== i.ip) {
          s = {
            name,
            group: +id,
            version: c.version,
            ip: i.ip,
            vip: g.ip,
            role: "Listen",
            preempt: false,
            priority: 100,
            peers: new Map(),
            warnings: new Map(),
            ready: now + hold * 1000,
            next: now,
            received: 0,
            mismatches: 0,
          };
          this.states.set(key, s);
        }
        const old = s.role,
          prior = s.priority;
        const loss = tracking(g).reduce((n, t) => n + (this.tracked(t.iface) === false ? t.decrement : 0), 0);
        s.priority = Math.max(0, (g.priority ?? 100) - loss);
        s.preempt = !!g.preempt;
        for (const [ip, p] of s.peers) if (p.expires <= now) s.peers.delete(ip);
        const self: Peer = { ip: s.ip, role: old, priority: s.priority, expires: Infinity };
        const ranked = [self, ...s.peers.values()].sort(rank);
        // Existing active survives a higher priority arrival unless it preempts.
        const incumbent = ranked.find((p) => p.role === "Active");
        let active = incumbent ?? (now >= s.ready ? ranked[0] : undefined);
        if (incumbent && s.preempt && self.priority > incumbent.priority && ranked[0] === self) active = self;
        const backup = active && ranked.find((p) => p !== active);
        s.active = active?.ip;
        s.standby = backup?.ip;
        s.role = active === self ? "Active" : backup === self ? "Standby" : "Listen";
        if (old !== s.role && s.role === "Active") {
          const mac = virtualMac(c.version, +id);
          i.output({
            uid: nextUid(),
            src: mac,
            dst: BROADCAST_MAC,
            type: "arp",
            payload: {
              kind: "arp",
              op: "request",
              senderMac: mac,
              senderIp: g.ip,
              targetMac: "00:00:00:00:00:00",
              targetIp: g.ip,
            },
          });
        }
        if (s.next <= now || old !== s.role || prior !== s.priority) {
          s.next = now + hello * 1000;
          this.stack.sendUdp(
            multicast(c.version),
            1985,
            1985,
            { kind: "raw", text: ["HSRP", c.version, id, g.ip, s.priority, s.role, hold, hello, i.mac].join(" ") },
            { iface: i, src: i.ip, ttl: 1 },
          );
        }
      }
    }
    for (const k of this.states.keys()) if (!valid.has(k)) this.states.delete(k);
  }
}

export function standbyLines(cfg: StandbyConfig | undefined, name: string) {
  const c = cfg?.[name];
  if (!c) return [];
  const lines = c.version === 2 ? [" standby version 2"] : [];
  for (const [id, g] of Object.entries(c.groups)) {
    const prefix = " standby " + id + " ";
    if (g.ip) lines.push(prefix + "ip " + g.ip);
    if (g.priority !== undefined) lines.push(prefix + "priority " + g.priority);
    if (g.preempt) lines.push(prefix + "preempt");
    if (g.hello) lines.push(prefix + "timers " + g.hello + " " + g.hold);
    for (const t of tracking(g)) lines.push(prefix + "track " + t.iface + " " + t.decrement);
    if (g.unsupported) lines.push(" ! Unsupported standby option; group disabled in simulation");
  }
  return lines;
}
