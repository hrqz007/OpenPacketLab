// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
// Educational EtherChannel model. Negotiation frames use the simulator's links
// and event queue. Timers, hashing and partner checks are intentionally simplified.
import { Port } from "../network";
import { frameBytes, nextUid, type ChannelPdu, type EthernetFrame } from "../packets";
import type { Switch, SwitchPortConfig } from "./switch";

export type ChannelMode = ChannelPdu["mode"] | "on";
export type ChannelMember = { port: Port; state: "P" | "s" | "D" | "H"; reason?: string };
export const CHANNEL_PERIOD = 2000;

function protocol(mode: ChannelMode): "-" | ChannelPdu["protocol"] {
  return mode === "on" ? "-" : mode === "active" || mode === "passive" ? "LACP" : "PAgP";
}

function initiates(mode: ChannelMode) {
  return mode === "active" || mode === "desirable";
}

function compatible(a: ChannelMode, b: ChannelMode) {
  return a === "on" ? b === "on" : protocol(a) === protocol(b) && (initiates(a) || initiates(b));
}

// Upstream project files stored only a number. Never silently invent "active".
function peerChannel(p: Port): ChannelPort | undefined {
  const peer = p.peer;
  if (!peer || peer.device === p.device || !(peer.device.kind === "switch" || peer.device.kind === "l3switch")) return;
  const remote = peer.device as Switch;
  return remote.channels.get(remote.portCfg(peer).channelGroup ?? 0);
}

function sameVlans(a: SwitchPortConfig["allowed"], b: SwitchPortConfig["allowed"]) {
  if (a === "all" || b === "all") return a === b;
  const set = new Set(a);
  return set.size === new Set(b).size && b.every((v) => set.has(v));
}

function downReason(p: Port) {
  if (!p.link || !p.peer) return "not connected";
  if (!p.device.powered || !p.peer.device.powered) return "device powered off";
  if (!p.adminUp || !p.peer.adminUp) return "physical port disabled";
  if (!p.link.compatible) return "incompatible media or cabling";
  if (p.link.speedMismatch) return "speed mismatch";
  return "physical port unavailable";
}

export class ChannelPort extends Port {
  private learned = new Map<Port, { peer: Port; localMode: ChannelMode; pdu: ChannelPdu; time: number }>();
  members: Port[] = [];
  active: Port[] = [];
  states: ChannelMember[] = [];
  protocol: "-" | "LACP" | "PAgP" | "mixed" | "unknown" = "unknown";

  constructor(
    readonly sw: Switch,
    readonly group: number,
  ) {
    super(sw, "Port-channel" + group, "Po" + group, "copper", 0, sw.cfg.macs["Port-channel" + group]);
    this.stpState = "disabled";
  }

  override get isUp() {
    return this.adminUp && this.sw.powered && this.active.some((p) => p.isUp);
  }

  override get peer(): Port | undefined {
    return this.active.length ? peerChannel(this.active[0]) : undefined;
  }

  private get cfg() {
    return this.sw.portCfg(this);
  }

  private get now() {
    return this.sw.net?.time ?? 0;
  }

  private sendControl(p: Port, response: boolean) {
    const mode = this.sw.portCfg(p).channelMode;
    if (!mode || mode === "on" || !p.isUp || !this.adminUp || !(response || initiates(mode))) return;
    const proto = mode === "active" || mode === "passive" ? "LACP" : "PAgP";
    this.sw.send(p, {
      uid: nextUid(),
      src: p.mac,
      dst: proto === "LACP" ? "01:80:c2:00:00:02" : "01:00:0c:cc:cc:cc",
      type: "channel",
      payload: { kind: "channel", protocol: proto, mode, group: this.group, response },
    });
  }

  hello() {
    for (const p of this.members) this.sendControl(p, false);
  }

  receiveControl(p: Port, pdu: ChannelPdu) {
    const mode = this.sw.portCfg(p).channelMode;
    if (!this.adminUp || !p.isUp || !p.peer || !mode || !compatible(mode, pdu.mode) || protocol(mode) !== pdu.protocol) return;
    if (pdu.response ? !initiates(mode) : !initiates(pdu.mode)) return;
    if (!initiates(mode) || pdu.response) this.learned.set(p, { peer: p.peer, localMode: mode, pdu, time: this.now });
    if (!pdu.response) this.sendControl(p, true);
    // Re-evaluate both ends after delivery. A dropped reply must not form a one-sided bundle.
    this.sw.refreshChannels();
    peerChannel(p)?.sw.refreshChannels();
  }

  private heard(p: Port, other: ChannelPort) {
    const seen = this.learned.get(p);
    return (
      seen &&
      seen.peer === p.peer &&
      seen.localMode === this.sw.portCfg(p).channelMode &&
      seen.pdu.group === other.group &&
      seen.pdu.mode === other.sw.portCfg(seen.peer).channelMode &&
      this.now - seen.time < CHANNEL_PERIOD * 3
    );
  }

  private localIssue(p: Port): string | undefined {
    const c = this.sw.portCfg(p);
    if (!this.adminUp) return "logical interface disabled";
    if (!c.channelMode) return "channel mode unknown";
    if (this.protocol === "mixed") return "mixed protocols";
    if (this.protocol === "unknown") return "channel mode unknown";
    if (p.oper.duplex !== "full") return "requires full duplex";
    if (c.routed !== this.cfg.routed || c.ip) return "routed member mismatch";
    if (!c.routed) {
      if (c.mode !== "dynamic" && this.cfg.mode !== "dynamic" && c.mode !== this.cfg.mode) return "switchport mode mismatch";
      if (this.cfg.mode === "trunk" && (c.nativeVlan !== this.cfg.nativeVlan || !sameVlans(c.allowed, this.cfg.allowed)))
        return "trunk VLAN mismatch";
      if (this.cfg.mode !== "trunk" && (c.accessVlan !== this.cfg.accessVlan || c.voiceVlan !== this.cfg.voiceVlan))
        return "access VLAN mismatch";
    }
    const remote = peerChannel(p);
    for (const m of this.members) {
      if (!m.isUp || m === p) continue;
      if (m.oper.speed !== p.oper.speed) return "mixed speeds";
      const r = peerChannel(m);
      if (r && r !== remote) return "multiple partners or partner groups";
    }
  }

  private issue(p: Port): string | undefined {
    const peer = p.peer,
      remote = peerChannel(p);
    if (!peer || !remote) return "missing partner";
    const localError = this.localIssue(p);
    if (localError) return localError;
    const remoteError = remote.localIssue(peer);
    if (remoteError) return "peer: " + remoteError;
    const mode = this.sw.portCfg(p).channelMode!,
      theirs = remote.sw.portCfg(peer).channelMode!;
    if (!compatible(mode, theirs)) return "incompatible negotiation modes";
    if (mode !== "on" && !(this.heard(p, remote) && remote.heard(peer, this))) return "waiting for partner";
  }

  /** Keep negotiation distinct from the traffic actually carried across a bundle. */
  diagnostics(): string[] {
    if (!this.members.length) return ["no-members"];
    const issues: string[] = [];
    if (!this.active.length) issues.push("no-active-members");
    else if (this.states.some(m => m.state === "s" || m.state === "D")) issues.push("degraded");
    if (!this.adminUp) issues.push("logical-shutdown");
    if (this.members.length === 1) issues.push("single-member");
    const other = this.peer;
    if (!(other instanceof ChannelPort)) return issues;
    const mode = this.sw.opMode(this);
    if (mode !== other.sw.opMode(other)) issues.push("mode-mismatch");
    else if (mode === "trunk") {
      if (this.cfg.nativeVlan !== other.cfg.nativeVlan) issues.push("native-vlan-mismatch");
      if (!sameVlans(this.cfg.allowed, other.cfg.allowed)) issues.push("trunk-allowed-mismatch");
    } else if (mode === "access" && this.cfg.accessVlan !== other.cfg.accessVlan) issues.push("access-vlan-mismatch");
    return issues;
  }

  // Catalyst 2960 teaching profile. Rank the same wires at both ends, even when
  // the ports are cross-numbered. A standby member still exchanges LACP frames.
  private selectForwarders() {
    const eligible = this.states.filter(m => m.state === "P");
    if (eligible.length <= 8) return;
    const remote = peerChannel(eligible[0].port)!.sw;
    const compare = ((this.sw.cfg.lacpPriority ?? 32768) - (remote.cfg.lacpPriority ?? 32768)) ||
      this.sw.ports[0].mac.localeCompare(remote.ports[0].mac) || this.sw.id.localeCompare(remote.id);
    const selector = compare < 0 ? this.sw : remote;
    const key = (m: ChannelMember) => {
      const p = selector === this.sw ? m.port : m.port.peer!;
      return (selector.portCfg(p).lacpPriority ?? 32768) * 1024 + selector.portNumber(p);
    };
    eligible.sort((a, b) => key(a) - key(b));
    for (let i = 8; i < eligible.length; i++) {
      const member = eligible[i];
      if (this.protocol === "LACP" && i < 16) member.state = "H";
      else {
        member.state = "s";
        member.reason = "member limit exceeded";
      }
    }
  }

  /** Re-evaluate only on physical changes, negotiation, configuration and timers. */
  refresh(): boolean {
    const modes = new Set(this.members.map((p) => this.sw.portCfg(p).channelMode));
    this.protocol = !modes.size || modes.has(undefined) ? "unknown" : modes.size === 1 ? protocol([...modes][0]!) : "mixed";
    this.adminUp = !this.cfg.shutdown && !this.cfg.errDisabled;
    this.description = this.cfg.description;
    this.mtu = this.sw.cfg.mtu ?? 1500;
    for (const p of this.learned.keys()) if (!this.adminUp || !p.isUp || !this.members.includes(p)) this.learned.delete(p);
    this.states = this.members.map((port) => {
      if (!port.isUp) return { port, state: "D", reason: downReason(port) };
      const reason = this.issue(port);
      return reason ? { port, state: "s", reason } : { port, state: "P" };
    });
    this.selectForwarders();
    const ready = this.states.filter((m) => m.state === "P").map((m) => m.port);
    const changed = ready.length !== this.active.length || ready.some((p, i) => p !== this.active[i]);
    this.active = ready;
    this.speed = ready.reduce((n, p) => n + p.oper.speed, 0);
    return changed;
  }

  reset() {
    this.learned.clear();
    this.active = [];
    this.states = [];
    this.stpState = "disabled";
  }

  /** A unicast conversation stays on one member. Floods and BPDUs leave only once. */
  transmit(frame: EthernetFrame) {
    if (!this.isUp) return;
    const pair = frame.payload.kind === "ipv4" ? frame.payload.src + "|" + frame.payload.dst : frame.src + "|" + frame.dst;
    let hash = 0;
    for (let i = 0; i < pair.length; i++) hash = (Math.imul(hash, 31) + pair.charCodeAt(i)) >>> 0;
    const p = this.active[hash % this.active.length];
    this.stats.outPackets++;
    this.stats.outBytes += frameBytes(frame);
    this.sw.send(p, frame);
  }
}
