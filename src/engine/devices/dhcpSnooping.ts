// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// IPv4 DHCP inspection in the simulator. Trust belongs to the inbound
// switchport; the global feature and the classified VLAN must both be enabled.
import type { MAC } from "../addr";
import type { EthernetFrame } from "../packets";
import type { Switch } from "./switch";

export interface SnoopingConfig {
  enabled: boolean;
  vlans: number[];
}

interface Client {
  vlan: number;
  mac: MAC;
  port: string;
  expires: number;
}
interface Request extends Client {
  xid: number;
  ip?: string;
  server?: string;
}
interface Binding extends Client {
  ip: string;
}

export function snoopingVlans(current: number[], spec: string, remove: boolean): number[] {
  const next = new Set(current);
  if (!spec) {
    if (remove) return [];
    throw new Error("Incomplete command.");
  }
  for (const part of spec.split(",")) {
    const [a, b = a] = part.split("-").map(Number);
    if (!Number.isInteger(a) || !Number.isInteger(b) || a < 1 || b > 4094 || a > b)
      throw new Error("Invalid DHCP snooping VLAN range");
    for (let vlan = a; vlan <= b; ++vlan) {
      if (remove) next.delete(vlan);
      else next.add(vlan);
    }
  }
  return [...next].sort((a, b) => a - b);
}

export class DhcpSnooping {
  readonly active = new Set<number>();
  private requests = new Map<string, Request>();
  private leases = new Map<string, Binding>();
  dropped = 0;
  forwarded = 0;

  reset() {
    this.requests.clear();
    this.leases.clear();
    this.dropped = this.forwarded = 0;
  }

  private prune(keep: (client: Client) => boolean) {
    for (const entries of [this.requests, this.leases])
      for (const [key, entry] of entries) if (!keep(entry)) entries.delete(key);
  }

  forgetPort(name: string) {
    this.prune(c => c.port !== name);
  }

  configure(sw: Switch) {
    this.active.clear();
    const cfg = sw.cfg.dhcpSnooping;
    if (cfg?.enabled) for (const v of cfg.vlans) if (v in sw.cfg.vlans) this.active.add(v);
    this.prune(c => {
      const port = sw.port(c.port);
      return !!port && this.active.has(c.vlan) && !sw.portCfg(port).dhcpSnoopingTrust
        && !sw.portCfg(port).shutdown && sw.portVlans(port).includes(c.vlan);
    });
  }

  bindings(now: number) {
    this.prune(c => c.expires > now);
    return [...this.leases.values()];
  }

  // A locally generated SVI reply is trusted. It has no physical ingress.
  inspect(vlan: number, port: string, trusted: boolean, frame: EthernetFrame, now: number): string | undefined {
    if (!this.active.has(vlan)) return;
    const ip = frame.payload;
    if (ip.kind !== "ipv4" || ip.payload.kind !== "udp") return;
    const udp = ip.payload;
    const msg = udp.data;
    if (msg.kind !== "dhcp") return;
    const key = vlan + "|" + msg.clientMac;
    const reject = (reason: string) => {
      this.dropped++;
      return "DHCP snooping: " + reason + " on " + port + " VLAN " + vlan;
    };
    if (msg.type === "offer" || msg.type === "ack" || msg.type === "nak") {
      if (!trusted) return reject("server reply from an untrusted port");
      const pending = this.requests.get(key);
      // A relay-facing ACK on UDP 67 is not yet a lease on a client port.
      if (udp.dstPort === 68 && pending && pending.xid === msg.xid && pending.expires > now &&
          (!pending.server || pending.server === msg.serverIp)) {
        if (msg.type === "nak") {
          this.requests.delete(key);
          this.leases.delete(key);
        } else if (msg.type === "ack" && msg.yourIp && (!pending.ip || pending.ip === msg.yourIp)) {
          this.requests.delete(key);
          const expires = now + (msg.lease ?? 86400) * 1000;
          if (expires > now)
            this.leases.set(key, { vlan, mac: msg.clientMac, port: pending.port, ip: msg.yourIp, expires });
          else this.leases.delete(key);
        }
      }
    } else if (!trusted) {
      if (msg.relayIp && msg.relayIp !== "0.0.0.0") return reject("relay request from an untrusted port");
      if (frame.src !== msg.clientMac) return reject("client MAC mismatch");
      if (msg.type === "request") {
        this.requests.set(key, {
          port, vlan, mac: msg.clientMac, xid: msg.xid, expires: now + 60000,
          ip: msg.requestedIp ?? msg.clientIp, server: msg.serverIp,
        });
      } else if (msg.type === "release") {
        const lease = this.leases.get(key);
        if (lease && lease.expires > now && (lease.port !== port || (msg.clientIp && msg.clientIp !== lease.ip)))
          return reject("release does not match the client binding");
        this.requests.delete(key);
        this.leases.delete(key);
      }
    }
    this.forwarded++;
  }
}
