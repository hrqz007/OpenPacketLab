// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// One isolated data-plane test, never a route or user account on the host.
import { inNetwork, networkOf, broadcastOf, maskToPrefix, isValidIp, ipToInt } from "../../src/engine/addr";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import type { L3If } from "../../src/engine/ipstack";
import type { Network } from "../../src/engine/network";
import { nextIpId, nextUid, type Ipv4Packet } from "../../src/engine/packets";
import type { installAsaVpn } from "../../src/interop/asaDhcp";

type Probe = {
  target: string;
  kind: "server" | "host";
  state: "reply" | "no-route" | "via-wan" | "blocked" | "return" | "timeout" | "limited" | "translated";
  sent: number;
  arrived: number;
  replies: number;
  nonce: string;
  echo?: string;
  replySeq?: number;
  missingFilter?: { device: string; port: string; direction: "in" | "out" };
  patControl?: { exempt: "reply" | "limited" | "other"; restored: "translated" | "other" };
};

export type InsideTrial = {
  capacity: number;
  slot: number;
  prefix: number;
  probes: Probe[];
};

type EchoFilter = ReturnType<typeof installAsaVpn>;
type Budget = { events: number; deadline: number };

function candidates(net: Network, router: Router, wan: L3If, client: string, server?: string) {
  const matches: Host[] = [];
  const assigned = new Map<string, number>();
  for (const d of net.devices.values()) {
    if (!(d instanceof Host || d instanceof Router || d instanceof Switch)) continue;
    for (const i of d.stack.interfaces()) if (i.ip) assigned.set(i.ip, (assigned.get(i.ip) ?? 0) + 1);
  }
  for (const d of net.devices.values()) {
    if (!(d instanceof Host) || !d.powered || !d.nic.isUp || !["pc", "server", "laptop"].includes(d.kind)) continue;
    const { ip, mask } = d.active;
    if (!ip || !mask || ip === client || !isValidIp(ip) || assigned.get(ip) !== 1) continue;
    // Internal teaching targets only: never an Internet/default route, virtual
    // router address, or the VPN router's own local interface.
    if (!/^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip)) continue;
    if (ip === networkOf(ip, mask) || ip === broadcastOf(ip, mask)) continue;
    const path = router.stack.lookup(ip);
    if (!path || !path.route.prefix || path.iface.name === wan.name || path.iface.pointToPoint) continue;
    if (wan.ip && wan.mask && inNetwork(ip, wan.ip, wan.mask)) continue;
    matches.push(d);
  }
  // Prefer non-AAA servers, then an end user, then a second service.
  // A RADIUS exchange by itself never counts as an inner service reply.
  const servers = matches.filter((d) => d.kind === "server").sort((a, b) => +(a.id === server) - +(b.id === server));
  const hosts = matches.filter((d) => d.kind !== "server");
  const selected = new Set([servers[0], hosts[0], ...servers, ...hosts]);
  return [...selected].filter(Boolean).slice(0, 3);
}

function testHost(
  net: Network,
  router: Router,
  wan: L3If,
  client: string,
  target: Host,
  echo: EchoFilter,
  budget: Budget,
  mode: "baseline" | "exempt" | "restored" = "baseline",
): { row: Probe; observedPat: boolean; bypassed: boolean; seenReply: boolean } {
  const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  const row: Probe = {
    target: target.id,
    kind: target.kind === "server" ? "server" : "host",
    state: "limited",
    sent: 0,
    arrived: 0,
    replies: 0,
    nonce,
  };
  const dst = target.active.ip;
  const ident = router.stack.newEchoIdent();
  const arrival = new Set<number>(),
    answer = new Set<number>();
  let denied = false,
    uncertain = false,
    translated = false;
  let observedPat = false,
    bypassed = false,
    seenReply = false;
  const restore: Array<() => void> = [];
  const tagged = (p: Ipv4Packet) => p.payload.kind === "icmp" && p.payload.echoData === nonce;
  const exhausted = () => budget.events <= 0 || Date.now() >= budget.deadline;
  echo.data.add(nonce);
  try {
    for (const d of net.devices.values()) {
      if (!(d instanceof Router || d instanceof Switch || (d instanceof Host && d === target))) continue;
      const hooks = d.stack.hooks;
      const previous = hooks.filter;
      restore.push(() => {
        hooks.filter = previous;
      });
      hooks.filter = (dir, iface, pkt) => {
        const allowed = previous?.(dir, iface, pkt) ?? true;
        const icmp = pkt.payload;
        if (!tagged(pkt) || icmp.kind !== "icmp") return allowed;
        if (!allowed) {
          denied = true;
          return false;
        }
        if (d instanceof Router || d instanceof Switch) {
          const config =
            d instanceof Router ? d.cfg.interfaces[iface.name] : d.cfg.svis[Number(iface.name.replace(/^Vlan/, ""))];
          const acl = dir === "in" ? config?.aclIn : config?.aclOut;
          if (acl && !Object.hasOwn(d.cfg.acls, acl)) {
            uncertain = true;
            // Record only the first affected hop. Neither the ACL name nor its
            // contents should be part of the browser-to-reviewer projection.
            row.missingFilter ??= { device: d.id, port: iface.name, direction: dir };
          }
        }
        if (
          d === target &&
          dir === "in" &&
          icmp.type === "echo-request" &&
          pkt.dst === dst &&
          pkt.src === client &&
          icmp.ident === ident &&
          icmp.seq >= 1 &&
          icmp.seq <= row.sent
        ) {
          arrival.add(icmp.seq);
        }
        return true;
      };
    }
    // Stop only our marked reply immediately before Ethernet output, after
    // normal forwarding, both ACLs and NAT. Never install the pool as local:
    // that would bypass the very return-route and PAT decisions being checked.
    const hooks = router.stack.hooks,
      old = hooks.consumeForward;
    restore.push(() => {
      hooks.consumeForward = old;
    });
    // The control only suppresses one qualified PAT rewrite on this disposable
    // copy. It never changes any ACL, route, NAT rule, or unrelated translation.
    if (mode === "exempt" && hooks.postRoute) {
      const nat = hooks.postRoute;
      restore.push(() => {
        hooks.postRoute = nat;
      });
      hooks.postRoute = (input, output, pkt) => {
        const icmp = pkt.payload;
        if (
          input &&
          input.name !== wan.name &&
          output.name === wan.name &&
          tagged(pkt) &&
          icmp.kind === "icmp" &&
          icmp.type === "echo-reply" &&
          icmp.ident === ident &&
          arrival.has(icmp.seq) &&
          pkt.src === dst &&
          pkt.dst === client
        ) {
          bypassed = true;
          return pkt;
        }
        return nat(input, output, pkt);
      };
    }
    hooks.consumeForward = (input, output, pkt) => {
      const icmp = pkt.payload;
      if (!tagged(pkt) || icmp.kind !== "icmp" || icmp.type !== "echo-reply") return old?.(input, output, pkt) ?? false;
      if (input.name === wan.name || !arrival.has(icmp.seq)) return true;
      if (output.name !== wan.name) return true;
      if (pkt.src !== dst || pkt.dst !== client || icmp.ident !== ident) {
        translated = true;
        observedPat = router.natTable.some(
          (e) =>
            !e.static &&
            e.proto === "icmp" &&
            e.insideLocal === dst &&
            e.insideGlobal === pkt.src &&
            e.insideLocalPort === ident &&
            e.insideGlobalPort === icmp.ident &&
            e.outside === client &&
            pkt.dst === client,
        );
        return true;
      }
      seenReply = true;
      if (!uncertain && !answer.size) {
        answer.add(icmp.seq);
        // The tag guard above already required equality with our nonce.
        row.echo = icmp.echoData;
        row.replySeq = icmp.seq;
      }
      return true;
    };
    for (let attempt = 1; attempt <= (mode === "baseline" ? 2 : 1); attempt++) {
      if (exhausted()) break;
      const route = router.stack.lookup(dst);
      if (!route || !route.route.prefix || route.iface.name === wan.name) {
        row.state = route ? "via-wan" : "no-route";
        break;
      }
      const inner: Ipv4Packet = {
        kind: "ipv4",
        id: nextIpId(),
        src: client,
        dst,
        protocol: "icmp",
        ttl: 64,
        payload: { kind: "icmp", type: "echo-request", code: 0, ident, seq: attempt, echoData: nonce, size: 16 },
      };
      // Model the inner datagram at the decapsulation boundary of the
      // configured WAN. A locally originated ping never takes this path.
      row.sent++;
      router.stack.receive(wan, {
        uid: nextUid(),
        src: "02:00:00:00:00:01",
        dst: wan.mac,
        type: "ipv4",
        payload: inner,
      });
      const end = net.time + 1400;
      while (net.time < end && !exhausted() && !denied && !translated && !seenReply && !echo.denied.has(nonce)) {
        budget.events -= net.runUntil(Math.min(end, net.time + 100), Math.min(500, budget.events));
      }
      row.arrived = arrival.size;
      row.replies = answer.size;
      if (row.replies) {
        row.state = "reply";
        break;
      }
      if (translated) {
        row.state = "translated";
        break;
      }
      if (seenReply) {
        row.state = "limited";
        break;
      }
      if (denied || echo.denied.has(nonce)) {
        row.state = "blocked";
        break;
      }
      row.state = exhausted() || uncertain ? "limited" : row.arrived ? "return" : "timeout";
    }
  } finally {
    echo.data.delete(nonce);
    echo.denied.delete(nonce);
    for (const undo of restore.reverse()) undo();
  }
  if (mode === "baseline" && observedPat && row.state === "translated" && !exhausted()) {
    const a = testHost(net, router, wan, client, target, echo, budget, "exempt");
    const b = testHost(net, router, wan, client, target, echo, budget, "restored");
    if (a.row.sent && b.row.sent && a.bypassed && !exhausted()) {
      row.patControl = {
        exempt: a.row.state === "reply" ? "reply" : a.seenReply ? "limited" : "other",
        restored: b.observedPat ? "translated" : "other",
      };
    }
  }
  return { row, observedPat, bypassed, seenReply };
}

export function insideTrial(
  net: Network,
  router: Router,
  wan: L3If,
  client: string,
  pool: { first: string; last: string },
  mask: string | undefined,
  echo: EchoFilter,
  budget: Budget,
  server?: string,
): InsideTrial | undefined {
  const capacity = ipToInt(pool.last) - ipToInt(pool.first) + 1;
  const slot = ipToInt(client) - ipToInt(pool.first);
  if (capacity < 1 || capacity > 65536 || slot < 0 || slot >= capacity) return;
  const targets = candidates(net, router, wan, client, server);
  const probes = targets.map((t) => testHost(net, router, wan, client, t, echo, budget).row);
  return { capacity, slot, prefix: mask ? maskToPrefix(mask) : 0, probes };
}
