// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Application services shared by servers and network devices: DHCP server and
// relay, DNS server and resolver, HTTP server.

import { BROADCAST_IP, inNetwork, intToIp, ipToInt, isValidIp, isValidMask, networkOf, broadcastOf, type MAC } from "./addr";
import type { IpStack, L3If } from "./ipstack";
import type { DhcpMessage, DnsMessage, Ipv4Packet, UdpDatagram } from "./packets";

// ---------------------------------------------------------------------------
// DHCP server

export interface DhcpPool {
  name: string;
  network: string;
  mask: string;
  defaultRouter?: string;
  dns?: string;
  domain?: string;
  tftpServers?: string[];
  /** Lease in seconds. */
  lease?: number;
  /** Server-style pools: first address and maximum number of clients. */
  start?: string;
  max?: number;
}

export interface DhcpBinding {
  ip: string;
  mac: MAC;
  pool: string;
  expires: number;
  xid?: number;
}

export class DhcpServer {
  pools: DhcpPool[] = [];
  excluded: { from: string; to: string }[] = [];
  bindings = new Map<MAC, DhcpBinding>();
  private offered = new Map<MAC, { ip: string; pool: DhcpPool; time: number; xid: number }>();
  enabled = true;
  conflicts: string[] = [];

  constructor(private stack: IpStack) {}

  reset() {
    this.bindings.clear();
    this.offered.clear();
  }

  expire() {
    const now=this.stack.now;
    for (const [mac,b] of this.bindings) if (b.expires <= now) this.bindings.delete(mac);
    // Pending offers reserve an address only during the selection window.
    for (const [mac,o] of this.offered) if (o.time + 60000 <= now) this.offered.delete(mac);
  }

  private isExcluded(ip: string): boolean {
    const n = ipToInt(ip);
    return this.excluded.some((e) => n >= ipToInt(e.from) && n <= ipToInt(e.to));
  }

  private inUse(ip: string, mac: MAC): boolean {
    for (const b of this.bindings.values()) if (b.ip === ip && b.mac !== mac) return true;
    for (const [m, o] of this.offered) if (o.ip === ip && m !== mac) return true;
    return false;
  }

  poolFor(addr: string): DhcpPool | undefined {
    if (!isValidIp(addr)) return;
    let best: DhcpPool | undefined;
    for (const p of this.pools) {
      if (isValidIp(p.network) && isValidMask(p.mask) && inNetwork(addr, p.network, p.mask)
        && (!best || ipToInt(p.mask) > ipToInt(best.mask))) best = p;
    }
    return best;
  }

  private allocate(pool: DhcpPool, mac: MAC, requested?: string): string | undefined {
    const existing = this.bindings.get(mac);
    const net = ipToInt(networkOf(pool.network, pool.mask));
    const bc = ipToInt(broadcastOf(pool.network, pool.mask));
    let first = net + 1;
    let last = bc - 1;
    if (pool.start && isValidIp(pool.start)) {
      first = Math.max(first, ipToInt(pool.start));
      if (pool.max !== undefined) last = Math.min(last, ipToInt(pool.start) + pool.max - 1);
    }
    const own = new Set(this.stack.interfaces().map((i) => i.ip));
    const ok = (ip: string) =>
      !this.isExcluded(ip) && !this.inUse(ip, mac) && !own.has(ip) && ip !== pool.defaultRouter && ip !== pool.dns;
    for (const candidate of [existing?.pool === pool.name ? existing.ip : undefined, requested]) {
      if (!candidate || !isValidIp(candidate)) continue;
      const r = ipToInt(candidate);
      if (r >= first && r <= last && ok(candidate)) return candidate;
    }
    for (let n = first; n <= last && n - first < 65536; n++) {
      const ip = intToIp(n);
      if (ok(ip)) return ip;
    }
    return undefined;
  }

  /** Handles a DHCP message that arrived on UDP/67. Returns true if handled. */
  handle(iface: L3If, pkt: Ipv4Packet, msg: DhcpMessage): boolean {
    if (!this.enabled) return false;
    this.expire();
    if (msg.type !== "discover" && msg.type !== "request" && msg.type !== "release") return false;
    // A relayed client unicasts its RELEASE to the server, whose receiving
    // interface can be in another subnet. Validate against the actual lease.
    if (msg.type === "release") {
      const b = this.bindings.get(msg.clientMac);
      if (b && pkt.src === b.ip && (!msg.serverIp || this.stack.isLocalIp(msg.serverIp))) {
        this.bindings.delete(msg.clientMac);
        this.offered.delete(msg.clientMac);
      }
      return true;
    }
    const anchor = msg.relayIp ?? msg.clientIp ?? iface.ip;
    if (!anchor) return false;
    const pool = this.poolFor(anchor);
    if (!pool || (pool.lease ?? 86400) <= 0) return false;
    const now = this.stack.now;
    const reply = (type: DhcpMessage["type"], ip?: string) => {
      const m: DhcpMessage = {
        kind: "dhcp",
        type,
        xid: msg.xid,
        clientMac: msg.clientMac,
        yourIp: ip,
        serverIp: iface.ip,
        mask: pool.mask,
        router: pool.defaultRouter,
        dns: pool.dns,
        domain: pool.domain,
        tftpServers: type === "ack" || type === "offer" ? pool.tftpServers?.slice() : undefined,
        lease: pool.lease ?? 86400,
        relayIp: msg.relayIp,
      };
      if (msg.relayIp) this.stack.sendUdp(msg.relayIp, 67, 67, m, { src: iface.ip });
      else if (msg.clientIp && type === "ack") this.stack.sendUdp(msg.clientIp, 67, 68, m, { src: iface.ip });
      else this.stack.sendUdp(BROADCAST_IP, 67, 68, m, { src: iface.ip, iface });
    };
    if (msg.type === "discover") {
      const ip = this.allocate(pool, msg.clientMac, msg.requestedIp);
      if (!ip) return true; // pool exhausted
      this.offered.set(msg.clientMac, { ip, pool, time: now, xid: msg.xid });
      reply("offer", ip);
      return true;
    }
    // request
    const offer = this.offered.get(msg.clientMac);
    if (msg.serverIp && !this.stack.isLocalIp(msg.serverIp)) {
      if (offer?.xid === msg.xid) this.offered.delete(msg.clientMac); // client chose another server
      return true;
    }
    const want = msg.requestedIp ?? msg.clientIp;
    // RFC 2131 §4.3.2. During selection bind only the chosen offer. Duplicate
    // requests via redundant relays may arrive after the first ACK.
    const bound = this.bindings.get(msg.clientMac);
    const selected = offer?.xid === msg.xid && offer.ip === want && offer.pool === pool;
    const duplicate = bound?.xid === msg.xid && bound.ip === want && bound.pool === pool.name;
    if (msg.serverIp && (!want || (!selected && !duplicate))) return true;
    const ip = this.allocate(pool, msg.clientMac, want);
    if (!ip || (want && ip !== want) || !inNetwork(ip, pool.network, pool.mask)) {
      reply("nak");
      return true;
    }
    this.offered.delete(msg.clientMac);
    this.bindings.set(msg.clientMac, { ip, mac: msg.clientMac, pool: pool.name, xid: msg.xid, expires: now + (pool.lease ?? 86400) * 1000 });
    reply("ack", ip);
    return true;
  }
}

/** `ip helper-address` relay for routers. */
export function relayDhcp(stack: IpStack, iface: L3If, pkt: Ipv4Packet, helpers: string[]) {
  const udp = pkt.payload as UdpDatagram;
  if (udp.kind !== "udp" || udp.dstPort !== 67 || udp.data.kind !== "dhcp" || !iface.ip) return;
  const msg = udp.data;
  if (msg.type === "offer" || msg.type === "ack" || msg.type === "nak") return;
  for (const h of helpers) stack.sendUdp(h, 67, 67, { ...msg, relayIp: iface.ip }, { src: iface.ip });
}

/** Router side of the relay: a server reply addressed to our giaddr. */
export function relayDhcpReply(stack: IpStack, msg: DhcpMessage): boolean {
  if (!msg.relayIp) return false;
  if (msg.type !== "offer" && msg.type !== "ack" && msg.type !== "nak") return false;
  const iface = stack.interfaces().find((i) => i.ip === msg.relayIp);
  if (!iface) return false;
  stack.sendUdp(BROADCAST_IP, 67, 68, { ...msg }, { src: iface.ip, iface });
  return true;
}

// ---------------------------------------------------------------------------
// DHCP client

export interface DhcpLease {
  ip: string;
  mask: string;
  router?: string;
  dns?: string;
  domain?: string;
  tftpServers?: string[];
  server?: string;
  relay?: string;
}

export class DhcpClient {
  state: "idle" | "selecting" | "requesting" | "bound" | "failed" = "idle";
  xid = 0;
  lease?: DhcpLease;
  /** Client-side events for the current transaction only, independent of probe retries. */
  exchange: DhcpMessage["type"][] = [];
  private attempts = 0;
  private offer?: DhcpMessage;
  private renewal?: "renew" | "rebind";
  private requestTime = 0;
  onBound?: (l: DhcpLease) => void;
  onExpired?: () => void;
  onFail?: () => void;

  constructor(
    private stack: IpStack,
    private iface: () => L3If,
    private mac: () => MAC,
  ) {}

  start() {
    this.renewal = undefined;
    this.state = "selecting";
    this.attempts = 0;
    this.lease = undefined;
    this.discover();
  }

  stop() {
    this.renewal = undefined;
    this.state = "idle";
    this.xid = 0;
    this.lease = undefined;
    this.offer = undefined;
    this.exchange = [];
  }

  release() {
    if (this.lease?.server) {
      this.stack.sendUdp(this.lease.server, 68, 67, { kind: "dhcp", type: "release", xid: this.xid, clientMac: this.mac(), serverIp: this.lease.server });
    }
    this.stop();
  }

  private discover() {
    if (this.state !== "selecting") return;
    this.attempts++;
    this.offer = undefined;
    this.exchange = ["discover"];
    this.xid = Math.floor(Math.random() * 0x7fffffff);
    const xid = this.xid;
    this.stack.sendUdp(BROADCAST_IP, 68, 67, { kind: "dhcp", type: "discover", xid, clientMac: this.mac() }, { src: "0.0.0.0", iface: this.iface() });
    this.stack.owner.schedule(this.attempts < 4 ? 2500 : 5000, () => {
      if (this.xid !== xid || this.state === "bound" || this.state === "idle") return;
      if (this.attempts >= 4) {
        this.state = "failed";
        this.onFail?.();
        // Like a real client, keep asking in the background while on an APIPA address.
        this.stack.owner.schedule(15000, () => {
          if (this.xid === xid && this.state === "failed") {
            this.state = "selecting";
            this.attempts = 0;
            this.discover();
          }
        });
        return;
      }
      this.state = "selecting";
      this.discover();
    });
  }

  /** RFC 2131 §4.4.5. Use fixed T1 and T2 for repeatable teaching runs.
   * The active lease is usable while waiting, but never past its expiry. */
  private maintain(lease: DhcpLease, seconds: number) {
    if (seconds === 0x7fffffff || !lease.server) return;
    const t2 = this.requestTime + seconds * 875, end = this.requestTime + seconds * 1000;
    const tick = () => {
      if (this.lease !== lease || this.state !== "bound") return;
      const now = this.stack.now;
      if (now >= end) {
        this.onExpired?.();
        this.start();
        return;
      }
      const rebind = now >= t2;
      this.renewal = rebind ? "rebind" : "renew";
      this.requestTime = now;
      this.xid = Math.floor(Math.random() * 0x7fffffff);
      this.exchange = ["request"];
      this.stack.sendUdp(rebind ? BROADCAST_IP : lease.server!, 68, 67,
        { kind: "dhcp", type: "request", xid: this.xid, clientMac: this.mac(), clientIp: lease.ip },
        { src: lease.ip, iface: rebind ? this.iface() : undefined });
      const remaining = (rebind ? end : t2) - now;
      this.stack.owner.schedule(Math.min(remaining, Math.max(60000, remaining / 2)), tick);
    };
    this.stack.owner.schedule(Math.max(0, this.requestTime + seconds * 500 - this.stack.now), tick);
  }

  handle(msg: DhcpMessage) {
    if (msg.xid !== this.xid || msg.clientMac !== this.mac()) return;
    if (msg.type === "offer" && this.state === "selecting") {
      if (!isValidIp(msg.serverIp) || !isValidIp(msg.yourIp) || msg.yourIp === "0.0.0.0") return;
      this.exchange.push("offer", "request");
      this.offer = msg;
      this.state = "requesting";
      this.requestTime = this.stack.now;
      this.stack.sendUdp(
        BROADCAST_IP,
        68,
        67,
        { kind: "dhcp", type: "request", xid: this.xid, clientMac: this.mac(), requestedIp: msg.yourIp, serverIp: msg.serverIp, relayIp: undefined },
        { src: "0.0.0.0", iface: this.iface() },
      );
      return;
    }
    const selected = this.state === "requesting" && msg.serverIp === this.offer?.serverIp;
    const renewing = this.renewal && (this.renewal === "rebind" || msg.serverIp === this.lease?.server);
    if ((!selected && !renewing) || !isValidIp(msg.serverIp)) return;
    if (msg.type === "ack") {
      const wanted = selected ? this.offer?.yourIp : this.lease?.ip;
      if (!msg.yourIp || msg.yourIp !== wanted || !msg.mask || !isValidMask(msg.mask) || (msg.lease ?? 86400) <= 0) return;
      this.exchange.push("ack");
      this.renewal = undefined;
      this.state = "bound";
      this.lease = { ip: msg.yourIp, mask: msg.mask, router: msg.router, dns: msg.dns, domain: msg.domain,
        tftpServers: msg.tftpServers?.slice(), server: msg.serverIp, relay: msg.relayIp };
      this.onBound?.(this.lease);
      this.maintain(this.lease, msg.lease ?? 86400);
    } else if (msg.type === "nak") {
      this.exchange.push("nak");
      if (renewing) this.onExpired?.();
      this.lease = undefined;
      this.renewal = undefined;
      this.state = "selecting";
      this.stack.owner.schedule(1000, () => this.discover());
    }
  }
}

// ---------------------------------------------------------------------------
// DNS

export interface DnsRecord {
  name: string;
  type: "A" | "CNAME";
  value: string;
}

export function dnsAnswer(records: DnsRecord[], name: string): DnsMessage["answers"] {
  const out: DnsMessage["answers"] = [];
  let n = name.toLowerCase().replace(/\.$/, "");
  for (let depth = 0; depth < 8; depth++) {
    const r = records.find((x) => x.name.toLowerCase().replace(/\.$/, "") === n);
    if (!r) break;
    out.push({ name: n, type: r.type, value: r.value });
    if (r.type === "A") break;
    n = r.value.toLowerCase();
  }
  return out;
}

export function serveDns(stack: IpStack, records: () => DnsRecord[]) {
  stack.udp.set(53, (pkt, udp) => {
    const q = udp.data;
    if (q.kind !== "dns" || q.response) return;
    const answers = dnsAnswer(records(), q.name);
    const resp: DnsMessage = { ...q, response: true, answers, rcode: answers.some((a) => a.type === "A") ? "ok" : "nxdomain" };
    stack.sendUdp(pkt.src, 53, udp.srcPort, resp, { src: pkt.dst });
  });
}

export class DnsResolver {
  cache = new Map<string, { ip: string; time: number }>();
  private waiting = new Map<number, (ip: string | null, err?: string) => void>();
  private port = 0;
  constructor(private stack: IpStack) {}

  attach() {
    this.port = this.stack.ephemeralPort();
    this.stack.udp.set(this.port, (_pkt, udp) => {
      const r = udp.data;
      if (r.kind !== "dns" || !r.response) return;
      const cb = this.waiting.get(r.id);
      if (!cb) return;
      this.waiting.delete(r.id);
      const a = r.answers.find((x) => x.type === "A");
      if (a) this.cache.set(r.name.toLowerCase(), { ip: a.value, time: this.stack.now });
      cb(a ? a.value : null, a ? undefined : "Non-existent domain");
    });
  }

  resolve(name: string, server: string | undefined, cb: (ip: string | null, err?: string) => void) {
    if (isValidIp(name)) return cb(name);
    const cached = this.cache.get(name.toLowerCase());
    if (cached) return cb(cached.ip);
    if (!server) return cb(null, "No DNS server configured");
    if (!this.port) this.attach();
    const id = Math.floor(Math.random() * 65535);
    this.waiting.set(id, cb);
    this.stack.sendUdp(server, this.port, 53, { kind: "dns", id, response: false, name, qtype: "A", answers: [], rcode: "ok" });
    this.stack.owner.schedule(3000, () => {
      if (!this.waiting.has(id)) return;
      this.waiting.delete(id);
      cb(null, "DNS request timed out");
    });
  }
}

// ---------------------------------------------------------------------------
// HTTP

export function parseHttpRequest(data: string): { method: string; path: string; host: string } {
  const [line, ...headers] = data.split("\r\n");
  const [method, path] = line.split(" ");
  const host = headers.find((h) => h.toLowerCase().startsWith("host:"))?.slice(5).trim() ?? "";
  return { method: method ?? "GET", path: path ?? "/", host };
}

export function httpResponse(status: number, body: string, type = "text/html"): string {
  const reason = status === 200 ? "OK" : status === 404 ? "Not Found" : status === 403 ? "Forbidden" : "Error";
  return `HTTP/1.1 ${status} ${reason}\r\nServer: OpenPacketLab\r\nContent-Type: ${type}\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
}

export function parseHttpResponse(data: string): { status: number; body: string } {
  const idx = data.indexOf("\r\n\r\n");
  const head = idx >= 0 ? data.slice(0, idx) : data;
  const body = idx >= 0 ? data.slice(idx + 4) : "";
  const status = Number(head.split(" ")[1]) || 0;
  return { status, body };
}
