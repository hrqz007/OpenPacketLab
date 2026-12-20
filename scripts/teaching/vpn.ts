// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// Educational IPv4 policy model. Reads declarations, never IKE/ESP sessions or secrets.
// Separate observed ICMP paths from policy and external session evidence.
import type { Network } from "../../src/engine/network";
import type { L3If } from "../../src/engine/ipstack";
import type { Ipv4Packet } from "../../src/engine/packets";
import { Switch } from "../../src/engine/devices/switch";
import { Host } from "../../src/engine/devices/host";
import { ImportBoundary } from "../../src/engine/devices/boundary";
import { Router } from "../../src/engine/devices/router";
import { isValidIp, ipToInt, intToIp, isValidMask, networkOf, broadcastOf } from "../../src/engine/addr";
import { insideTrial, type InsideTrial } from "./vpnInside";
import { installAsaVpn } from "../../src/interop/asaDhcp";
import { child, kids, parseXml, type XNode } from "../../src/interop/xml";

type Cipher = "aes128" | "aes192" | "aes256" | "3des" | "des" | "unknown";
type Digest = "sha1" | "sha256" | "sha384" | "sha512" | "md5" | "unknown";
export interface VpnProfile {
  ike: "v1" | "unknown";
  cipher: Cipher;
  auth: "psk" | "rsa" | "unknown";
  group: number; // 0 means not explicitly known.
  hash: Digest;
  esp: Cipher;
  integrity: Digest;
}

export interface VpnTrial {
  device: string;
  sequence: number;
  kind: "remote" | "site" | "dynamic";
  applied: boolean;
  ready: boolean;
  acl: "ok" | "missing" | "absent" | "unknown";
  transforms: boolean;
  aaa: boolean;
  pool: boolean;
  peer?: string;
  port?: string;
  loginList?: number;
  state: "draft" | "down" | "incomplete" | "no-peer" | "no-client" | "unreachable" | "indeterminate" | "matched";
  path: boolean;
  trials: number[];
  control: number[];
  gated?: number[];
  profile?: VpnProfile;
  inside?: InsideTrial;
  overflow?: true;
}

interface Decision {
  device: string;
  list: number;
  entry: string;
  server?: string;
  accept: string;
  reject: string;
  timeout: string;
}

type Ports = Record<string, Record<string, string>>;
type Policy = {
  tag: string;
  sequence: number;
  template?: string;
  selector?: string;
  peer?: string;
  transforms: string[];
  complex?: boolean;
};
type Group = { name: string; pool?: string; mask?: string; complex?: boolean };
type Profile = { login?: string; authorization?: string; respond?: boolean; complex?: boolean };

const canonical =
  /^(?:Vlan|Loopback|FastEthernet|GigabitEthernet|TenGigabitEthernet|Ethernet|Serial|Port-channel)\d{1,4}(?:\/\d{1,4}){0,3}(?:\.\d{1,4})?$/i;
const valid = (ip?: string): ip is string =>
  !!ip && isValidIp(ip) && !/^(0|127)\./.test(ip) && ipToInt(ip) < 0xe0000000;

function cipher(value: string): Cipher {
  if (value === "aes" || value === "aes 128") return "aes128";
  if (value === "aes 192") return "aes192";
  if (value === "aes 256") return "aes256";
  if (value === "des" || value === "3des") return value;
  return "unknown";
}

function digest(value: string): Digest {
  if (value === "sha" || value === "sha1") return "sha1";
  if (value === "md5" || value === "sha256" || value === "sha384" || value === "sha512") return value;
  return "unknown";
}

// One explicit ISAKMP policy on this router. Never combine alternatives,
// infer defaults, infer exchange mode, or inspect key or client data.
function declaredIke(lines: XNode[]): Omit<VpnProfile, "esp" | "integrity"> {
  const empty = { cipher: "unknown", auth: "unknown", group: 0, hash: "unknown" } as const;
  const result: ReturnType<typeof declaredIke> = { ike: "unknown", ...empty };
  const seen = new Set<string>();
  let active = false;
  for (const { text } of lines) {
    if (/^\s*(?:no\s+crypto\s+isakmp|crypto\s+ikev2)\b/i.test(text)) return { ike: "unknown", ...empty };
    if (/^\s*crypto\s+isakmp\s+policy\b/i.test(text)) {
      const m = /^\s*crypto\s+isakmp\s+policy\s+(\d{1,5})\s*$/i.exec(text);
      if (!m || +m[1] < 1 || +m[1] > 10000) return { ike: "unknown", ...empty };
      if (result.ike === "v1" || seen.size > 0) return { ike: "v1", ...empty };
      active = true;
      result.ike = "v1";
      continue;
    }
    if (!active || !/\S/.test(text) || /^\s*lifetime\s+\d+\s*$/i.test(text)) continue;
    const field = /^\s*(encr(?:yption)?|hash|authentication|group)\s+(\S+(?:\s+\d+)?)\s*$/i.exec(text);
    if (!field) {
      if (/^\s*(?:no\s+)?hash\b/i.test(text)) result.ike = "unknown";
      active = false;
      continue;
    }
    const k = field[1].toLowerCase().replace("encryption", "encr");
    const value = seen.has(k) ? "" : field[2].toLowerCase().replace(/\s+/g, " ");
    seen.add(k);
    if (k === "encr") result.cipher = cipher(value);
    if (k === "hash") {
      result.hash = digest(value);
      // Only an omitted hash may be given a labelled classroom assumption.
      // Do not substitute for explicit unsupported or ambiguous settings.
      if (result.hash === "unknown") result.ike = "unknown";
    }
    if (k === "authentication")
      result.auth = value === "pre-share" ? "psk" : /^rsa-(sig|encr)$/.test(value) ? "rsa" : "unknown";
    if (k === "group") result.group = /^(?:1|2|5|14|15|16|19|20|21|24)$/.test(value) ? +value : 0;
  }
  return result;
}

function declaredEsp(value?: string): Pick<VpnProfile, "esp" | "integrity"> {
  const empty = { esp: "unknown", integrity: "unknown" } as const;
  if (!value) return empty;
  // Only an unambiguous ESP pair. Do not infer cipher size from sorted tokens.
  const terms = value.split(/ (?=esp-)/);
  if (terms.length !== 2) return empty;
  const enc = terms.find((s) => /^esp-(des|3des|aes(?: 128| 192| 256)?)$/.test(s));
  const mac = terms.find((s) => /^esp-(sha|sha1|sha256|sha384|sha512|md5)-hmac$/.test(s));
  return enc && mac ? { esp: cipher(enc.slice(4)), integrity: digest(mac.slice(4, -5)) } : empty;
}

function profile(engine: XNode) {
  const maps: Policy[] = [],
    templates: Policy[] = [],
    groups: Group[] = [];
  const profiles = new Map<string, Profile>();
  const bindings = new Map<string, string>();
  const transforms = new Map<string, { canonical: string; declared: ReturnType<typeof declaredEsp> }>();
  const pools = new Map<string, { first: string; last: string }>();
  const login: string[] = [];
  const localAuth = new Set<string>(),
    selectors = new Set<string>();
  let port = "",
    current: Policy | undefined,
    group: Group | undefined,
    aaa = false,
    partial = false;
  const lines = kids(child(engine, "RUNNINGCONFIG"), "LINE");
  for (const x of lines) {
    // Read references only. Ignore credential-bearing directives.
    if (
      !/^\s*(?:!|aaa |crypto |ip local pool |ip access-list |access-list |pool |acl |split-tunnel |netmask |interface |set |match |exit\b|end\b|no (?:crypto|aaa|ip local pool)\b)/i.test(
        x.text,
      ) ||
      /^\s*crypto\s+isakmp\s+key\b/i.test(x.text)
    )
      continue;
    const line = x.text.trim().replace(/\s+/g, " ");
    if (/^(?:!$|exit$|end$|interface |crypto |ip |access-list |aaa )/i.test(line)) {
      current = undefined;
      group = undefined;
      if (!/^crypto map \S+$/i.test(line)) port = "";
    }
    let m: RegExpExecArray | null;
    if ((m = /^interface (\S+)$/i.exec(line))) port = m[1];
    else if (/^aaa new-model$/i.test(line)) aaa = true;
    else if ((m = /^aaa authentication login (\S+) (.+)$/i.exec(line))) login.push(m[1]);
    else if ((m = /^aaa authorization network (\S+) local$/i.exec(line))) localAuth.add(m[1]);
    else if ((m = /^ip local pool (\S+) (\S+)(?: (\S+))?$/i.exec(line))) {
      if (pools.has(m[1])) partial = true;
      pools.set(m[1], { first: m[2], last: m[3] ?? m[2] });
    } else if ((m = /^crypto isakmp client configuration group (\S+)$/i.exec(line))) {
      group = { name: m[1] };
      groups.push(group);
    } else if (group && (m = /^pool (\S+)$/i.exec(line))) {
      if (group.pool) group.complex = true;
      group.pool = m[1];
    } else if (group && (m = /^netmask (\S+)$/i.exec(line))) {
      if (group.mask) group.complex = true;
      group.mask = m[1];
    } else if (group && /^(?:acl|split-tunnel) /i.test(line)) group.complex = true;
    else if ((m = /^(?:access-list|ip access-list (?:extended|standard)) (\S+)(?: |$)/i.exec(line)))
      selectors.add(m[1]);
    else if ((m = /^crypto ipsec transform-set (\S+) (.+)$/i.exec(line))) {
      if (transforms.has(m[1])) partial = true;
      // Compare declared profiles only. No algorithm implementation or key material.
      const value = m[2].toLowerCase();
      transforms.set(m[1], { canonical: value.split(" ").sort().join(" "), declared: declaredEsp(value) });
    } else if ((m = /^crypto (dynamic-map|map) (\S+) (\d{1,5})(?: ipsec-isakmp(?: dynamic (\S+))?)?$/i.exec(line))) {
      if (+m[3] < 1 || +m[3] > 65535) {
        partial = true;
        continue;
      }
      const dynamic = m[1].toLowerCase() === "dynamic-map";
      current = { tag: m[2], sequence: +m[3], transforms: [], template: m[4] };
      if (!dynamic && !/ ipsec-isakmp\b/i.test(line)) current.complex = true;
      (dynamic ? templates : maps).push(current);
    } else if (
      (m =
        /^crypto map (\S+) (client authentication list (\S+)|isakmp authorization list (\S+)|client configuration address respond)$/i.exec(
          line,
        ))
    ) {
      const p: Profile = profiles.get(m[1]) ?? {};
      if (m[3]) {
        if (p.login) p.complex = true;
        p.login = m[3];
      } else if (m[4]) {
        if (p.authorization) p.complex = true;
        p.authorization = m[4];
      } else p.respond = true;
      profiles.set(m[1], p);
    } else if (port && (m = /^crypto map (\S+)$/i.exec(line))) {
      if (bindings.has(port)) partial = true;
      bindings.set(port, m[1]);
    } else if (current && (m = /^match address (\S+)$/i.exec(line))) {
      if (current.selector) current.complex = true;
      current.selector = m[1];
    } else if (current && (m = /^set peer (\S+)$/i.exec(line))) {
      if (current.peer) current.complex = true;
      current.peer = m[1];
    } else if (current && (m = /^set transform-set (.+)$/i.exec(line))) {
      if (current.transforms.length) current.complex = true;
      current.transforms = m[1].split(" ");
    } else if (/^(?:no |crypto (?:dynamic-map|map) )/i.test(line)) partial = true;
    if (maps.length > 64 || groups.length > 64 || templates.length > 64 || login.length > 2048) {
      partial = true;
      break;
    }
  }
  const ike = declaredIke(lines);
  return {
    maps,
    templates,
    groups,
    profiles,
    bindings,
    transforms,
    pools,
    login,
    localAuth,
    selectors,
    aaa,
    partial,
    ike,
  };
}

type Config = ReturnType<typeof profile>;

function allocate(conf: Config, group: Group, occupied: Set<string>) {
  const pool = group.pool && conf.pools.get(group.pool);
  if (!pool || !valid(pool.first) || !valid(pool.last) || group.complex) return;
  const { mask } = group;
  if (mask && (mask === "0.0.0.0" || !isValidMask(mask) || networkOf(pool.first, mask) !== networkOf(pool.last, mask)))
    return;
  const first = ipToInt(pool.first),
    last = ipToInt(pool.last);
  // Model one fresh request on a disposable pool. Do not allocate on the real device.
  for (let n = first; n <= Math.min(last, first + 511); n++) {
    const ip = intToIp(n);
    if (occupied.has(ip) || !valid(ip)) continue;
    if (mask && (ip === networkOf(ip, mask) || ip === broadcastOf(ip, mask))) continue;
    return ip;
  }
}

interface Candidate {
  row: VpnTrial;
  router: Router;
  conf: Config;
  policy: Policy;
  tag: string;
  iface?: L3If;
  group?: Group;
}

function candidate(router: Router, conf: Config, map: Policy, ports: Ports, occupied: Set<string>): Candidate {
  const bindings = [...conf.bindings].filter(([, tag]) => tag === map.tag);
  const port = bindings.length === 1 && canonical.test(bindings[0][0]) ? bindings[0][0] : undefined;
  const mapped = Object.entries(ports[router.id] ?? {}).filter(([, src]) => src.toLowerCase() === port?.toLowerCase());
  const iface = port && mapped.length <= 1 ? router.stack.ifByName(mapped[0]?.[0] ?? port) : undefined;
  const templates = conf.templates.filter((t) => t.tag === map.template);
  const policy = templates.length === 1 ? templates[0] : map;
  const settings = conf.profiles.get(map.tag);
  const kind = !map.template ? "site" : settings ? "remote" : "dynamic";
  const group = kind === "remote" && conf.groups.length === 1 ? conf.groups[0] : undefined;
  const pool = !!group && !!allocate(conf, group, occupied);
  const auth =
    kind === "remote" &&
    conf.aaa &&
    !!settings?.login &&
    !settings.complex &&
    conf.login.filter((v) => v === settings.login).length === 1;
  const transforms = policy.transforms.length > 0 && policy.transforms.every((t) => conf.transforms.has(t));
  const name = policy.selector;
  const acl = !name
    ? "absent"
    : !conf.selectors.has(name)
      ? "missing"
      : Object.hasOwn(router.cfg.acls, name) && router.cfg.acls[name]?.type === "extended"
        ? "ok"
        : "unknown";
  const row: VpnTrial = {
    device: router.id,
    sequence: map.sequence,
    kind,
    applied: bindings.length > 0,
    ready: false,
    acl,
    transforms,
    aaa: auth,
    pool,
    state: "indeterminate",
    path: false,
    trials: [],
    control: [],
    ...(port ? { port } : {}),
    ...(auth ? { loginList: conf.login.indexOf(settings.login!) + 1 } : {}),
  };
  const ambiguous =
    conf.partial ||
    map.complex ||
    policy.complex ||
    templates.length > 1 ||
    // Multiple entries in the same map have ordering semantics not modeled here.
    conf.maps.some((s) => s !== map && s.tag === map.tag) ||
    (kind === "remote" && (conf.groups.length > 1 || settings?.complex || group?.complex)) ||
    acl === "unknown";
  if (kind === "remote" && port && !ambiguous && templates.length === 1 && !map.transforms.length) {
    const t = policy.transforms.length === 1 ? conf.transforms.get(policy.transforms[0]) : undefined;
    row.profile = { ...conf.ike, ...(t?.declared ?? declaredEsp()) };
  }
  if (!row.applied && !conf.partial) row.state = "draft";
  else if (!iface || ambiguous || !router.stack.forwarding) row.state = "indeterminate";
  else if (!router.powered || !iface.isUp()) row.state = "down";
  else if (
    !valid(iface.ip) ||
    !transforms ||
    acl === "missing" ||
    (kind === "site" && (!policy.peer || !name)) ||
    (map.template && !templates.length) ||
    (kind === "remote" &&
      !(auth && pool && settings?.respond && settings.authorization && conf.localAuth.has(settings.authorization)))
  )
    row.state = "incomplete";
  else if (
    (kind === "site" && valid(policy.peer)) ||
    (kind === "remote" && !name && !policy.peer && !map.transforms.length && !map.peer && !map.selector)
  )
    row.ready = true;
  return { row, router, conf, policy, tag: map.tag, iface, group };
}

// Run a real ICMP round trip *inside* the existing lab with its saved interfaces,
// routes, filters and links. Stop on budget exhaustion instead of inventing a failure.
function echo(
  net: Network,
  c: Candidate,
  dest: string,
  budget: { events: number; deadline: number },
): boolean | undefined {
  const { router, iface } = c;
  if (!iface?.ip || router.stack.lookup(dest)?.iface.name !== iface.name) return false;
  for (let i = 0; i < 2; i++) {
    if (budget.events <= 0 || Date.now() >= budget.deadline) return;
    let done = false,
      reply = false;
    router.stack.sendEcho(dest, { src: iface.ip, ident: router.stack.newEchoIdent(), timeout: 1100 }, (r) => {
      done = true;
      reply = r.kind === "reply" && r.from === dest;
    });
    const end = net.time + 1150;
    while (!done && net.time < end) {
      if (budget.events <= 0 || Date.now() >= budget.deadline) return;
      budget.events -= net.runUntil(Math.min(net.time + 100, end), Math.min(budget.events, 500));
    }
    if (reply) return true;
  }
  return false;
}

function phases(c: Candidate, select: (bindings: ReadonlyMap<string, string>, control: boolean) => boolean) {
  // Disable one map on a private binding table, leaving every learned route
  // and physical port in place. Sessions and allocations are single-use.
  const { row, conf } = c;
  if (!row.port) return;
  const removed = new Map(conf.bindings);
  removed.delete(row.port);
  for (const bindings of [conf.bindings, removed, new Map(conf.bindings)]) {
    row.trials.push(+select(bindings, false));
    row.control.push(+select(bindings, true));
  }
}

function remote(c: Candidate, occupied: Set<string>, decisions: readonly Decision[]) {
  const { row, conf, group } = c;
  if (!group) return;
  // An explicit hypothetical permit is not evidence of real user authentication.
  // The negative control names a group that has no client profile on this router.
  const request = (bindings: ReadonlyMap<string, string>, name: string, permit: boolean) => {
    const selected = conf.groups.find((g) => g.name === name);
    if (!row.port || bindings.get(row.port) !== c.tag || !row.ready || !row.path || !permit || !selected) return false;
    return !!allocate(conf, selected, occupied);
  };
  phases(c, (bindings, control) => request(bindings, control ? group.name + "-unassigned" : group.name, true));
  row.state = "no-client";
  const list = decisions.filter(
    (d) => d.device === row.device && d.list === row.loginList && (d.entry === "vpn" || d.entry === "both"),
  );
  if (list.length !== 1) return;
  const d = list[0];
  const gate = (value: boolean | undefined) => (value === undefined ? -1 : +request(conf.bindings, group.name, value));
  row.gated = [
    gate(d.accept === "permit" ? true : undefined),
    gate(d.reject === "deny" ? false : undefined),
    gate(d.timeout === "empty" || d.timeout === "deny" ? false : undefined),
  ];
}

function packet(src: string, dst: string): Ipv4Packet {
  return {
    kind: "ipv4",
    id: 1,
    src,
    dst,
    ttl: 64,
    protocol: "icmp",
    payload: { kind: "icmp", type: "echo-request", code: 0, ident: 1, seq: 1 },
  };
}

function inside(c: Candidate) {
  return c.router.stack
    .interfaces()
    .filter((i) => i.name !== c.iface?.name && i.isUp() && valid(i.ip) && !i.pointToPoint)
    .slice(0, 12)
    .map((i) => i.ip!);
}

function selector(c: Candidate, src: string, dst: string) {
  return !!c.policy.selector && c.router.acl.matches(c.policy.selector, packet(src, dst));
}

function mayTranslate(c: Candidate, src: string, dst: string) {
  const { router } = c;
  const nat = router.cfg.nat;
  return (
    nat.statics.some((s) => s.inside === src || s.global === dst) ||
    nat.rules.some((r) => !Object.hasOwn(router.cfg.acls, r.acl) || router.acl.matches(r.acl, packet(src, dst)))
  );
}

function site(c: Candidate, peer: Candidate) {
  const { row } = c;
  const forms = new Set(c.policy.transforms.map((t) => c.conf.transforms.get(t)?.canonical));
  if (!peer.policy.transforms.some((t) => forms.has(peer.conf.transforms.get(t)?.canonical))) return;
  // Sample actual inside interface addresses, not fabricated hosts. Both remote
  // subnets must resolve through the applied map interfaces. Do not count an
  // unsupported address rewrite or a broad selector as successful isolation.
  const a = inside(c),
    b = inside(peer);
  if (!a.length || !b.length) return;

  for (const src of a)
    for (const dst of b) {
      if (src === dst || !selector(c, src, dst) || !selector(peer, dst, src)) continue;
      if (mayTranslate(c, src, dst) || mayTranslate(peer, dst, src)) continue;
      if (
        c.router.stack.lookup(dst)?.iface.name !== c.iface!.name ||
        peer.router.stack.lookup(src)?.iface.name !== peer.iface!.name
      )
        continue;
      const excluded = peer.iface!.ip!;
      phases(c, (bindings, control) => {
        const target = control ? excluded : dst;
        return (
          !!row.port &&
          bindings.get(row.port) === c.tag &&
          peer.row.applied &&
          selector(c, src, target) &&
          selector(peer, target, src)
        );
      });
      if (!row.control.some(Boolean)) row.state = "matched";
      return;
    }
}

/** Run only on a bounded, disposable network after baseline observations. */
export function vpnStudy(
  xml: string,
  net: Network,
  ports: Ports = {},
  decisions: readonly Decision[] = [],
): VpnTrial[] {
  if (xml.length > 40 * 1024 * 1024 || /<!DOCTYPE|<!ENTITY/i.test(xml) || !/crypto\s+map\s/i.test(xml)) return [];
  const root = parseXml(xml);
  const scene = child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK");
  const nodes = kids(child(scene, "DEVICES"), "DEVICE");
  if (!scene || !nodes.length || nodes.length > 512) return [];
  const routers = [...net.devices.values()].filter((r): r is Router => r instanceof Router);
  const occupied = new Set<string>();
  for (const d of net.devices.values()) {
    if (d instanceof Router || d instanceof Host || d instanceof Switch || d instanceof ImportBoundary) {
      for (const iface of d.stack.interfaces()) if (iface.ip) occupied.add(iface.ip);
      if (d instanceof Router || d instanceof Switch)
        for (const standby of Object.values(d.cfg.standby ?? {}))
          for (const group of Object.values(standby.groups)) if (group.ip) occupied.add(group.ip);
      if (d instanceof Router) for (const translation of d.cfg.nat.statics) occupied.add(translation.global);
    }
  }
  const all: Candidate[] = [];
  for (const [i, n] of nodes.entries()) {
    const d = net.devices.get("pt" + i),
      engine = child(n, "ENGINE");
    if (!(d instanceof Router) || !engine) continue;
    const conf = profile(engine);
    for (const map of conf.maps) {
      all.push(candidate(d, conf, map, ports, occupied));
      if (all.length > 12) break;
    }
    if (all.length > 12) break;
  }
  if (all.length > 12) {
    all.length = 12;
    all[11].row.overflow = true;
  }
  const budget = { events: 26000, deadline: Date.now() + 1900 };
  let echoFilter: ReturnType<typeof installAsaVpn> | undefined;
  for (const c of all) {
    const { row, router, iface, policy } = c;
    if (!row.ready || !iface) continue;
    if (budget.events <= 0 || Date.now() >= budget.deadline) {
      all[all.length - 1].row.overflow = true;
      break;
    }
    if (row.kind === "remote") {
      // Remote clients need not exist in the saved topology. Limit underlay
      // observations to the actual routed neighbor on this WAN cable.
      const next = router.port(iface.name)?.peer;
      if (!next || !(next.device instanceof Router)) continue;
      const target = next.device.stack.ifByName(next.name)?.ip;
      if (
        !valid(target) ||
        next.device === router ||
        routers.filter((r) => r.stack.interfaces().some((i) => i.ip === target)).length !== 1
      )
        continue;
      row.peer = next.device.id;
      const reply = echo(net, c, target, budget);
      if (reply === undefined) {
        all[all.length - 1].row.overflow = true;
        break;
      }
      if (!reply) {
        row.state = "unreachable";
        continue;
      }
      row.path = true;
      remote(c, occupied, decisions);
      if (row.gated?.[0] === 1 && c.group?.pool && row.trials.join() === "1,0,1" && !row.control.some(Boolean)) {
        const client = allocate(c.conf, c.group, occupied),
          pool = c.conf.pools.get(c.group.pool);
        const server = decisions.find((d) => d.device === row.device && d.list === row.loginList)?.server;
        if (client && pool) {
          echoFilter ??= installAsaVpn(net, scene);
          row.inside = insideTrial(net, router, iface, client, pool, c.group.mask, echoFilter, budget, server);
        }
      }
    } else if (row.kind === "site") {
      if (router.stack.isLocalIp(policy.peer!)) continue;
      const owners = routers.filter((r) => r !== router && r.stack.interfaces().some((i) => i.ip === policy.peer));
      if (!owners.length) {
        row.state = "no-peer";
        continue;
      }
      if (owners.length !== 1) continue;
      const peer = owners[0];
      row.peer = peer.id;
      const reply = echo(net, c, policy.peer!, budget);
      if (reply === undefined) {
        all[all.length - 1].row.overflow = true;
        break;
      }
      if (!reply) {
        row.state = "unreachable";
        continue;
      }
      row.path = true;
      const remoteMaps = all.filter(
        (p) =>
          p.router === peer &&
          p.row.ready &&
          p.row.kind === "site" &&
          p.iface?.ip === policy.peer &&
          p.policy.peer === iface.ip,
      );
      if (!remoteMaps.length && !all[11]?.row.overflow) row.state = "no-peer";
      else if (remoteMaps.length === 1) site(c, remoteMaps[0]);
    }
  }
  return all.map((c) => c.row);
}
