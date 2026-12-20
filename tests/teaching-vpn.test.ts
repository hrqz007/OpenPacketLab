// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { it, expect } from "vitest";
import { Router } from "../src/engine/devices/router";
import { ImportBoundary } from "../src/engine/devices/boundary";
import { autoCable, Network, type Port } from "../src/engine/network";
import { Host } from "../src/engine/devices/host";
import { simulateXml } from "../scripts/teaching/evaluate";
import { vpnStudy } from "../scripts/teaching/vpn";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { loadProject } from "../src/engine/project";

const router = (lines: string[]) =>
  "<DEVICE><ENGINE><TYPE>Router</TYPE><RUNNINGCONFIG>" +
  lines.map((line) => "<LINE>" + line + "</LINE>").join("") +
  "</RUNNINGCONFIG></ENGINE></DEVICE>";
const device = (kind: string) => "<DEVICE><ENGINE><TYPE>" + kind + "</TYPE></ENGINE></DEVICE>";
const link = (from: number, port: number, to: number, other: string) =>
  "<LINK><CABLE><TYPE>eCrossOver</TYPE><FROM>" +
  from +
  "</FROM><TO>" +
  to +
  "</TO>" +
  "<PORT>GigabitEthernet0/" +
  port +
  "</PORT><PORT>" +
  other +
  "</PORT></CABLE></LINK>";
const list = { device: "pt0", list: 1, entry: "vpn", accept: "permit", reject: "deny", timeout: "empty" };
const remote = [
  "aaa new-model",
  "aaa authentication login students group radius local",
  "aaa authorization network grants local",
  "crypto isakmp client configuration group POLICY_PRIVATE",
  " pool assigned",
  " netmask 255.255.255.0",
  "!",
  "crypto ipsec transform-set SET esp-aes esp-sha-hmac",
  "crypto dynamic-map DYN 20",
  " set transform-set SET",
  "!",
  "crypto map OUT client authentication list students",
  "crypto map OUT isakmp authorization list grants",
  "crypto map OUT client configuration address respond",
  "crypto map OUT 10 ipsec-isakmp dynamic DYN",
  "!",
  "interface GigabitEthernet0/0",
  " ip address 192.0.2.1 255.255.255.252",
  " no shutdown",
  " crypto map OUT",
  "!",
  "ip local pool assigned 10.80.0.10 10.80.0.20",
];
const underlay = ["interface GigabitEthernet0/0", " ip address 192.0.2.2 255.255.255.252", " no shutdown", "!"];
function site(a: number, b: number) {
  return [
    "crypto ipsec transform-set SET" + a + " esp-aes esp-sha-hmac",
    "crypto map SITE 13 ipsec-isakmp",
    "! configuration comment",
    " set peer 192.0.2." + b,
    " set transform-set SET" + a,
    " match address 100",
    "!",
    "interface GigabitEthernet0/0",
    " ip address 192.0.2." + a + " 255.255.255.252",
    " no shutdown",
    " crypto map SITE",
    "!",
    "interface GigabitEthernet0/1",
    " ip address 10." + a + ".0.1 255.255.255.0",
    " no shutdown",
    "!",
    "ip route 10." + b + ".0.0 255.255.255.0 192.0.2." + b,
    "access-list 100 permit ip 10." + a + ".0.0 0.0.0.255 10." + b + ".0.0 0.0.0.255",
  ];
}
function lab(a = remote, b = underlay, decisions = [list], endHost?: { ip: string; gateway: string }) {
  const xml =
    "<PACKETTRACER5><NETWORK><DEVICES>" +
    router(a) +
    router(b) +
    device("Pc") +
    device("Pc") +
    "</DEVICES><LINKS>" +
    link(0, 0, 1, "GigabitEthernet0/0") +
    link(0, 1, 2, "FastEthernet0") +
    link(1, 1, 3, "FastEthernet0") +
    "</LINKS></NETWORK></PACKETTRACER5>";
  const { project, report } = convertPacketTracerXml(xml);
  const { net } = loadProject(project);
  if (endHost) {
    const pc = net.devices.get("pt2") as Host;
    Object.assign(pc.ipConfig, { mode: "static", mask: "255.255.255.0", ...endHost });
    pc.applyConfig();
  }
  net.runUntil(30000, 5000);
  return vpnStudy(xml, net, report.physicalPorts, decisions);
}
it("checks a remote profile against the recorded login list and real virtual neighbor", () => {
  const rows = lab();
  expect(rows).toEqual([
    {
      device: "pt0",
      sequence: 10,
      kind: "remote",
      applied: true,
      ready: true,
      acl: "absent",
      transforms: true,
      aaa: true,
      pool: true,
      state: "no-client",
      path: true,
      port: "GigabitEthernet0/0",
      peer: "pt1",
      loginList: 1,
      trials: [1, 0, 1],
      control: [0, 0, 0],
      gated: [1, 0, 0],
      inside: { capacity: 11, prefix: 24, slot: 0, probes: [] },
      profile: {
        ike: "unknown",
        cipher: "unknown",
        auth: "unknown",
        group: 0,
        hash: "unknown",
        esp: "aes128",
        integrity: "sha1",
      },
    },
  ]);
  expect(JSON.stringify(rows)).not.toMatch(/students|POLICY_PRIVATE|assigned|192\.0\.|10\.80\./);
});
const ike = ["crypto isakmp policy 5", " encr aes 256", " authentication pre-share", " group 2"];
it("keeps declared IKE separate from the bound transform, with no invented defaults or runtime state", () => {
  const [draft, active] = lab([
    ...ike,
    "!",
    "crypto isakmp key ANONYMOUS address 192.0.2.2",
    "crypto ipsec transform-set UNRELATED esp-3des esp-md5-hmac",
    "crypto map UNUSED 13 ipsec-isakmp",
    " set transform-set UNRELATED",
    "!",
    ...remote.map((l) => l.replace("esp-aes", "esp-3des")),
  ]);
  expect(draft.profile).toBeUndefined();
  expect(active.state).toBe("no-client");
  expect(active.profile).toEqual({
    ike: "v1",
    cipher: "aes256",
    auth: "psk",
    group: 2,
    hash: "unknown",
    esp: "3des",
    integrity: "sha1",
  });
  expect(JSON.stringify(active)).not.toMatch(/UNRELATED|ANONYMOUS|192\.0\.2|SET|POLICY_PRIVATE/);
  const [detached] = lab([...ike, ...remote.filter((l) => l !== " crypto map OUT")]);
  expect(detached.profile).toBeUndefined();
});
it("accepts only the algorithms explicitly present within the ISAKMP policy and selected transform", () => {
  const [active] = lab([
    "crypto isakmp policy 6",
    " encryption aes 192",
    " authentication rsa-sig",
    " hash sha256",
    " group 14",
    "!",
    " group 2",
    " hash md5",
    ...remote.map((l) => l.replace("esp-aes esp-sha-hmac", "esp-sha256-hmac esp-aes 256")),
  ]);
  expect(active.profile).toEqual({
    ike: "v1",
    cipher: "aes192",
    auth: "rsa",
    group: 14,
    hash: "sha256",
    esp: "aes256",
    integrity: "sha256",
  });
});
it("does not merge multiple IKE policies or pick one of several ESP alternatives", () => {
  const [multiple] = lab([
    ...ike,
    "!",
    "crypto isakmp policy 22",
    " hash sha",
    "!",
    "crypto ipsec transform-set OTHER esp-aes esp-md5-hmac",
    ...remote.map((l) => l.replace("set transform-set SET", "set transform-set SET OTHER")),
  ]);
  expect(multiple.profile).toEqual({
    ike: "v1",
    cipher: "unknown",
    auth: "unknown",
    group: 0,
    hash: "unknown",
    esp: "unknown",
    integrity: "unknown",
  });
  const [duplicates] = lab([...ike, "encryption aes", "group 14", "hash arbitrary", ...remote]);
  expect(duplicates.profile).toMatchObject({ cipher: "unknown", group: 0, hash: "unknown" });
  expect(JSON.stringify(duplicates)).not.toContain("arbitrary");
  for (const override of [[" hash arbitrary"], [" hash sha", " hash sha256"], [" no hash"]]) {
    const [conflict] = lab([...ike, ...override, ...remote]);
    expect(conflict.profile?.ike).toBe("unknown");
  }
});
it("leaves local fallback and unobserved server decisions unresolved", () => {
  expect(lab(remote, underlay, [{ ...list, timeout: "local" }])[0].gated).toEqual([1, 0, -1]);
  expect(lab(remote, underlay, [{ ...list, accept: "untested", reject: "untested" }])[0].gated).toEqual([-1, -1, 0]);
  expect(lab(remote, underlay, [{ ...list, list: 2 }])[0].gated).toBeUndefined();
  expect(lab(remote, underlay, [{ ...list, entry: "line" }])[0].gated).toBeUndefined();
  expect(lab(remote, underlay, [{ ...list, device: "pt1" }])[0].gated).toBeUndefined();
});
it("does not borrow a standalone static draft's selector for the active remote profile", () => {
  const [draft, active] = lab([
    "crypto map DRAFT 13 ipsec-isakmp",
    "! unfinished entry",
    " set peer 192.0.2.2",
    " set transform-set SET",
    " match address 100",
    "!",
    ...remote,
  ]);
  expect(draft).toMatchObject({
    state: "draft",
    applied: false,
    ready: false,
    acl: "missing",
    transforms: true,
    trials: [],
  });
  expect(active).toMatchObject({ state: "no-client", acl: "absent", trials: [1, 0, 1] });
});
it.each([
  ["ip local pool assigned", "ip local pool ignored", "pool"],
  ["set transform-set SET", "set transform-set MISSING", "transforms"],
  ["login students", "login ignored", "aaa"],
  ["10.80.0.20", "10.80.0.1", "pool"],
  ["10.80.0.20", "10.80.1.20", "pool"],
])("fails closed when %s is inconsistent", (from, to, key) => {
  const [r] = lab(remote.map((l) => l.replace(from, to)));
  expect(r).toMatchObject({ state: "incomplete", ready: false, [key]: false, trials: [] });
});
it("does not send traffic on a disabled interface", () => {
  const [r] = lab(remote.map((l) => l.replace("no shutdown", "shutdown")));
  expect(r).toMatchObject({ state: "down", path: false, trials: [] });
});
it("matches only reciprocal traffic on a live routed pair", () => {
  const rows = lab(site(1, 2), site(2, 1));
  expect(rows).toHaveLength(2);
  for (const r of rows)
    expect(r).toMatchObject({
      applied: true,
      ready: true,
      kind: "site",
      state: "matched",
      path: true,
      acl: "ok",
      trials: [1, 0, 1],
      control: [0, 0, 0],
    });
});
it("requires both selectors, both inside routes and a corresponding peer", () => {
  const a = site(1, 2),
    b = site(2, 1);
  for (const variant of [
    b.map((x) => x.replace("permit ip", "deny ip")),
    b.filter((x) => !x.startsWith("ip route")),
    b.map((x) => x.replace("esp-aes", "esp-3des")),
  ]) {
    for (const r of lab(a, variant)) expect(r).toMatchObject({ state: "indeterminate", path: true, trials: [] });
  }
  expect(lab(a, underlay)[0]).toMatchObject({ state: "no-peer", path: true, trials: [] });
  expect(
    lab(
      a.filter((x) => !x.startsWith("access-list")),
      b,
    )[0],
  ).toMatchObject({ state: "incomplete", acl: "missing", trials: [] });
});
it("caps the summary and signals unreported entries", () => {
  const rows = lab(Array.from({ length: 18 }, (_, i) => "crypto map EMPTY " + (i + 1) + " ipsec-isakmp"));
  expect(rows).toHaveLength(12);
  expect(rows.at(-1)?.overflow).toBe(true);
});

it("withholds the positive verdict when multiple entries compete or translation may rewrite a selector", () => {
  const [competing] = lab([...remote, "crypto map OUT 20 ipsec-isakmp"]);
  expect(competing).toMatchObject({ state: "indeterminate", trials: [] });
  const [nat] = lab(
    [
      ...site(1, 2),
      "access-list 1 permit 10.1.0.0 0.0.0.255",
      "ip nat inside source list 1 interface GigabitEthernet0/0 overload",
    ],
    site(2, 1),
  );
  expect(nat).toMatchObject({ state: "indeterminate", trials: [] });
});
it("reports a broad negative-control match without calling the peer pair verified", () => {
  const broaden = (a: string[]) =>
    a.map((l) => (l.startsWith("access-list") ? "access-list 100 permit ip any any" : l));
  const rows = lab(broaden(site(1, 2)), broaden(site(2, 1)));
  for (const r of rows) expect(r).toMatchObject({ state: "indeterminate", control: [1, 0, 1] });
});

it("does not schedule an inactive startup map even when a different router has a live policy", () => {
  const former =
    "<DEVICE><ENGINE><TYPE>Router</TYPE><RUNNINGCONFIG><LINE>!</LINE></RUNNINGCONFIG>" +
    "<STARTUPCONFIG><LINE>crypto map EARLIER 11 ipsec-isakmp</LINE></STARTUPCONFIG></ENGINE></DEVICE>";
  const topology = (other: string) =>
    "<PACKETTRACER5><NETWORK><DEVICES>" + former + other + "</DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
  expect(simulateXml(topology("")).access).toBeUndefined();
  const current = router(["crypto map CURRENT 10 ipsec-isakmp"]);
  expect(simulateXml(topology(current)).access?.vpn.map((v) => v.device)).toEqual(["pt1"]);
});

const local = { ip: "10.1.1.5", gateway: "10.1.1.1" };
const access = [
  ...remote,
  "interface GigabitEthernet0/1",
  " ip address 10.1.1.1 255.255.255.0",
  " no shutdown",
  "!",
  "ip route 0.0.0.0 0.0.0.0 192.0.2.2",
];
it("runs a bounded inner ICMP trial from the leased slot and checks echoed data", () => {
  const run = () => lab(access, underlay, [list], local)[0].inside!;
  const a = run(),
    b = run();
  expect(a.probes).toHaveLength(1);
  const p = a.probes[0];
  expect(p).toMatchObject({ kind: "host", target: "pt2", state: "reply", arrived: 1, replies: 1 });
  expect(p.nonce).toMatch(/^[a-f0-9]{32}$/);
  expect(p.echo).toEqual(p.nonce);
  expect(p.replySeq).toBe(p.sent);
  expect(b.probes[0].nonce).not.toBe(p.nonce);
  expect(JSON.stringify(a)).not.toContain("10.");
});
it("never infers replies without the return path", () => {
  for (const [config, host] of [
    [access.slice(0, -1), local],
    [access, { ...local, gateway: "" }],
  ] as const) {
    const p = lab(config, underlay, [list], host)[0].inside!.probes[0];
    expect(p).toMatchObject({ state: "return", replies: 0 });
    expect(p.arrived).toBeGreaterThan(0);
    expect(p.echo).toBeUndefined();
  }
});
it("honors a saved outbound ACL before forwarding the decapsulated datagram", () => {
  const deny = access.flatMap((line) =>
    line === "interface GigabitEthernet0/1" ? [line, " ip access-group 105 out"] : [line],
  );
  const p = lab(
    [...deny, "access-list 105 deny icmp any any", "access-list 105 permit ip any any"],
    underlay,
    [list],
    local,
  )[0].inside!.probes[0];
  expect(p).toMatchObject({ state: "blocked", arrived: 0, replies: 0 });
  expect(p.echo).toBeUndefined();
});
it("an observed PAT rewrite is not a reply for the selected inner endpoint", () => {
  const pat = access.flatMap((line) =>
    line === "interface GigabitEthernet0/1"
      ? [line, " ip nat inside"]
      : line === "interface GigabitEthernet0/0"
        ? [line, " ip nat outside"]
        : [line],
  );
  const p = lab(
    [
      ...pat,
      "access-list 1 permit 10.1.1.0 0.0.0.255",
      "ip nat inside source list 1 interface GigabitEthernet0/0 overload",
    ],
    underlay,
    [list],
    local,
  )[0].inside!.probes[0];
  expect(p).toMatchObject({
    state: "translated",
    arrived: 1,
    replies: 0,
    patControl: { exempt: "reply", restored: "translated" },
  });
  expect(p.echo).toBeUndefined();
});
it("skips occupied pool entries, split ACLs and unknown permits", () => {
  const used = access.map((line) => line.replace("10.80.0.10 10.80.0.20", "10.1.1.5 10.1.1.10"));
  expect(lab(used, underlay, [list], local)[0].inside).toMatchObject({ slot: 1, capacity: 6 });
  expect(lab(access, underlay, [{ ...list, accept: "untested" }], local)[0].inside).toBeUndefined();
  expect(
    lab(
      access.flatMap((l) => (l === " pool assigned" ? [l, " acl 111"] : [l])),
      underlay,
      [list],
      local,
    )[0].inside,
  ).toBeUndefined();
});

function firewalled(rule: "permit" | "block-request" | "block-reply" | "missing-route" | "udp-only") {
  const net = new Network();
  const gw = new Router("pt0", "router"),
    peer = new Router("pt1", "peer");
  const host = new Host("pt2", "server", "host");
  const asa = new ImportBoundary("pt3", "fw", "firewall", "ASA");
  asa.setPorts(["Ethernet0/1", "Ethernet0/0"]);
  for (const d of [gw, peer, host, asa]) net.add(d);
  const mask = "255.255.255.0",
    wanMask = "255.255.255.252";
  host.ipConfig = { mode: "static", ip: "10.2.2.8", mask, gateway: "10.2.2.1", dns: "" };
  Object.assign(gw.ifCfg("GigabitEthernet0/0"), { ip: "192.0.2.1", mask: wanMask, shutdown: false });
  Object.assign(peer.ifCfg("GigabitEthernet0/0"), { ip: "192.0.2.2", mask: wanMask, shutdown: false });
  Object.assign(gw.ifCfg("GigabitEthernet0/1"), { ip: "10.5.0.1", mask, shutdown: false });
  gw.cfg.routes.push(
    { network: "10.2.2.0", mask, nextHop: "10.5.0.2", ad: 1 },
    { network: "0.0.0.0", mask: "0.0.0.0", nextHop: "192.0.2.2", ad: 1 },
  );
  const wire = (a: Port, b: Port) => net.connect(a, b, autoCable(a, b)!);
  wire(gw.port("GigabitEthernet0/0")!, peer.port("GigabitEthernet0/0")!);
  wire(gw.port("GigabitEthernet0/1")!, asa.port("Ethernet0/0")!);
  wire(host.nic, asa.port("Ethernet0/1")!);
  gw.applyConfig();
  peer.applyConfig();
  host.applyConfig();
  net.advance(45000);
  const lines = [
    "interface Ethernet0/0",
    "switchport access vlan 3",
    "interface Ethernet0/1",
    "switchport access vlan 2",
    "interface Vlan3",
    "nameif outside",
    "security-level 0",
    "ip address 10.5.0.2 255.255.255.0",
    "interface Vlan2",
    "nameif inside",
    "security-level 100",
    "ip address 10.2.2.1 255.255.255.0",
    ...(rule === "missing-route" ? [] : ["route outside 0.0.0.0 0.0.0.0 10.5.0.1 1"]),
    ...(rule === "block-request" ? ["access-list OUT extended deny icmp any any"] : []),
    ...(rule === "block-reply" ? ["access-list IN extended deny icmp any any"] : []),
    "access-list OUT extended permit " + (rule === "udp-only" ? "udp" : "icmp") + " any any",
    "access-list IN extended permit ip any any",
    "access-group OUT in interface outside",
    "access-group IN in interface inside",
  ];
  const xml =
    "<PACKETTRACER5><NETWORK><DEVICES>" +
    router(remote) +
    router(underlay) +
    device("Server") +
    router(lines).replace("<TYPE>Router", "<TYPE>ASA") +
    "</DEVICES></NETWORK></PACKETTRACER5>";
  return vpnStudy(xml, net, {}, [list])[0]?.inside?.probes[0];
}
it("observes both ASA ingress decisions, not RADIUS success or a one-sided ACL", () => {
  expect(firewalled("permit")).toMatchObject({ kind: "server", state: "reply", replies: 1 });
  expect(firewalled("block-request")).toMatchObject({ state: "blocked", arrived: 0, replies: 0 });
  expect(firewalled("udp-only")).toMatchObject({ state: "blocked", arrived: 0, replies: 0 });
  expect(firewalled("block-reply")).toMatchObject({ state: "blocked", arrived: 1, replies: 0 });
  expect(firewalled("missing-route")).toMatchObject({ state: "return", replies: 0 });
});
