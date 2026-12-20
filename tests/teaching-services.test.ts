// Modified by BTTC Network Teaching Team. See scripts/teaching/PROBES-LICENSE.
// Everything below runs on the simulator's own event queue, without sockets.
import { strict as assert } from "node:assert";
import { test } from "vitest";
import { Network, autoCable } from "../src/engine/network";
import { Host } from "../src/engine/devices/host";
import { Router } from "../src/engine/devices/router";
import { Switch } from "../src/engine/devices/switch";
import { runServices } from "../scripts/teaching/probes";

function fixture(
  { dhcp = false, pool = false, permit = true, outside = true, overload = true, noReturn = false } = {},
  net = new Network(),
  suffix = "",
) {
  const pc = new Host("PC1" + suffix, "pc", "client");
  const dst = new Host("SRV1" + suffix, "server", "outside");
  const edge = new Router("R1" + suffix, "edge");
  const mask = "255.255.255.0";
  const gateway = "10.5.2.1";
  for (const d of [edge, pc, dst]) net.add(d);
  pc.ipConfig = {
    mode: dhcp ? "dhcp" : "static",
    ip: dhcp ? "" : "10.5.2.10",
    mask,
    gateway,
    dns: "",
  };
  dst.ipConfig = {
    mode: "static",
    ip: "203.0.113.2",
    mask,
    gateway: "203.0.113.1",
    dns: "",
  };
  for (const [h, index, ip] of [
    [pc, 0, gateway],
    [dst, 1, "203.0.113.1"],
  ] as const) {
    const name = "GigabitEthernet0/" + index;
    const cfg = edge.ifCfg(name);
    cfg.ip = ip;
    cfg.mask = mask;
    cfg.shutdown = false;
    cfg.nat = index === 0 ? "inside" : outside ? "outside" : undefined;
    const port = edge.port(name)!;
    net.connect(h.nic, port, autoCable(h.nic, port)!);
  }
  if (pool)
    edge.cfg.dhcpPools.push({
      name: "clients",
      network: "10.5.2.0",
      mask,
      defaultRouter: gateway,
    });
  edge.cfg.acls["1"] = {
    type: "standard",
    entries: [
      {
        seq: 10,
        action: permit ? "permit" : "deny",
        protocol: "ip",
        src: { addr: "10.5.2.0", wc: "0.0.0.255" },
      },
    ],
  };
  edge.cfg.nat.rules.push({ iface: "GigabitEthernet0/1", acl: "1", overload });
  edge.applyConfig();
  pc.applyConfig();
  dst.applyConfig();
  if (noReturn) {
    edge.cfg.acls["101"] = {
      type: "extended",
      entries: [
        {
          seq: 10,
          action: "deny",
          protocol: "ip",
          src: { addr: "0.0.0.0", wc: "255.255.255.255" },
        },
      ],
    };
    edge.ifCfg("GigabitEthernet0/1").aclIn = "101";
  }
  return { net, edge, pc, dst };
}

test("fresh DHCP acquisition correlates DORA, lease and server binding; a second probe preserves it", () => {
  const { net, pc, edge } = fixture({ dhcp: true, pool: true });
  const before = JSON.stringify([pc.ipConfig, edge.cfg]);
  const first = runServices(net);
  assert.equal(first.limited, false);
  assert.equal(first.dhcp.clients, 1);
  assert.equal(first.dhcp.verified, 1);
  const row = first.dhcp.probes[0];
  assert.equal(row.server, edge.id);
  assert.equal(row.ip, pc.active.ip);
  assert.equal(row.gateway, "10.5.2.1");
  assert.deepEqual(row.dora, ["discover", "offer", "request", "ack"]);
  const second = runServices(net);
  assert.equal(second.dhcp.verified, 1);
  assert.equal(second.dhcp.retried, 0);
  assert.deepEqual(second.dhcp.probes[0].dora, []);
  assert.equal(JSON.stringify([pc.ipConfig, edge.cfg]), before);
});

test("no pool: a DISCOVER or link-local fallback does not prove DHCP", () => {
  const { net } = fixture({ dhcp: true });
  net.advance(16_000);
  const { dhcp, nat } = runServices(net);
  assert.equal(dhcp.clients, 1);
  assert.equal(dhcp.bound, 0);
  assert.equal(dhcp.verified, 0);
  assert.deepEqual(dhcp.probes[0].dora, ["discover"]);
  assert.equal(dhcp.probes[0].status, "unbound");
  assert.equal(nat.probes.length, 0);
});

test("relay: the remote binding identifies the server independently of the gateway", () => {
  const { net, edge, dst } = fixture({ dhcp: true, permit: false });
  dst.services!.dhcp.enabled = true;
  dst.services!.dhcp.pools = [
    {
      name: "remote",
      defaultRouter: "10.5.2.1",
      dns: "203.0.113.2",
      start: "10.5.2.100",
      mask: "255.255.255.0",
      max: 5,
    },
  ];
  dst.syncServices();
  edge.ifCfg("GigabitEthernet0/0").helpers = [dst.active.ip];
  const { dhcp } = runServices(net);
  assert.equal(dhcp.verified, 1);
  assert.equal(dhcp.probes[0].server, dst.id);
  assert.equal(dhcp.probes[0].gateway, "10.5.2.1");
  assert.equal(dhcp.probes[0].ip, "10.5.2.100");
});

test("PAT: verify address rewrite and return independently for ICMP and HTTP", () => {
  const { net, edge } = fixture({ pool: true });
  const result = runServices(net);
  assert.equal(result.dhcp.clients, 0);
  assert.equal(edge.dhcpServer.bindings.size, 0);
  const [icmp, http] = result.nat.probes;
  assert.equal(icmp.status, "translated_reply");
  assert.equal(icmp.global, "203.0.113.1");
  assert.equal(icmp.after, icmp.before + 1);
  assert.equal(http.status, "translated_reply");
  assert.equal(http.code, 200);
  assert.equal(http.after, http.before + 1);
});

test("ACL excludes the client: both replies can arrive without a translation", () => {
  const { net, edge } = fixture({ permit: false });
  const { nat } = runServices(net);
  assert.equal(nat.probes.length, 2);
  assert.ok(nat.probes.every((p) => p.traversed && !p.translated && p.status === "reply_only"));
  assert.equal(edge.natTable.length, 0);
});

test("inbound filter: a translation is insufficient evidence of success", () => {
  const { net } = fixture({ noReturn: true });
  const { nat } = runServices(net);
  assert.equal(nat.probes.length, 2);
  assert.ok(nat.probes.every((p) => p.translated && p.status === "translated_only"));
});

test("a matching dynamic entry may be reused without counter growth", () => {
  const { net } = fixture({ overload: false });
  const { nat } = runServices(net);
  const http = nat.probes[1];
  assert.equal(http.status, "translated_reply");
  assert.equal(http.before, http.after);
});

test("missing outside role: do not fabricate an Internet target or infer a failure", () => {
  const { net } = fixture({ outside: false });
  const { nat } = runServices(net);
  assert.deepEqual(nat.skipped, ["R1"]);
  assert.equal(nat.reasons[0].reason, "no_active_outside");
  assert.equal(nat.probes.length, 0);
});

test("independent exits get separate samples, within a fixed protocol budget", () => {
  for (const n of [7, 13]) {
    const net = new Network();
    for (let i = 0; i < n; i++) fixture({}, net, "-" + i);
    const { nat, limited } = runServices(net);
    assert.equal(nat.routers, n);
    assert.equal(nat.probes.length, 12);
    assert.equal(new Set(nat.probes.map((p) => p.device)).size, Math.min(n, 12));
    assert.equal(nat.skipped.length, Math.max(n - 12, 0));
    assert.equal(limited, n > 12);
    for (const p of nat.probes) {
      assert.equal(p.status, "translated_reply");
      assert.equal(p.source.split("-")[1], p.target.split("-")[1]);
    }
  }
});

test("a host-only permit cannot hide other hosts on that same network", () => {
  const { net, edge, pc } = fixture();
  const second = new Host("PC2", "pc", "client2");
  const sw = new Switch("S1", "access");
  net.add(sw);
  net.add(second);
  net.disconnect(pc.nic.link!.id);
  const ports = [edge.port("GigabitEthernet0/0")!, pc.nic, second.nic];
  ports.forEach((p, i) => net.connect(p, sw.ports[i], autoCable(p, sw.ports[i])!));
  second.ipConfig = { ...pc.ipConfig, ip: "10.5.2.11" };
  second.applyConfig();
  edge.cfg.acls["1"].entries[0].src = { addr: second.ipConfig.ip, wc: "0.0.0.0" };
  edge.applyConfig();
  net.advance(45000);
  const { nat } = runServices(net);
  assert.deepEqual(
    nat.probes.filter((p) => p.protocol === "icmp").map((p) => [p.source, p.status]),
    [[second.id, "translated_reply"], [pc.id, "reply_only"]],
  );
});

test("test a private-to-external path even with all NAT configuration missing", () => {
  const { net, edge, pc, dst } = fixture();
  edge.cfg.nat.rules.length = 0;
  edge.ifCfg("GigabitEthernet0/0").nat = undefined;
  edge.ifCfg("GigabitEthernet0/1").nat = undefined;
  edge.applyConfig();
  const before = JSON.stringify(edge.cfg);
  const { nat } = runServices(net);
  assert.equal(nat.routers, 1);
  assert.deepEqual(nat.probes.map((p) => p.protocol), ["icmp", "http"]);
  assert.ok(nat.probes.every((p) => p.source === pc.id && p.target === dst.id && p.device === edge.id));
  assert.ok(nat.probes.every((p) => p.traversed && !p.translated && p.status === "reply_only"));
  assert.equal(JSON.stringify(edge.cfg), before);
  dst.ipConfig.ip = "10.7.0.2";
  dst.ipConfig.gateway = "10.7.0.1";
  dst.applyConfig();
  assert.equal(runServices(net).nat.probes.length, 0);
});

test("a second network is sampled even after a success and even when omitted by the ACL", () => {
  for (const mode of ["broken gateway", "success", "acl miss"]) {
    const { net, edge, pc } = fixture();
    const second = new Host("PC2", "pc", "client2");
    net.add(second);
    const cfg = edge.ifCfg("GigabitEthernet0/2");
    cfg.ip = "10.5.3.1";
    cfg.mask = "255.255.255.0";
    cfg.shutdown = false;
    cfg.nat = "inside";
    if (mode !== "acl miss") edge.cfg.acls["1"].entries.push({
      seq: 20,
      action: "permit",
      protocol: "ip",
      src: { addr: "10.5.3.0", wc: "0.0.0.255" },
    });
    edge.applyConfig();
    const port = edge.port("GigabitEthernet0/2")!;
    net.connect(second.nic, port, autoCable(second.nic, port)!);
    second.ipConfig = {
      mode: "static",
      ip: "10.5.3.10",
      mask: cfg.mask,
      gateway: cfg.ip,
      dns: "",
    };
    second.applyConfig();
    if (mode === "broken gateway") {
      pc.ipConfig.gateway = "10.5.2.254";
      pc.applyConfig();
    }
    const { nat } = runServices(net);
    assert.deepEqual(
      nat.probes.map((p) => p.attempt),
      [1, 1, 2, 2],
    );
    const last = nat.probes.at(-1)!;
    assert.equal(last.source, second.id);
    assert.equal(last.status, mode === "acl miss" ? "reply_only" : "translated_reply");
    assert.equal(nat.probes[0].status, mode === "broken gateway" ? "unverified" : "translated_reply");
  }
});

test("do not reuse an inside global reserved for another static mapping", () => {
  const { net, edge } = fixture();
  edge.cfg.nat.statics.push({ inside: "10.5.2.9", global: "203.0.113.1" });
  const { nat } = runServices(net);
  assert.equal(nat.probes[0].translated, false);
  assert.equal(nat.probes[0].reply, false);
  assert.equal(edge.natTable.length, 0);
});
test("distinguish a cold ARP loss from a successful retry", () => {
  const { net } = fixture();
  const probe = runServices(net).nat.probes[0];
  assert.equal(probe.echoes[0].reply, false);
  assert.equal(probe.echoes[0].observedDrops[0].cause, "arp");
  assert.equal(probe.echoes.at(-1)?.translated, true);
  assert.equal(probe.echoes.at(-1)?.reply, true);
});
test("expired bindings no longer reserve addresses", () => {
  const { net, edge, pc } = fixture({ dhcp: true, pool: true });
  edge.cfg.dhcpPools[0].lease = 120;
  runServices(net);
  assert.equal(edge.dhcpServer.bindings.size, 1);
  pc.setPower(false);
  net.advance(130000);
  edge.dhcpServer.expire();
  assert.equal(edge.dhcpServer.bindings.size, 0);
});
