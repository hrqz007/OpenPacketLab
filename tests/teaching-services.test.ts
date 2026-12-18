// Modified by BTTC Network Teaching Team. See scripts/teaching/PROBES-LICENSE.
// Everything below runs on the simulator's own event queue, without sockets.
import { strict as assert } from "node:assert";
import { test } from "vitest";
import { Network, autoCable } from "../src/engine/network";
import { Host } from "../src/engine/devices/host";
import { Router } from "../src/engine/devices/router";
import { runServices } from "../scripts/teaching/probes";

function fixture({ dhcp = false, pool = false, permit = true, outside = true, overload = true, noReturn = false } = {}) {
  const net = new Network();
  const pc = new Host("PC1", "pc", "client");
  const dst = new Host("SRV1", "server", "outside");
  const edge = new Router("R1", "edge");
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

test("a second inside network is tried after a failed path, never after success", () => {
  for (const broken of [true, false]) {
    const { net, edge, pc } = fixture();
    const second = new Host("PC2", "pc", "client2");
    net.add(second);
    const cfg = edge.ifCfg("GigabitEthernet0/2");
    cfg.ip = "10.5.3.1";
    cfg.mask = "255.255.255.0";
    cfg.shutdown = false;
    cfg.nat = "inside";
    edge.cfg.acls["1"].entries.push({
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
    if (broken) {
      pc.ipConfig.gateway = "10.5.2.254";
      pc.applyConfig();
    }
    const { nat } = runServices(net);
    assert.deepEqual(
      nat.probes.map((p) => p.attempt),
      broken ? [1, 1, 2, 2] : [1, 1],
    );
    const last = nat.probes.at(-1)!;
    assert.equal(last.source, broken ? second.id : pc.id);
    assert.equal(last.status, "translated_reply");
    if (broken) assert.equal(nat.probes[0].status, "unverified");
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
