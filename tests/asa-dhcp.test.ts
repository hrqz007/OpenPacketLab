// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { Host } from "../src/engine/devices/host";
import { Router } from "../src/engine/devices/router";
import { ImportBoundary } from "../src/engine/devices/boundary";
import { Network, autoCable, type Port } from "../src/engine/network";
import { installAsaDhcp } from "../src/interop/asaDhcp";
import { parseXml } from "../src/interop/xml";
import { observeDhcpRelays, runServices } from "../scripts/teaching/probes";

const source = [
  "interface Ethernet0/0", "switchport access vlan 90",
  "interface Ethernet0/3", "switchport access vlan 120",
  "interface Vlan90", "nameif uplink", "security-level 10", "ip address 10.1.1.2 255.255.255.252",
  "interface Vlan120", "nameif srv", "security-level 70", "ip address 10.2.2.1 255.255.255.0",
  "route uplink 10.5.0.0 255.255.255.0 10.1.1.1 1",
  "access-list R extended permit udp host 10.5.0.1 host 10.2.2.8 eq bootps",
  "access-list S extended permit udp 10.2.2.0 255.255.255.0 10.5.0.0 255.255.255.0",
  "access-group R in interface uplink", "access-group S in interface srv",
].join("\n");

function experiment(config = source) {
  const net = new Network();
  const pc = new Host("client", "pc", "pc");
  const relay = new Router("relay", "router");
  const server = new Host("server", "server", "server");
  const asa = new ImportBoundary("pt0", "firewall", "firewall", "ASA");
  asa.setPorts(["Ethernet0/3", "Ethernet0/0"]);
  for (const d of [pc, relay, server, asa]) net.add(d);
  const mask = "255.255.255.0";
  pc.ipConfig = { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" };
  server.ipConfig = { mode: "static", ip: "10.2.2.8", mask, gateway: "10.2.2.1", dns: "" };
  server.services!.dhcp = { enabled: true, pools: [
    { name: "Lab", start: "10.5.0.20", max: 10, mask, defaultRouter: "10.5.0.1", dns: "" },
  ] };
  server.syncServices();
  Object.assign(relay.ifCfg("GigabitEthernet0/0"), { ip: "10.5.0.1", mask, helpers: ["10.2.2.8"], shutdown: false });
  Object.assign(relay.ifCfg("GigabitEthernet0/1"), { ip: "10.1.1.1", mask: "255.255.255.252", shutdown: false });
  relay.cfg.routes.push({ network: "10.2.2.0", mask, nextHop: "10.1.1.2", ad: 1 });
  for (const d of [pc, server, relay]) d.applyConfig();
  const wire = (p: Port, q: Port) => net.connect(p, q, autoCable(p, q)!);
  wire(pc.nic, relay.port("GigabitEthernet0/0")!);
  wire(relay.port("GigabitEthernet0/1")!, asa.port("Ethernet0/0")!);
  wire(asa.port("Ethernet0/3")!, server.nic);
  const lines = config.split("\n").map(line => "<LINE>" + line + "</LINE>").join("");
  const scene = parseXml("<DEVICES><DEVICE><ENGINE><TYPE>ASA</TYPE><RUNNINGCONFIG>" + lines + "</RUNNINGCONFIG></ENGINE></DEVICE></DEVICES>");
  const observation = installAsaDhcp(net, scene)[0];
  const observed = observeDhcpRelays(net);
  net.advance(5000);
  const { dhcp } = runServices(net, new Map(), observed);
  return { net, pc, server, asa, observation, dhcp };
}

it("only forwards the saved DHCP relay path and confirms a live binding at each end", () => {
  const { observation, dhcp, asa, pc, net } = experiment();
  expect(observation).toMatchObject({ status: "modeled", reason: "relay-only", denied: 0 });
  expect(observation.forwarded).toBeGreaterThanOrEqual(4);
  expect(dhcp).toMatchObject({ clients: 1, verified: 1, probes: [{
    device: "client", server: "server", ip: "10.5.0.20", relay: "10.5.0.1", exchange: ["discover", "offer", "request", "ack"],
  }] });
  const results: string[] = [];
  pc.stack.sendEcho("10.2.2.8", { timeout: 1000 }, r => results.push(r.kind));
  net.advance(2000);
  expect(results).toEqual(["timeout"]);
  expect(asa.serialize()).not.toHaveProperty("routes");
  expect(JSON.stringify(observation)).not.toMatch(/10\.|access-list|uplink/);
});

it("requires live reply routing even when the server receives a relayed discover", () => {
  const { observation, dhcp } = experiment(source.replace(/^route .+$/m, ""));
  expect(observation).toMatchObject({ status: "modeled", denied: 0 });
  expect(observation.forwarded).toBeGreaterThan(0);
  expect(dhcp).toMatchObject({ verified: 0, incomplete: 1 });
});

it.each([
  ["permit udp host", "deny udp any any\naccess-list R extended permit udp host"],
  ["permit udp 10.2.2.0", "deny udp 10.2.2.0"],
  ["host 10.5.0.1", "host 10.5.0.77"],
  ["permit udp host", "permit tcp host"],
])("honors the first matching rule and implicit deny when changing %s", (from, to) => {
  const { observation, dhcp } = experiment(source.replace(from, to));
  expect(observation.status).toBe("modeled");
  expect(observation.denied).toBeGreaterThan(0);
  expect(dhcp).toMatchObject({ verified: 0, incomplete: 1 });
});

it.each([
  ["nameif srv", "nameif srv\nshutdown", "interfaces"],
  ["vlan 120", "vlan 90", "interfaces"],
  ["security-level 70", "security-level 10", "interfaces"],
  ["10.1.1.1 1", "10.1.1.3 1", "route"],
  ["access-group S", "access-group Missing", "acl"],
  ["udp host", "udp object-group", "acl"],
  ["access-group S in interface srv", "nat (srv,uplink) dynamic interface", "configuration"],
  ["access-group S in interface srv", "service-policy other global", "configuration"],
])("keeps unsupported policy and ambiguous interfaces as boundaries for %s", (from, to, reason) => {
  const { observation, dhcp } = experiment(source.replace(from, to));
  expect(observation).toMatchObject({ status: "unsupported", reason, forwarded: 0 });
  // A closed boundary can stop neighbor resolution before a datagram leaves
  // the relay. Neither a server nor an address may be invented in that case.
  expect(dhcp).toMatchObject({ verified: 0, bound: 0 });
});
