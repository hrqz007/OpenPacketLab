// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { simulateXml } from "../scripts/teaching/evaluate";
import { runServices } from "../scripts/teaching/probes";
import { Network, autoCable, type Port } from "../src/engine/network";
import { Host } from "../src/engine/devices/host";
import { ImportBoundary } from "../src/engine/devices/boundary";
import { Router } from "../src/engine/devices/router";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { loadProject } from "../src/engine/project";
import { Switch } from "../src/engine/devices/switch";
import { runningConfig } from "../src/engine/cli/show";

// Host comes before its server. Both must be read before deciding whether
// there is enough independent evidence to run the optional recovery copy.
const lab = `<PACKETTRACER5><NETWORK><DEVICES>
<DEVICE><ENGINE><TYPE>Pc</TYPE>
  <GATEWAY>10.0.0.1</GATEWAY><DNS_CLIENT><SERVER_IP>10.0.0.2</SERVER_IP></DNS_CLIENT>
  <PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER><PORT_DHCP_ENABLE>false</PORT_DHCP_ENABLE>
    <PORT_DNS>10.0.0.2</PORT_DNS><IP/><SUBNET/></PORT>
  <DHCP_CLIENT><PORT_DATA_MAP><PORT_DATA_ENTRY><PORT>FastEthernet0</PORT></PORT_DATA_ENTRY></PORT_DATA_MAP></DHCP_CLIENT>
</ENGINE></DEVICE>
<DEVICE><ENGINE><TYPE>MultiLayerSwitch</TYPE><RUNNINGCONFIG>
  <LINE>ip routing</LINE><LINE>ip dhcp pool Users</LINE><LINE> network 10.0.0.0 255.255.255.0</LINE>
  <LINE> default-router 10.0.0.1</LINE><LINE> dns-server 10.0.0.2</LINE><LINE>!</LINE>
  <LINE>interface Vlan1</LINE><LINE> ip address 10.0.0.1 255.255.255.0</LINE>
</RUNNINGCONFIG></ENGINE></DEVICE></DEVICES>
<LINKS><LINK><CABLE><TYPE>eStraightThrough</TYPE><FROM>0</FROM><TO>1</TO>
<PORT>FastEthernet0</PORT><PORT>FastEthernet0/1</PORT></CABLE></LINK></LINKS>
</NETWORK></PACKETTRACER5>`;

it("preserves saved settings and independently confirms recovered gateway, DNS and binding", () => {
  const saved = simulateXml(lab);
  expect(saved.imported.clientFlags).toEqual(["pt0"]);
  expect(saved.imported.inferredDhcp).toEqual(["pt0"]);
  expect(saved.services?.dhcp).toMatchObject({ clients: 0, inferred: 0, verified: 0 });
  const result = simulateXml(lab, "restore");
  expect(result.profile).toBe("restore");
  expect(result.services?.dhcp).toMatchObject({
    clients: 1, inferred: 1, inferredVerified: 1, verified: 1,
    probes: [{ device: "pt0", server: "pt1", inferred: true, optionsMatch: true, exchange: ["discover", "offer", "request", "ack"] }],
  });
  expect(saved.bindings).toEqual([]);
  expect(simulateXml(lab).bindings).toEqual([]);
});

it.each([
  ["<PORT_DNS>10.0.0.2", "<PORT_DNS>10.0.0.3"],
  ["<GATEWAY>10.0.0.1", "<GATEWAY>10.0.0.3"],
  ["dns-server 10.0.0.2", "dns-server 10.0.0.3"],
  ["network 10.0.0.0", "network 10.0.1.0"],
  ["<LINE>ip routing", "<LINE>no service dhcp</LINE><LINE>ip routing"],
])("keeps weaker evidence out of recovery when changing %s", (a, b) => {
  const input = lab.replace(a, b);
  const run = simulateXml(input, "restore");
  expect(run.imported.clientFlags).toEqual(["pt0"]);
  expect(run.imported.inferredDhcp).toEqual([]);
  expect(run.services?.dhcp.clients).toBe(0);
  expect(simulateXml(input, true).services?.dhcp).toMatchObject({ clients: 1, inferred: 0, inferredVerified: 0 });
});

it.each([
  ["<IP/>", "<IP>10.0.0.9</IP>"],
  ["<SUBNET/>", "<SUBNET>255.255.255.0</SUBNET>"],
  ["<POWER>true", "<POWER>false"],
  ["<PORT>FastEthernet0", "<PORT>Wireless0"],
  ["<DHCP_CLIENT>", "<PORT><TYPE>eHostWirelessN</TYPE></PORT><DHCP_CLIENT>"],
  ["<TO>1", "<TO>2"],
])("never promotes static, partially configured or disconnected entries on changing %s", (a, b) => {
  const result = simulateXml(lab.replace(a, b), true);
  expect(result.imported.clientFlags).toEqual([]);
  expect(result.services?.dhcp.clients).toBe(0);
});

function relayLab(boundary: boolean) {
  const net = new Network();
  const pc = new Host("pc", "pc", "pc");
  const server = new Host("srv", "server", "server");
  const relay = new Router("r1", "relay"), transit = new Router("r2", "transit");
  const mask = "255.255.255.0";
  for (const d of [pc, server, relay, transit]) net.add(d);
  pc.ipConfig = { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" };
  server.ipConfig = { mode: "static", ip: "10.0.2.2", mask, gateway: "10.0.2.1", dns: "" };
  server.services!.dhcp = { enabled: true, pools: [
    { name: "wide", start: "10.0.0.20", max: 8, mask: "255.255.254.0", defaultRouter: "10.0.0.1", dns: "" },
    { name: "local", start: "10.0.0.40", max: 8, mask, defaultRouter: "10.0.0.1", dns: "" },
  ] };
  server.syncServices();
  for (const [router, a, b] of [[relay, "10.0.0.1", "10.0.1.1"], [transit, "10.0.1.2", "10.0.2.1"]] as const) {
    Object.assign(router.ifCfg("GigabitEthernet0/0"), { ip: a, mask, shutdown: false });
    Object.assign(router.ifCfg("GigabitEthernet0/1"), { ip: b, mask, shutdown: false });
    router.cfg.routes.push({ network: router === relay ? "10.0.2.0" : "10.0.0.0", mask, nextHop: router === relay ? "10.0.1.2" : "10.0.1.1", ad: 1 });
  }
  relay.ifCfg("GigabitEthernet0/0").helpers = ["10.0.2.2"];
  for (const d of [pc, server, relay, transit]) d.applyConfig();
  const wire = (a: Port, b: Port) => net.connect(a, b, autoCable(a, b)!);
  wire(pc.nic, relay.port("GigabitEthernet0/0")!);
  wire(relay.port("GigabitEthernet0/1")!, transit.port("GigabitEthernet0/0")!);
  const outside = transit.port("GigabitEthernet0/1")!;
  if (boundary) {
    const fw = new ImportBoundary("fw", "fw", "firewall", "ASA");
    fw.setPorts(["inside", "outside"]);
    net.add(fw);
    wire(outside, fw.ports[0]);
    wire(fw.ports[1], server.nic);
  } else wire(outside, server.nic);
  return { net, server, pc };
}

it("marks observed relays cut by unmodeled equipment as incomplete", () => {
  const { net } = relayLab(true);
  const { dhcp } = runServices(net);
  expect(dhcp).toMatchObject({ incomplete: 1, boundaryLimited: 1, unbound: 0,
    probes: [{ relayTargets: ["srv"], boundaryLimited: true, exchange: ["discover"] }] });
});

it("uses the specific pool and releases the remote binding without a local client pool", () => {
  const { net, server, pc } = relayLab(false);
  net.advance(60000);
  expect(runServices(net).dhcp.probes[0]).toMatchObject({ status: "verified", ip: "10.0.0.40", relay: "10.0.0.1" });
  pc.release();
  net.advance(500);
  expect(server.dhcpServer?.bindings.size).toBe(0);
});

it("discards acknowledgments from another server, for another lease, or after binding", () => {
  const { pc } = relayLab(false);
  const message = {
    kind: "dhcp" as const, xid: pc.dhcp.xid, clientMac: pc.nic.mac,
    serverIp: "10.0.2.2", mask: "255.255.255.0", yourIp: "10.0.0.40",
  };
  pc.dhcp.handle({ ...message, type: "offer" });
  pc.dhcp.handle({ ...message, type: "ack", serverIp: "10.0.2.3" });
  pc.dhcp.handle({ ...message, type: "ack", yourIp: "10.0.0.41" });
  expect(pc.dhcp.state).toBe("requesting");
  pc.dhcp.handle({ ...message, type: "ack" });
  pc.dhcp.handle({ ...message, type: "nak" });
  expect(pc.dhcp.state).toBe("bound");
  expect(pc.dhcp.exchange).toEqual(["discover", "offer", "request", "ack"]);
});

it("imports minute leases, renews by unicast, rebinds by broadcast and stops using an expired address", () => {
  const xml = lab.replace("<LINE>!</LINE>", "<LINE> lease 0 0 1</LINE><LINE>!</LINE>");
  const { net } = loadProject(convertPacketTracerXml(xml, "short", { tryAmbiguousDhcp: "restore" }).project);
  const server = net.devices.get("pt1") as Switch, pc = net.devices.get("pt0") as Host;
  expect(runningConfig(server)).toContain("lease 0 0 1");
  net.advance(45000);
  const deadline = () => server.dhcpServer.bindings.get(pc.nic.mac)!.expires;
  const initial = deadline();
  net.runUntil(initial - 28000);
  const renewed = deadline();
  expect(renewed).toBeGreaterThan(initial);
  expect(pc.dhcp.exchange).toEqual(["request", "ack"]);
  server.dhcpServer.enabled = false;
  net.runUntil(renewed - 16000);
  expect(deadline()).toBe(renewed);
  server.dhcpServer.enabled = true;
  net.runUntil(renewed - 3000);
  const rebound = deadline();
  expect(rebound).toBeGreaterThan(renewed);
  server.dhcpServer.enabled = false;
  net.runUntil(rebound + 500);
  expect(pc.dhcp.lease).toBeUndefined();
  expect(pc.active.ip).toBe("");
});
