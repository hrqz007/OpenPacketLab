// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { Lab, routerIf, fastStp } from "./helpers";
import type { Router } from "../src/engine/devices/router";
import type { Switch } from "../src/engine/devices/switch";
import { CliSession } from "../src/engine/cli/session";
import { runningConfig } from "../src/engine/cli/show";
import { ospfObservations } from "../scripts/teaching/ospf";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";

function config(dev: Router | Switch, ...commands: string[]) {
  const s = new CliSession(dev);
  s.attach(() => {});
  s.open();
  for (const cmd of ["enable", "conf t", ...commands, "end"]) s.input(cmd);
  expect(s.buffer).not.toMatch(/%\s*(Invalid|Incomplete|Ambiguous|Unrecognized|Unknown)/i);
  s.detach();
}

const g0 = "GigabitEthernet0/0";
const target = "172.17.1.0";
const paths = (d: Router | Switch) => d.stack.routingTable().filter((r) => r.network === target);

function pair(second = true) {
  const lab = new Lab();
  const a = lab.router("A"), b = lab.router("B");
  lab.link(a, "Gi0/0", b, "Gi0/0");
  routerIf(a, g0, "10.0.1.1");
  routerIf(b, g0, "10.0.1.2");
  if (second) {
    lab.link(a, "Gi0/1", b, "Gi0/1");
    routerIf(a, "GigabitEthernet0/1", "10.0.2.1");
    routerIf(b, "GigabitEthernet0/1", "10.0.2.2");
  }
  lab.link(b, "Gi0/2", lab.pc("C"), "Fa0");
  routerIf(b, "GigabitEthernet0/2", "172.17.1.1");
  config(a, "router ospf 1", "router-id 1.1.1.1", "network 10.0.0.0 0.0.255.255 area 0.0.0.0");
  config(b, "router ospf 2", "router-id 2.2.2.2", "network 0.0.0.0 255.255.255.255 area 0");
  return { lab, a, b };
}

describe("OSPF teaching observations", () => {
  it("preserves FastEthernet aliases and uses the operating speed at a higher reference bandwidth", () => {
    const xml = `<PACKETTRACER5><NETWORK><DEVICES>
      <DEVICE><ENGINE><TYPE>Router</TYPE><RUNNINGCONFIG>
        <LINE>interface FastEthernet0/0</LINE><LINE> ip address 10.0.1.1 255.255.255.0</LINE>
        <LINE> ip ospf 1 area 0</LINE><LINE> no shutdown</LINE>
        <LINE>router ospf 1</LINE><LINE> auto-cost reference-bandwidth 1000</LINE>
      </RUNNINGCONFIG></ENGINE></DEVICE>
      <DEVICE><ENGINE><TYPE>MultiLayerSwitch</TYPE><RUNNINGCONFIG>
        <LINE>ip routing</LINE><LINE>interface FastEthernet0/1</LINE>
        <LINE> no switchport</LINE><LINE> ip address 10.0.1.2 255.255.255.0</LINE>
        <LINE> ip ospf 2 area 0</LINE><LINE>router ospf 2</LINE>
        <LINE> auto-cost reference-bandwidth 1000</LINE>
      </RUNNINGCONFIG></ENGINE></DEVICE></DEVICES>
      <LINKS><LINK><CABLE><TYPE>eStraightThrough</TYPE><FROM>0</FROM><TO>1</TO>
      <PORT>FastEthernet0/0</PORT><PORT>FastEthernet0/1</PORT></CABLE></LINK></LINKS>
    </NETWORK></PACKETTRACER5>`;
    const { project, report } = convertPacketTracerXml(xml);
    expect(report.unsupportedCommands).toHaveLength(0);
    const { net } = loadProject(project);
    net.advance(30000);
    for (const d of net.devices.values() as Iterable<Router | Switch>) {
      const iface = d.routing.ospfIfs()[0].iface;
      expect(d.port(iface.name)?.speed).toBe(100);
      expect(d.routing.ospfCost(iface)).toBe(10);
      expect(ospfObservations([d])[0].full).toBe(1);
    }
  });

  it("activates routed ports and SVIs via interface commands alone, applying local cost before bandwidth", () => {
    const lab = new Lab();
    const a = lab.add<Switch>("l3switch", "A"), b = lab.router("B");
    fastStp(a);
    lab.link(a, "Gi1/0/1", b, "Gi0/0");
    lab.link(a, "Gi1/0/2", lab.pc("C"), "Fa0");
    config(a, "ip routing",
      "interface Gi1/0/1", "no switchport", "ip address 10.0.1.1 255.255.255.0", "ip ospf 11 area 0.0.0.0",
      "bandwidth 5000", "ip ospf cost 7", "interface Vlan1", "ip address 172.17.1.1 255.255.255.0",
      "ip ospf 11 area 0", "ip ospf cost 8", "no shutdown", "router ospf 11",
      "passive-interface default", "no passive-interface Gi1/0/1");
    config(b, "interface Gi0/0", "ip address 10.0.1.2 255.255.255.0", "no shutdown",
      "ip ospf 3 area 0", "router ospf 3", "network 10.0.1.0 0.0.0.255 area 2");
    lab.run(20000);
    expect(ospfObservations([a])[0]).toMatchObject({ matchingInterfaces: 2, passiveInterfaces: 1, full: 1 });
    expect(paths(b)).toMatchObject([{ metric: 9, code: "O", nextHop: "10.0.1.1" }]);
    const port = a.stack.ifByName("GigabitEthernet1/0/1")!;
    expect(a.routing.ospfCost(port)).toBe(7);
    expect(runningConfig(a)).toContain(" ip ospf 11 area 0");
    expect(runningConfig(a)).toContain(" no passive-interface GigabitEthernet1/0/1");
    config(a, "interface Gi1/0/1", "no ip ospf cost 7");
    expect(a.routing.ospfCost(port)).toBe(20);
    const { net } = loadProject(serializeProject(lab.net, { name: "Round trip" }));
    // The reloaded switch uses the normal STP delay before the SVI can come up.
    net.advance(45000);
    expect(paths(net.devices.get(b.id) as Router)).toMatchObject([{ metric: 9 }]);
    config(a, "no ip routing");
    lab.run(45000);
    expect(paths(b)).toHaveLength(0);
  });

  it("separates equal candidates, the process cap and the routes that survive a static route", () => {
    const { a, lab } = pair();
    config(a, "router ospf 1", "maximum-paths 1", "exit", "ip route 172.17.1.0 255.255.255.0 10.0.2.2");
    lab.run(30000);
    expect(ospfObservations([a])[0]).toMatchObject({
      limitSource: "configured", limit: 1, full: 2, distinctPeers: 1,
      groups: [{ destination: target + "/24", candidates: 2, selected: 1, installed: 0, metric: 2 }],
    });
    expect(paths(a)).toMatchObject([{ code: "S" }]);
  });

  it("keeps the established equal-cost hop after a link comes back, but replaces it for a lower cost", () => {
    const { a, lab } = pair();
    config(a, "router ospf 1", "maximum-paths 1", "exit", "interface Gi0/0", "shutdown");
    lab.run(20000);
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.2.2" }]);
    const established = paths(a)[0].age;
    config(a, "interface Gi0/0", "no shutdown");
    lab.run(20000);
    expect(ospfObservations([a])[0].groups).toMatchObject([{ candidates: 2, selected: 1, installed: 1 }]);
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.2.2", age: established }]);
    config(a, "interface Gi0/1", "bandwidth 1000");
    lab.run(2000);
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.1.2", metric: 2 }]);
  });

  it.each([
    ["mask", "interface Gi0/0", "ip address 10.0.1.2 255.255.255.128"],
    ["subnet", "interface Gi0/0", "ip address 10.0.3.2 255.255.255.0"],
    ["area", "interface Gi0/0", "ip ospf 2 area 4"],
    ["timers", "interface Gi0/0", "ip ospf hello-interval 2"],
    ["timers", "interface Gi0/0", "ip ospf dead-interval 33"],
    ["duplicateRouterId", "router ospf 2", "router-id 1.1.1.1"],
  ])("rejects incompatible Hellos (%s) and deduplicates repeated frames", (reason, scope, command) => {
    const { a, b, lab } = pair(false);
    config(b, scope, command);
    lab.run(60000);
    const [obs] = ospfObservations([a, b]);
    expect(obs.rejections).toMatchObject({ [reason]: 1 });
    expect(obs.rejectedPeers).toEqual([{ iface: g0, reason, peerDevice: b.id, peerIface: g0 }]);
    expect(obs.full).toBe(0);
    expect(paths(a)).toHaveLength(0);
  });

  it("withdraws just the failed parallel edge on a remote timer change and restores it after repair", () => {
    const { a, b, lab } = pair();
    lab.run(30000);
    expect(paths(a)).toHaveLength(2);
    config(b, "interface Gi0/0", "ip ospf hello-interval 2", "ip ospf dead-interval 7");
    lab.run(3000);
    // A still has two neighbours. Reverse edge validation must reject the stale one.
    expect(ospfObservations([a])[0].full).toBe(2);
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.2.2" }]);
    config(a, "interface Gi0/0", "ip ospf hello-interval 2", "ip ospf dead-interval 7");
    lab.run(10000);
    expect(ospfObservations([a])[0].rejections.timers).toBe(0);
    expect(paths(a)).toHaveLength(2);
    config(b, "router ospf 2", "passive-interface Gi0/0");
    lab.run(8000);
    expect(ospfObservations([a])[0].full).toBe(1);
  });

  it("distinguishes a backup link address fix from a matching OSPF network and a successful failover", () => {
    const { a, b, lab } = pair();
    config(b, "interface Gi0/1", "ip address 10.0.3.2 255.255.255.0", "router ospf 2",
      "no network 0.0.0.0 255.255.255.255 area 0", "network 10.0.1.0 0.0.0.255 area 0",
      "network 10.0.3.0 0.0.0.255 area 0", "network 172.17.1.0 0.0.0.255 area 0");
    lab.run(45000);
    expect(ospfObservations([a])[0]).toMatchObject({ rejections: { subnet: 1 }, full: 1 });
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.1.2" }]);
    config(b, "interface Gi0/1", "ip address 10.0.2.2 255.255.255.0");
    lab.run(45000);
    expect(ospfObservations([a])[0]).toMatchObject({ rejections: { subnet: 0 }, full: 1 });
    config(a, "interface Gi0/0", "shutdown");
    lab.run(45000);
    expect(paths(a)).toHaveLength(0);
    config(b, "router ospf 2", "network 10.0.2.0 0.0.0.255 area 0");
    lab.run(20000);
    expect(paths(a)).toMatchObject([{ nextHop: "10.0.2.2" }]);
  });

  it("does not require a matching network mask on a point-to-point serial circuit", () => {
    const lab = new Lab();
    const a = lab.router("A"), b = lab.router("B");
    lab.link(a, "Se0/0/0", b, "Se0/0/0", "serial");
    a.ifCfg("Serial0/0/0").clockRate = 64000;
    routerIf(a, "Serial0/0/0", "10.1.1.1", "255.255.255.252");
    routerIf(b, "Serial0/0/0", "10.1.1.2", "255.255.255.0");
    for (const r of [a, b]) config(r, "interface Se0/0/0", "ip ospf 11 area 0");
    lab.run(20000);
    expect(ospfObservations([a, b]).map((d) => d.full)).toEqual([1, 1]);
    expect(a.routing.ospfCost(a.stack.ifByName("Serial0/0/0")!)).toBe(64);
  });
});
