// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { loadProject, serializeProject } from "../src/engine/project";
import { Switch } from "../src/engine/devices/switch";

function bridge(mac: string, priorities: string[]) {
  const lines = [
    "spanning-tree mode rapid-pvst", ...priorities.map(p => "spanning-tree vlan " + p),
    "interface FastEthernet0/1", "switchport mode trunk", "!",
    "interface FastEthernet0/2", "switchport mode trunk", "!",
  ];
  return `<DEVICE><ENGINE><TYPE model="2960-24TT">Switch</TYPE><POWER>true</POWER>
  <BUILD_IN_ADDR>${mac}</BUILD_IN_ADDR>
  <VLANS><VLAN number="10"/><VLAN number="20"/><VLAN number="30"/></VLANS>
  <RUNNINGCONFIG>${lines.map(s => "<LINE>" + s + "</LINE>").join("")}</RUNNINGCONFIG>
  </ENGINE></DEVICE>`;
}

function cable(a: number, b: number) {
  return `<LINK><CABLE><TYPE>eCrossOver</TYPE><FROM>${a}</FROM><TO>${b}</TO>
  <PORT>FastEthernet0/2</PORT><PORT>FastEthernet0/1</PORT></CABLE></LINK>`;
}

function triangle(first = ["10-11,30 priority 4096", "20 priority 8192"], second = ["20 priority 4096", "10,30 priority 8192"]) {
  const switches = bridge("0201.0000.0003", first) + bridge("0201.0000.0002", second) + bridge("0201.0000.0001", []);
  const links = cable(0, 1) + cable(1, 2) + cable(2, 0);
  const { project } = convertPacketTracerXml(`<PACKETTRACER5><NETWORK><DEVICES>${switches}</DEVICES>
    <LINKS>${links}</LINKS></NETWORK></PACKETTRACER5>`);
  const saved = serializeProject(loadProject(project).net, { name: "PVST" });
  const { net } = loadProject(JSON.parse(JSON.stringify(saved)));
  net.runUntil(45000);
  const [a, b, c] = [...net.devices.values()] as Switch[];
  return { net, a, b, c };
}

it("elects different roots and forwards on opposite uplinks for two VLANs", () => {
  const { a, b, c } = triangle();
  for (const s of [a, b, c]) {
    expect(s.rootInfo(10).rootId).toBe(a.bridgeId(10));
    expect(s.rootInfo(20).rootId).toBe(b.bridgeId(20));
    expect(s.rootInfo(30).rootId).toBe(a.bridgeId(30));
  }
  const toA = c.port("Fa0/2")!, toB = c.port("Fa0/1")!;
  expect(c.stpStateFor(toA, 10)).toBe("forwarding");
  expect(c.stpStateFor(toB, 10)).toBe("blocking");
  expect(c.stpStateFor(toA, 20)).toBe("blocking");
  expect(c.stpStateFor(toB, 20)).toBe("forwarding");
});

it("converges again after a link goes down and a saved switch restarts", () => {
  const { net, a, b, c } = triangle();
  net.disconnect(c.port("Fa0/2")!.link!.id);
  net.runUntil(90000);
  expect(c.rootInfo(10).rootId).toBe(a.bridgeId(10));
  expect(c.rootInfo(10).rootPort?.peer?.device).toBe(b);
  expect(c.stpStateFor(c.port("Fa0/1")!, 10)).toBe("forwarding");
  c.setPower(false);
  c.setPower(true);
  net.runUntil(135000);
  expect(c.rootInfo(20).rootId).toBe(b.bridgeId(20));
  expect(c.stpStateFor(c.port("Fa0/1")!, 10)).toBe("forwarding");
});

it("resolves a tie from the chassis address, independent of generated port addresses", () => {
  const { b, c } = triangle(["10 priority 4096"], ["10 priority 4096"]);
  expect(c.rootInfo(10).rootId).toBe(b.bridgeId(10));
  expect(c.rootInfo(10).rootId).toBe("4106.0201.0000.0002");
});

it("leaves projects with no requested VLAN elections on the legacy tree", () => {
  const { a, b, c } = triangle([], []);
  for (const s of [a, b, c]) {
    expect(s.cfg.stp.vlanPriorities).toBeUndefined();
    const p = s.port("Fa0/1")!;
    expect(s.stpStateFor(p, 10)).toBe(p.stpState);
  }
});
