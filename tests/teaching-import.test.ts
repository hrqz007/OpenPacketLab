// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { it, expect } from "vitest";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { loadProject } from "../src/engine/project";
import { runningConfig } from "../src/engine/cli/show";
import { Switch } from "../src/engine/devices/switch";
import { Router } from "../src/engine/devices/router";
import { Host } from "../src/engine/devices/host";
import { ImportBoundary } from "../src/engine/devices/boundary";

const dev = (kind: string, body: string) => "<DEVICE><ENGINE><TYPE>" + kind + "</TYPE>" + body + "</ENGINE></DEVICE>";
const ios = (...lines: string[]) => "<RUNNINGCONFIG>" + lines.map((l) => "<LINE>" + l + "</LINE>").join("") + "</RUNNINGCONFIG>";
const link = (a: number, ap: string, b: number, bp: string) =>
  "<LINK><CABLE><TYPE>eStraightThrough</TYPE><FROM>" +
  a +
  "</FROM><TO>" +
  b +
  "</TO><PORT>" +
  ap +
  "</PORT><PORT>" +
  bp +
  "</PORT></CABLE></LINK>";
function load(devices: string[], links: string[], tryAmbiguousDhcp = false) {
  const xml =
    "<PACKETTRACER5><NETWORK><DEVICES>" +
    devices.join("") +
    "</DEVICES><LINKS>" +
    links.join("") +
    "</LINKS></NETWORK></PACKETTRACER5>";
  const converted = convertPacketTracerXml(xml, "demo", { tryAmbiguousDhcp });
  const { net } = loadProject(converted.project);
  net.runUntil(160000, 50000);
  return { net, report: converted.report };
}
const sw = dev(
  "MultiLayerSwitch",
  ios(
    "ip routing",
    "ip dhcp excluded-address 10.10.0.1 10.10.0.10",
    "ip dhcp pool Training",
    " network 10.10.0.0 255.255.255.0",
    " default-router 10.10.0.1",
    " dns-server 10.10.0.2",
    "!",
    "interface Vlan1",
    " ip address 10.10.0.1 255.255.255.0",
  ),
);
const wire = link(0, "FastEthernet0/1", 1, "FastEthernet0");
const pc = dev("Pc", "<PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER><PORT_DHCP_ENABLE>true</PORT_DHCP_ENABLE></PORT>");
it("restores layer-3 DHCP pools, VLAN 1, exclusions and client-server ownership", () => {
  const { net } = load([sw, pc], [wire]);
  const a = net.devices.get("pt0") as Switch,
    b = net.devices.get("pt1") as Host;
  expect(b.dhcp.lease?.ip).toBe("10.10.0.11");
  expect(a.dhcpServer.bindings.get(b.nic.mac)?.ip).toBe(b.dhcp.lease?.ip);
  expect(runningConfig(a)).toContain("ip dhcp pool Training");
});
it("keeps a conflicting client entry opt-in and never overwrites a static address", () => {
  const entry =
    "<DHCP_CLIENT><PORT_DATA_MAP><PORT_DATA_ENTRY><PORT>FastEthernet0</PORT></PORT_DATA_ENTRY></PORT_DATA_MAP></DHCP_CLIENT>";
  const ambiguous = pc.replace("ENABLE>true", "ENABLE>false").replace("</ENGINE>", entry + "</ENGINE>");
  const normal = load([sw, ambiguous], [wire]);
  expect((normal.net.devices.get("pt1") as Host).ipConfig.mode).toBe("static");
  expect(normal.report.notes.some((x) => x.includes("conflicts"))).toBe(true);
  const test = load([sw, ambiguous], [wire], true);
  expect((test.net.devices.get("pt1") as Host).dhcp.lease?.ip).toBe("10.10.0.11");
  const fixed = ambiguous.replace("<POWER>", "<IP>10.10.0.42</IP><SUBNET>255.255.255.0</SUBNET><POWER>");
  expect((load([sw, fixed], [wire], true).net.devices.get("pt1") as Host).active.ip).toBe("10.10.0.42");
});
it("does not override an explicit shutdown or leak rejected interface commands", () => {
  const cfg = ios(
    "interface GigabitEthernet0/0",
    " ip address 10.0.0.1 255.255.255.0",
    " shutdown",
    "interface Vlan1",
    " no ip address",
    " no shutdown",
    "!",
  );
  const { net, report } = load(
    [
      dev(
        "Router",
        "<PORT><TYPE>eCopperGigabitEthernet</TYPE><POWER>true</POWER><IP>10.0.0.1</IP><SUBNET>255.255.255.0</SUBNET></PORT>" +
          cfg,
      ),
    ],
    [],
  );
  expect((net.devices.get("pt0") as Router).ifCfg("GigabitEthernet0/0")).toMatchObject({ ip: "10.0.0.1", shutdown: true });
  expect(report.unsupportedCommands).toEqual([]);
  const svi = (net.devices.get("pt0") as Router).stack.ifByName("Vlan1");
  expect(svi).toBeDefined();
  expect(svi?.isUp()).toBe(false);
});
it.each(["AccessPoint", "WirelessRouter", "ASA"])("keeps the wired %s boundary without manufacturing a bridge", (kind) => {
  const { net, report } = load([sw, dev(kind, "")], [link(0, "FastEthernet0/2", 1, "Port 0")]);
  expect(net.devices.get("pt1")).toBeInstanceOf(ImportBoundary);
  expect(net.links.size).toBe(1);
  expect(report.notes.some((s) => s.includes("wired topology only"))).toBe(true);
});
it.each([
  ["standby 1 authentication demo", "unsupported-option"],
  ["standby 1 timers msec 100 msec 300", "unsupported-option"],
  ["standby 1 ip 10.10.0.1", "vip-equals-local"],
  ["standby 1 ip 10.10.0.255", "invalid-vip-subnet"],
])("reports %s without electing a fake active", (command, why) => {
  const configured = sw.replace(
    "</RUNNINGCONFIG>",
    "<LINE>standby 1 ip 10.10.0.254</LINE><LINE>" + command + "</LINE></RUNNINGCONFIG>",
  );
  const { net } = load([configured, pc], [wire]);
  const d = net.devices.get("pt0") as Switch;
  expect(d.standby.rows()).toEqual([]);
  expect(d.standby.diagnostics()[0]?.issue).toBe(why);
});
