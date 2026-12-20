// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { expect, it } from "vitest";
import { CliSession } from "../src/engine/cli/session";
import { runningConfig } from "../src/engine/cli/show";
import { Host } from "../src/engine/devices/host";
import { Switch } from "../src/engine/devices/switch";
import { Network, autoCable } from "../src/engine/network";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";

function cmd(sw: Switch, ...lines: string[]) {
  const shell = new CliSession(sw);
  shell.attach(() => {});
  shell.mode = "priv";
  for (const line of lines) shell.input(line);
  return shell.buffer;
}

function network(lines: string[]) {
  const net = new Network(), sw = new Switch("s", "sw");
  const client = new Host("pc", "pc", "client"), server = new Host("srv", "server", "server");
  for (const d of [client, sw, server]) net.add(d);
  const mask = "255.255.255.0";
  client.ipConfig = { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" };
  server.ipConfig = { mode: "static", ip: "10.2.0.2", mask, gateway: "10.2.0.1", dns: "" };
  server.services!.dhcp = { enabled: true, pools: [
    { name: "clients", start: "10.2.0.30", max: 8, mask, defaultRouter: "10.2.0.1", dns: "" },
  ] };
  server.syncServices();
  client.applyConfig();
  server.applyConfig();
  expect(cmd(sw, "conf t", "vlan 20", "exit", "interface range Fa0/1-2", "switchport mode access",
    "switchport access vlan 20", "spanning-tree portfast", "exit", ...lines, "end")).not.toContain("% ");
  for (const [index, host] of [server, client].entries()) {
    const p = sw.ports[index];
    net.connect(host.nic, p, autoCable(host.nic, p)!);
  }
  net.advance(45000);
  return { net, sw, client };
}

it.each([
  ["ip dhcp snooping", "interface Fa0/1", "ip dhcp snooping trust"],
  ["ip dhcp snooping vlan 20"],
  ["ip dhcp snooping", "ip dhcp snooping vlan 1,21-30"],
  ["ip dhcp snooping", "ip dhcp snooping vlan 20", "no ip dhcp snooping"],
  ["ip dhcp snooping", "ip dhcp snooping vlan 2,20-30", "no ip dhcp snooping vlan 20"],
])("requires both global enable and the correct VLAN (%s)", (...lines) => {
  const { net, sw, client } = network(lines);
  expect(client.dhcp.lease?.ip).toBe("10.2.0.30");
  expect(sw.snooping.active.has(20)).toBe(false);
  expect(sw.snooping.dropped).toBe(0);
  expect(sw.snooping.bindings(net.time)).toEqual([]);
});

it("drops untrusted server replies, leases only after an ingress trust correction and expires on release", () => {
  const { sw, net, client } = network(["ip dhcp snooping vlan 20", "ip dhcp snooping"]);
  expect(client.dhcp.lease).toBeUndefined();
  expect(sw.snooping.dropped).toBeGreaterThan(0);
  expect(cmd(sw, "show ip dhcp snooping statistics")).toMatch(/Packets dropped: [1-9]/);
  cmd(sw, "conf t", "int fa0/1", "ip dhcp snooping trust");
  client.dhcp.start();
  net.advance(10000);
  expect(client.dhcp.lease?.ip).toBe("10.2.0.30");
  expect(sw.snooping.bindings(net.time)).toMatchObject([{ vlan: 20, port: "FastEthernet0/2", ip: "10.2.0.30" }]);
  expect(cmd(sw, "show ip dhcp snooping binding")).toContain("10.2.0.30");
  client.dhcp.release();
  net.advance(5000);
  expect(sw.snooping.bindings(net.time)).toEqual([]);
});

it("preserves only policy when saving, and supports a range and trust removal", () => {
  const { sw, net, client } = network(["ip dhcp snooping vlan 20,30-34", "ip dhcp snooping",
    "int fa0/1", "ip dhcp snooping trust"]);
  expect(client.dhcp.lease?.ip).toBe("10.2.0.30");
  expect(cmd(sw, "show ip dhcp snooping")).toContain("operational on following VLANs:\n20");
  expect(sw.snooping.bindings(net.time)).toHaveLength(1);
  const restored = loadProject(serializeProject(net, { name: "Snooping" })).net.devices.get("s") as Switch;
  expect(restored.snooping.bindings(0)).toEqual([]);
  expect(runningConfig(restored)).toContain("ip dhcp snooping vlan 20,30-34");
  expect(runningConfig(restored)).toContain(" ip dhcp snooping trust");
  cmd(restored, "conf t", "int fa0/1", "no ip dhcp snooping trust");
  expect(runningConfig(restored)).not.toContain("ip dhcp snooping trust");
  expect(cmd(restored, "conf t", "ip dhcp snooping vlan 21,30-24")).toContain("% Invalid");
  expect(restored.cfg.dhcpSnooping?.vlans).toEqual([20, 30, 31, 32, 33, 34]);
  expect(cmd(restored, "conf t", "int vlan 1", "ip dhcp snooping trust")).toContain("% Invalid");
  expect(sw.snooping.bindings(net.time + 86400000)).toEqual([]);
});

it("imports the hospital pattern without losing the trusted port or inventing a VLAN", () => {
  const lines = ["ip dhcp snooping", "!", "interface FastEthernet0/1", " ip dhcp snooping trust",
    " switchport mode trunk", "!", "interface FastEthernet0/2", " switchport mode access"];
  const xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE><TYPE>Switch</TYPE><NAME>access</NAME>" +
    "<RUNNINGCONFIG>" + lines.map(line => "<LINE>" + line + "</LINE>").join("") +
    "</RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
  const { project, report } = convertPacketTracerXml(xml);
  expect(report.unsupportedCommands).toEqual([]);
  const sw = loadProject(project).net.devices.get("pt0") as Switch;
  expect(sw.cfg.dhcpSnooping).toEqual({ enabled: true, vlans: [] });
  expect(sw.portCfg("FastEthernet0/1")).toMatchObject({ mode: "trunk", dhcpSnoopingTrust: true });
  expect(cmd(sw, "show ip dhcp snooping")).toContain("operational on following VLANs:\nnone");
});

it("inspects a tagged VLAN on ingress and accepts the server's own SVI reply", () => {
  const net = new Network(), edge = new Switch("e", "edge"), core = new Switch("c", "core", true);
  const client = new Host("pc", "pc", "client");
  for (const d of [client, edge, core]) net.add(d);
  client.ipConfig = { mode: "dhcp", ip: "", mask: "", gateway: "", dns: "" };
  client.applyConfig();
  for (const sw of [edge, core]) {
    expect(cmd(sw, "conf t", "vlan 20", "exit", "ip dhcp snooping", "ip dhcp snooping vlan 20",
      "int " + sw.ports[0].name, "switchport mode trunk", "switchport trunk allowed vlan 20", "end")).not.toContain("% ");
  }
  expect(cmd(edge, "conf t", "int fa0/2", "switchport mode access", "switchport access vlan 20",
    "spanning-tree portfast", "end")).not.toContain("% ");
  expect(cmd(core, "conf t", "ip routing", "ip dhcp pool Users", "network 10.2.0.0 255.255.255.0",
    "default-router 10.2.0.1", "exit", "int vlan 20", "ip address 10.2.0.1 255.255.255.0",
    "no shutdown", "end")).not.toContain("% ");
  net.connect(client.nic, edge.ports[1], autoCable(client.nic, edge.ports[1])!);
  net.connect(edge.ports[0], core.ports[0], autoCable(edge.ports[0], core.ports[0])!);
  net.advance(45000);
  client.dhcp.start();
  net.advance(10000);
  expect(client.dhcp.lease).toBeUndefined();
  expect(edge.snooping.dropped).toBeGreaterThan(0);
  cmd(edge, "conf t", "int fa0/1", "ip dhcp snooping trust");
  client.dhcp.start();
  net.advance(10000);
  expect(client.dhcp.lease?.ip).toMatch(/^10\.2\.0\./);
  for (const [sw, port] of [[edge, edge.ports[1].name], [core, core.ports[0].name]] as const)
    expect(sw.snooping.bindings(net.time)).toMatchObject([{ vlan: 20, port, ip: client.dhcp.lease?.ip }]);
  expect(core.snooping.dropped).toBe(0);
});
