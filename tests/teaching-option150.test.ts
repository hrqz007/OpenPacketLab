// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { expect, it } from "vitest";
import { CliSession } from "../src/engine/cli/session";
import { HostPrompt } from "../src/engine/cli/hostcmd";
import { runningConfig } from "../src/engine/cli/show";
import type { Host } from "../src/engine/devices/host";
import type { Router } from "../src/engine/devices/router";
import type { Switch } from "../src/engine/devices/switch";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { Lab, routerIf } from "./helpers";

function cli(device: Router | Switch, ...commands: string[]) {
  const s = new CliSession(device);
  s.attach(() => {});
  s.open();
  for (const line of ["enable", "configure terminal", ...commands, "end"]) s.input(line);
  s.detach();
  return s.buffer;
}
function readOptions(h: Host) {
  const shell = new HostPrompt(h);
  shell.input("ipconfig /all");
  return shell.buffer;
}
const option = "option 150 ip 10.20.0.10 10.20.0.11";
const addresses = ["10.20.0.10", "10.20.0.11"];
const rejected = /%\s*(Invalid|Incomplete|Ambiguous|Unknown)/i;

it("delivers PT option 150 through offer and ACK from the selected pool and clears it upon renewal", () => {
  const xml = `<PACKETTRACER5><NETWORK><DEVICES>
  <DEVICE><ENGINE><TYPE>MultiLayerSwitch</TYPE><RUNNINGCONFIG>
    <LINE>ip routing</LINE><LINE>ip dhcp pool A</LINE>
    <LINE> network 10.10.0.0 255.255.255.0</LINE><LINE> default-router 10.10.0.1</LINE>
    <LINE> option 150 ip 10.20.0.10 10.20.0.11</LINE><LINE> lease 0 0 1</LINE><LINE>!</LINE>
    <LINE>ip dhcp pool B</LINE><LINE> network 10.11.0.0 255.255.255.0</LINE><LINE> option 150 ip 10.30.0.11</LINE><LINE>!</LINE>
    <LINE>interface Vlan1</LINE><LINE> ip address 10.10.0.1 255.255.255.0</LINE>
  </RUNNINGCONFIG></ENGINE></DEVICE>
  <DEVICE><ENGINE><TYPE>Pc</TYPE><PORT><TYPE>eCopperFastEthernet</TYPE>
    <POWER>true</POWER><PORT_DHCP_ENABLE>true</PORT_DHCP_ENABLE></PORT></ENGINE></DEVICE>
  </DEVICES><LINKS><LINK><CABLE><TYPE>eStraightThrough</TYPE><FROM>0</FROM><TO>1</TO>
    <PORT>FastEthernet0/1</PORT><PORT>FastEthernet0</PORT>
  </CABLE></LINK></LINKS></NETWORK></PACKETTRACER5>`;
  const { project, report } = convertPacketTracerXml(xml);
  expect(report.unsupportedCommands).toEqual([]);
  const { net } = loadProject(project);
  const sw = net.devices.get("pt0") as Switch;
  const client = net.devices.get("pt1") as Host;
  const packets: string[] = [];
  const handle = client.dhcp.handle.bind(client.dhcp);
  client.dhcp.handle = msg => {
    if (msg.tftpServers?.join(" ") === addresses.join(" ")) packets.push(msg.type);
    return handle(msg);
  };
  net.runUntil(60000, 50000);
  expect(packets).toContain("offer");
  expect(packets).toContain("ack");
  expect(client.dhcp.lease).toMatchObject({ router: "10.10.0.1", tftpServers: addresses });
  expect(readOptions(client)).toContain("10.20.0.10, 10.20.0.11");
  expect(runningConfig(sw)).toContain(option);
  expect(cli(sw, "ip dhcp pool A", "no option 150")).not.toMatch(rejected);
  expect(client.dhcp.lease?.tftpServers).toEqual(addresses);
  net.runUntil(115000, 50000);
  expect(client.dhcp.state).toBe("bound");
  expect(client.dhcp.lease?.tftpServers).toBeUndefined();
  expect(readOptions(client)).not.toContain("option 150");
  expect(runningConfig(sw)).not.toContain(option);
  expect(runningConfig(sw)).toContain("option 150 ip 10.30.0.11");
});

it("carries the leased TFTP addresses through a relay and saves server configuration", () => {
  const lab = new Lab(), relay = lab.router("GW"), server = lab.router("Server"), client = lab.pc("Client");
  routerIf(relay, "GigabitEthernet0/0", "10.10.0.1");
  routerIf(relay, "GigabitEthernet0/1", "10.20.0.1");
  routerIf(server, "GigabitEthernet0/0", "10.20.0.2");
  expect(cli(relay, "interface g0/0", "ip helper-address 10.20.0.2")).not.toMatch(rejected);
  expect(cli(server, "ip route 10.10.0.0 255.255.255.0 10.20.0.1",
    "ip dhcp pool A", "network 10.10.0.0 255.255.255.0", "default-router 10.10.0.1", option)).not.toMatch(rejected);
  lab.link(relay, "Gi0/1", server, "Gi0/0");
  lab.link(relay, "Gi0/0", client, "Fa0");
  client.ipConfig.mode = "dhcp";
  client.applyConfig();
  lab.run(10000);
  expect(client.dhcp.lease).toMatchObject({ server: "10.20.0.2", relay: "10.10.0.1", tftpServers: addresses });
  const restored = loadProject(serializeProject(lab.net, { name: "option 150" })).net.devices.get(server.id) as Router;
  expect(restored.cfg.dhcpPools[0].tftpServers).toEqual(addresses);
  expect(runningConfig(restored)).toContain(option);
  client.release();
  expect(readOptions(client)).not.toContain("option 150");
});

it("requires a valid IPv4 list and never overwrites a pool with a partially parsed list", () => {
  const r = new Lab().router("Server");
  expect(cli(r, "ip dhcp pool A", option)).not.toMatch(rejected);
  for (const command of ["option 150 ip", "option 66 ip 10.0.0.1", "option 150 ip 10.0.0.1 256.1.2.3",
    "option 150 ip 0.0.0.0", "option 150 ip 255.255.255.255", "option 150 ip 224.0.0.1"]) {
    expect(cli(r, "ip dhcp pool A", command)).toMatch(rejected);
    expect(r.cfg.dhcpPools[0].tftpServers).toEqual(addresses);
  }
  expect(cli(r, "ip dhcp pool A", "option 150 ip 10.10.0.1")).not.toMatch(rejected);
  expect(r.cfg.dhcpPools[0].tftpServers).toEqual(["10.10.0.1"]);
});
