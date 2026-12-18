// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { loadProject, serializeProject } from "../src/engine/project";
import { Host } from "../src/engine/devices/host";
import { ImportBoundary } from "../src/engine/devices/boundary";

const common = `<WIRELESS_COMMON><SSID>test-net-a</SSID><AUTHEN_TYPE>4</AUTHEN_TYPE>
<ENCRYPT_TYPE>4</ENCRYPT_TYPE><RADIO_BAND>0</RADIO_BAND>
<WEP_PROCESS><KEY>example-only</KEY></WEP_PROCESS></WIRELESS_COMMON>`;
const profile = `<CURRENT_PROFILE><WIRELESS_PROFILE><SSID>test-net-a</SSID>
<AUTHEN_TYPE>4</AUTHEN_TYPE><ENCRYPT_TYPE>4</ENCRYPT_TYPE><WEP_KEY>example-only</WEP_KEY>
<DHCP_ENABLED>1</DHCP_ENABLED></WIRELESS_PROFILE></CURRENT_PROFILE>`;
const station = `<DEVICE><ENGINE><TYPE>Laptop</TYPE><POWER>true</POWER>
<PORT><TYPE>eHostWirelessN</TYPE><POWER>true</POWER><MACADDRESS>0200.0100.0033</MACADDRESS>
<PORT_DHCP_ENABLE>true</PORT_DHCP_ENABLE></PORT>
<PORT><TYPE>eBluetooth</TYPE><POWER>false</POWER><IP>10.0.0.2</IP></PORT>
<DHCP_CLIENT><PORT_DATA_MAP><PORT_DATA_ENTRY><PORT>Wireless0</PORT></PORT_DATA_ENTRY></PORT_DATA_MAP></DHCP_CLIENT>
<WIRELESS_CLIENT>${common}${profile}</WIRELESS_CLIENT></ENGINE></DEVICE>`;
const wired = "<PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER></PORT>";
const radio = `<PORT><TYPE>eAccessPointWirelessG</TYPE><POWER>true</POWER></PORT>
<WIRELESS_SERVER>${common}<MAC_FILTER_ENABLED>0</MAC_FILTER_ENABLED></WIRELESS_SERVER>`;
const ap = `<DEVICE><ENGINE><TYPE>AccessPoint</TYPE><POWER>true</POWER>${wired}${radio}</ENGINE></DEVICE>`;
const pool = `<DHCP_SERVER><ENABLED>1</ENABLED><POOLS><POOL><MASK>255.255.255.0</MASK>
<START_IP>10.2.0.20</START_IP><END_IP>10.2.0.29</END_IP><MAX_USERS>10</MAX_USERS>
<DEFAULT_ROUTER>10.2.0.1</DEFAULT_ROUTER><LEASE_TIME>86400000</LEASE_TIME>
<DHCP_POOL_LEASES><DHCP_POOL_LEASE><MAC_ADDRESS>0200.0100.0033</MAC_ADDRESS>
<IP_ADDRESS>10.2.0.25</IP_ADDRESS></DHCP_POOL_LEASE></DHCP_POOL_LEASES>
</POOL></POOLS></DHCP_SERVER>`;
const local = `<DEVICE><ENGINE><TYPE>WirelessRouter</TYPE><POWER>true</POWER>${wired}${radio}
<LAN_IP_ADDRESS>10.2.0.1</LAN_IP_ADDRESS><LAN_SUBNET_MASK>255.255.255.0</LAN_SUBNET_MASK>${pool}</ENGINE></DEVICE>`;
const server = `<DEVICE><ENGINE><TYPE>Server</TYPE><POWER>true</POWER>
<PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER><IP>10.2.0.2</IP><SUBNET>255.255.255.0</SUBNET></PORT>
${pool}</ENGINE></DEVICE>`;
const uplink = `<LINK><CABLE><FROM>1</FROM><TO>2</TO><PORT>Port 0</PORT><PORT>FastEthernet0</PORT>
<TYPE>eStraightThrough</TYPE></CABLE></LINK>`;
function build(devices: string, links = "") {
  return convertPacketTracerXml(`<PACKETTRACER5><NETWORK><DEVICES>${devices}</DEVICES>
  <LINKS>${links}</LINKS></NETWORK></PACKETTRACER5>`);
}

it("binds over an untagged AP uplink after serialization, never installing a stored lease", () => {
  const { project, report } = build(station + ap + server, uplink);
  expect(report.links).toBe(1);
  expect(report.wireless).toEqual([{ device: "pt0", ap: "pt1", state: "bridged", savedLease: true, server: "pt2" }]);
  expect(JSON.stringify({ report, project })).not.toMatch(/example-only|test-net-a/);
  expect(project.links.filter(l => l.cable === "wireless")).toHaveLength(1);
  const { net } = loadProject(JSON.parse(JSON.stringify(project)));
  const h = net.devices.get("pt0") as Host;
  const s = net.devices.get("pt2") as Host;
  expect(h.active.ip).toBe("");
  expect(s.dhcpServer?.bindings.size).toBe(0);
  net.runUntil(40000);
  expect(h.dhcp.exchange).toEqual(["discover", "offer", "request", "ack"]);
  expect(h.active.ip).toBe("10.2.0.20");
  expect(s.dhcpServer?.bindings.get("02:00:01:00:00:33")?.ip).toBe(h.active.ip);
});

it("keeps wireless DHCP local to each router even with identical private addresses and a wired WAN DHCP server", () => {
  const second = (s: string) => s.replaceAll("test-net-a", "different-net").replaceAll("0100.0033", "0100.0034");
  const { project, report } = build(station + local + server + second(station) + second(local), uplink.replace("Port 0", "Internet"));
  expect(report.wireless.map(r => r.state)).toEqual(["local", "local"]);
  const copy = serializeProject(loadProject(project).net, { name: "copy" });
  const { net } = loadProject(JSON.parse(JSON.stringify(copy)));
  const events: string[] = [];
  net.on(e => {
    if (e.type === "tx" && e.tx.from === "pt1") events.push(e.tx.fromPort);
  });
  net.runUntil(40000);
  for (const [client, radio] of [["pt0", "pt1"], ["pt3", "pt4"]]) {
    const h = net.devices.get(client) as Host;
    const r = net.devices.get(radio) as ImportBoundary;
    expect(h.active.ip).toBe("10.2.0.20");
    expect(h.active.gateway).toBe("10.2.0.1");
    expect(r.dhcpServer?.bindings.get(h.nic.mac)?.ip).toBe(h.active.ip);
    expect(r.dhcpServer?.bindings.size).toBe(1);
    expect(h.dhcp.exchange).toEqual(["discover", "offer", "request", "ack"]);
  }
  expect((net.devices.get("pt2") as Host).dhcpServer?.bindings.size).toBe(0);
  expect(events.length).toBeGreaterThan(0);
  expect(events).not.toContain("Internet");
});

it("preserves several clients sharing the same radio and correctly exhausts a bounded pool", () => {
  const router = local.replace("<MAX_USERS>10", "<MAX_USERS>1").replace("10.2.0.29", "10.2.0.20");
  const { project, report } = build(station + router + station.replace("0100.0033", "0100.0034"));
  expect(report.wireless.map(r => r.state)).toEqual(["local", "local"]);
  const { net } = loadProject(project);
  net.runUntil(40000);
  expect((net.devices.get("pt1") as ImportBoundary).dhcpServer?.bindings.size).toBe(1);
  expect(["pt0", "pt2"].filter(id => (net.devices.get(id) as Host).dhcp.state === "bound")).toHaveLength(1);
});

it.each([
  ["incompatible", station, local.replace("example-only", "mismatch")],
  ["no-match", station, local.replace("test-net-a", "another-ssid")],
  ["powered-off", station.replace("<POWER>true", "<POWER>false"), local],
  ["powered-off", station, local.replace("eAccessPointWirelessG</TYPE><POWER>true", "eAccessPointWirelessG</TYPE><POWER>false")],
  ["ambiguous", station, local + local],
  ["ambiguous", station, local + local.replace("example-only", "different")],
  ["unsupported", station, local.replace("<RADIO_BAND>0", "<RADIO_BAND>1")],
  ["unsupported", station, local.replace("<RADIO_BAND>", "<NETWORK_MODE>17</NETWORK_MODE><RADIO_BAND>")],
  ["unsupported", station, local.replace("<KEY>", "<KEY>extra</KEY><KEY>")],
  ["unsupported", station, local.replace("<POWER>true</POWER>", "")],
  ["unsupported", station, local.replace("<MAC_FILTER_ENABLED>0", "<MAC_FILTER_ENABLED>1")],
  ["unsupported", station, local.replace("<ENABLED>1", "<ENABLED>0")],
  ["unsupported", station, local.replace("<MAX_USERS>10", "<MAX_USERS>0")],
  ["unsupported", station, local.replace("10.2.0.29", "10.2.0.31")],
  ["unsupported", station, local.replace("<LAN_IP_ADDRESS>10.", "<LAN_IP_ADDRESS>11.")],
  ["unsupported", station.replace("<DHCP_ENABLED>1", "<DHCP_ENABLED>0"), local],
  ["unsupported", station.replace("0100.0033", "abcd"), local],
  ["unsupported", station, ap],
  ["unsupported", station, local.replace("WirelessRouter", "Asa") + ap],
])("does not fabricate connectivity for a %s radio", (state, client, router) => {
  const { project, report } = build(client + router);
  expect(report.wireless[0].state).toBe(state);
  expect(project.links).toHaveLength(0);
});

it("rejects stale or duplicated lease evidence independently of fresh wireless association", () => {
  const conflict = station.replace("<DHCP_ENABLED>1", "<IP_ADDRESS>10.2.0.26</IP_ADDRESS><DHCP_ENABLED>1");
  for (const body of [conflict + local, station + local + server, station + local.replace("10.2.0.25", "10.3.0.25")]) {
    expect(build(body).report.wireless).toEqual([{ device: "pt0", ap: "pt1", state: "local", savedLease: false }]);
  }
});

it("does not let a damaged saved LAN turn a WAN port into a bridged uplink", () => {
  const { project } = build(station + local + server, uplink.replace("Port 0", "Internet"));
  delete project.devices[1].config.lan;
  const { net } = loadProject(project);
  net.runUntil(40000);
  expect((net.devices.get("pt1") as ImportBoundary).radioMode).toBe("boundary");
  expect((net.devices.get("pt0") as Host).nic.isUp).toBe(false);
  expect((net.devices.get("pt2") as Host).dhcpServer?.bindings.size).toBe(0);
});

it("retains an open network without exposing old settings or enabling a wired client", () => {
  const open = (s: string) => s.replaceAll("TYPE>4<", "TYPE>0<").replaceAll("example-only", "");
  const { project, report } = build(open(station + local) + server);
  expect(report.wireless).toHaveLength(1);
  expect(report.wireless[0].state).toBe("local");
  const { net } = loadProject(project);
  net.runUntil(40000);
  expect((net.devices.get("pt0") as Host).dhcp.state).toBe("bound");
  expect((net.devices.get("pt2") as Host).nic.media).toBe("copper");
});
