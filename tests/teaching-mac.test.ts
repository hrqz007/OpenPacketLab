// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { describe, expect, it } from "vitest";
import { CliSession } from "../src/engine/cli/session";
import { runningConfig, showInterfaces } from "../src/engine/cli/show";
import { macDotted } from "../src/engine/addr";
import { Router } from "../src/engine/devices/router";
import { Switch } from "../src/engine/devices/switch";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { Lab, fastStp, routerIf } from "./helpers";

// Synthetic locally administered unicast addresses, not from student projects.
const a = "02:ad:00:00:00:01";
const b = "02:ad:00:00:00:02";
const mac = (value: string) => "mac-address " + macDotted(value);
const iface = (device: Router | Switch, name: string) => device.l3Interfaces().find((i) => i.name === name)!;
function cli(device: Router | Switch, ...lines: string[]) {
  const s = new CliSession(device);
  s.attach(() => {});
  s.open();
  for (const line of ["enable", "configure terminal", ...lines, "end"]) s.input(line);
  s.detach();
  return s.buffer;
}
function configure(device: Router | Switch, ...lines: string[]) {
  expect(cli(device, ...lines)).not.toMatch(/%\s*(Invalid|Incomplete|Ambiguous|Unknown)/i);
}

describe("explicit IOS interface addresses", () => {
  it("imports VLAN interface addresses, saves and removes each override independently", () => {
    const lines = [
      "interface Vlan10", " " + mac(a), " ip address 10.0.10.1 255.255.255.0",
      "interface Vlan20", " " + mac(b), " ip address 10.0.20.1 255.255.255.0",
    ];
    const xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE><TYPE>MultiLayerSwitch</TYPE><RUNNINGCONFIG>" +
      lines.map(line => "<LINE>" + line + "</LINE>").join("") +
      "</RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
    const { project, report } = convertPacketTracerXml(xml);
    expect(report.unsupportedCommands).toEqual([]);
    const sw = loadProject(project).net.devices.get("pt0") as Switch;
    const vi = iface(sw, "Vlan10");
    expect(vi.mac).toBe(a);
    expect(iface(sw, "Vlan20").mac).toBe(b);
    expect(runningConfig(sw)).toContain("interface Vlan10\n " + mac(a));
    expect(showInterfaces(sw, "Vlan10")).toContain("address is " + macDotted(a));
    const port = sw.ports[0].mac;
    configure(sw, "interface Vlan10", "no mac-address");
    expect(vi.mac).toBe(sw.sviBaseMac(10));
    expect(vi.mac).not.toBe(a);
    expect(iface(sw, "Vlan20").mac).toBe(b);
    expect(sw.ports[0].mac).toBe(port);
    expect(runningConfig(sw)).not.toContain(mac(a));
  });

  it("updates ARP over real simulated links, accepts frames on the new address and routes both ways", () => {
    const lab = new Lab();
    const sw = lab.add<Switch>("l3switch", "S");
    const h1 = lab.pc("A", "10.0.10.2", "255.255.255.0", "10.0.10.1");
    const h2 = lab.pc("B", "10.0.20.2", "255.255.255.0", "10.0.20.1");
    fastStp(sw);
    configure(sw, "ip routing",
      "interface GigabitEthernet1/0/1", "switchport mode access", "switchport access vlan 10",
      "interface GigabitEthernet1/0/2", "switchport mode access", "switchport access vlan 20",
      "interface Vlan10", "ip address 10.0.10.1 255.255.255.0",
      "interface Vlan20", "ip address 10.0.20.1 255.255.255.0", mac(b));
    lab.link(h1, "Fa0", sw, "Gi1/0/1");
    lab.link(h2, "Fa0", sw, "Gi1/0/2");
    lab.run(1800);
    const original = iface(sw, "Vlan10").mac;
    expect(lab.reach(h1, h2.active.ip!)).toBe(true);
    expect(h1.stack.arp.get("10.0.10.1")?.mac).toBe(original);
    configure(sw, "interface Vlan10", mac(a));
    lab.run(1200);
    expect(h1.stack.arp.get("10.0.10.1")?.mac).toBe(a);
    expect(lab.reach(h2, h1.active.ip!)).toBe(true);
    expect(h2.stack.arp.get("10.0.20.1")?.mac).toBe(b);
    configure(sw, "interface Vlan10", "no mac-address");
    lab.run(1200);
    expect(h1.stack.arp.get("10.0.10.1")?.mac).toBe(original);
    expect(lab.reach(h1, h2.active.ip!)).toBe(true);
  });

  it("keeps router hardware identity and dot1q inheritance across save, load and reset", () => {
    const lab = new Lab(), r = lab.router("R");
    const eth = "GigabitEthernet0/0";
    const orig = r.port(eth)!.mac;
    const sub = eth + ".10";
    const other = eth + ".20";
    configure(r, "interface " + eth, mac(a), "no shutdown", "interface " + sub, "encapsulation dot1q 10", mac(b),
      "interface " + other, "encapsulation dot1q 20");
    const restored = loadProject(serializeProject(lab.net, { name: "router" })).net.devices.get(r.id) as Router;
    expect(restored.port(eth)!.mac).toBe(a);
    expect(iface(restored, sub).mac).toBe(b);
    expect(iface(restored, other).mac).toBe(a);
    expect(runningConfig(restored)).toContain(mac(a));
    expect(runningConfig(restored)).toContain(mac(b));
    expect(showInterfaces(restored, eth)).toContain("bia " + macDotted(orig));
    configure(restored, "interface " + sub, "no mac-address");
    expect(iface(restored, sub).mac).toBe(a);
    configure(restored, "interface " + eth, "no mac-address");
    expect(iface(restored, sub).mac).toBe(orig);
    expect(restored.port(eth)!.mac).toBe(orig);
    expect(runningConfig(restored)).not.toContain(" mac-address ");
    r.factoryReset();
    expect(r.port(eth)!.mac).toBe(orig);
  });

  it("uses the EtherSwitch VLAN address on the router dataplane and restores the module default", () => {
    const lab = new Lab(), r = lab.router("R"), h = lab.pc("A", "10.0.1.2");
    expect(r.installModule(["FastEthernet1/0"])).toBe(true);
    fastStp(r.fabric!);
    const original = iface(r, "Vlan1").mac;
    configure(r, "interface FastEthernet1/0", "switchport mode access", "no shutdown",
      "interface Vlan1", "ip address 10.0.1.1 255.255.255.0", mac(a), "no shutdown");
    lab.link(r, "Fa1/0", h, "Fa0");
    lab.run(2000);
    expect(lab.reach(h, "10.0.1.1")).toBe(true);
    expect(h.stack.arp.get("10.0.1.1")?.mac).toBe(a);
    expect(runningConfig(r)).toContain(mac(a));
    expect(showInterfaces(r, "Vlan1")).toContain("bia " + macDotted(original));
    const restored = loadProject(serializeProject(lab.net, { name: "module" })).net.devices.get(r.id) as Router;
    expect(iface(restored, "Vlan1").mac).toBe(a);
    configure(restored, "interface Vlan1", "no mac-address");
    expect(iface(restored, "Vlan1").mac).toBe(original);
    expect(runningConfig(restored)).not.toContain(mac(a));
  });

  it("restores a live router's original MAC and sends an ARP update", () => {
    const lab = new Lab(), r = lab.router("R"), h = lab.pc("A", "10.0.1.2");
    routerIf(r, "GigabitEthernet0/0", "10.0.1.1");
    lab.link(r, "Gi0/0", h, "Fa0");
    const before = r.port("Gi0/0")!.mac;
    expect(lab.reach(h, "10.0.1.1")).toBe(true);
    configure(r, "interface g0/0", mac(a));
    lab.run(300);
    expect(h.stack.arp.get("10.0.1.1")?.mac).toBe(a);
    configure(r, "interface g0/0", mac(b), "no mac-address");
    lab.run(300);
    expect(h.stack.arp.get("10.0.1.1")?.mac).toBe(before);
    expect(lab.reach(h, "10.0.1.1")).toBe(true);
  });

  it("rejects unsupported contexts and invalid source addresses without changing other interfaces", () => {
    const lab = new Lab(), sw = lab.sw("SW"), r = lab.router("R");
    configure(sw, "interface vlan1", mac(a));
    for (const invalid of ["ffff.ffff.ffff", "0000.0000.0000", "0100.5e11.2222", "001.2.3"]) {
      expect(cli(sw, "interface Vlan1", "mac-address " + invalid)).toMatch(/%\s*Invalid/);
      expect(iface(sw, "Vlan1").mac).toBe(a);
    }
    expect(cli(sw, "interface fa0/1", mac(b))).toMatch(/%\s*Invalid/);
    expect(iface(sw, "Vlan1").mac).toBe(a);
    expect(cli(r, "interface serial0/0/0", mac(b))).toMatch(/%\s*Invalid/);
    expect(cli(r, "interface loopback0", mac(b))).toMatch(/%\s*Invalid/);
  });
});
