// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { Lab, fastStp } from "./helpers";
import { CliSession } from "../src/engine/cli/session";
import { loadProject, serializeProject } from "../src/engine/project";
import type { Switch } from "../src/engine/devices/switch";
import type { ChannelMode } from "../src/engine/devices/channel";
import { convertPacketTracerXml } from "../src/interop/packettracer";

function cli(sw: Switch, ...lines: string[]) {
  const session = new CliSession(sw);
  session.attach(() => {});
  session.open();
  for (const line of ["enable", ...lines]) session.input(line);
  expect(session.buffer).not.toMatch(/% (?:Invalid|Ambiguous|Incomplete)/);
  return session.buffer;
}

function bundle(aMode: ChannelMode, bMode: ChannelMode) {
  const lab = new Lab();
  const a = lab.sw("A"),
    b = lab.sw("B");
  fastStp(a, b);
  cli(a, "conf t", "interface range fa0/1-2", "channel-group 1 mode " + aMode);
  cli(b, "conf t", "interface range fa0/1-2", "channel-group 2 mode " + bMode);
  const first = lab.link(a, "Fa0/1", b, "Fa0/1"),
    second = lab.link(a, "Fa0/2", b, "Fa0/2");
  return { a, b, first, second, lab };
}

describe("EtherChannel teaching model", () => {
  it.each([
    ["on", "on", "-"],
    ["active", "passive", "LACP"],
    ["active", "active", "LACP"],
    ["auto", "desirable", "PAgP"],
    ["desirable", "desirable", "PAgP"],
  ] as const)("bundles %s and %s regardless of group number, preserves mode", (left, right, proto) => {
    const { lab, a, b } = bundle(left, right);
    if (proto !== "-") expect(a.port("Po1")?.isUp).toBe(false);
    const control = new Set<string>();
    lab.net.on((e) => {
      if (e.type === "tx" && e.tx.frame.payload.kind === "channel") control.add(e.tx.proto);
    });
    lab.run(3500);
    expect([...control]).toEqual(proto === "-" ? [] : [proto]);
    expect(cli(a, "sh et su")).toContain("Po1(SU)");
    expect(cli(b, "sh et su")).toContain("Po2(SU)");
    expect(cli(a, "sh et su")).toContain("Fa0/1(P) Fa0/2(P)");
    expect(cli(a, "show spanning-tree")).toMatch(/Po1 +\w+ +FWD/);
    expect(cli(a, "show spanning-tree")).not.toContain("Fa0/1");
    expect(cli(a, "show running-config")).toContain("channel-group 1 mode " + left);
    const { net } = loadProject(serializeProject(lab.net, { name: "members" }));
    net.advance(4000);
    const sw = net.devices.get(b.id) as Switch;
    expect(sw.etherChannels()[0].members.map((m) => m.state)).toEqual(["P", "P"]);
    expect(cli(sw, "sh run")).toContain("channel-group 2 mode " + right);
    expect(sw.port("Po2")?.mac).toBe(b.port("Po2")?.mac);
  });

  it.each([
    ["passive", "passive"],
    ["auto", "auto"],
    ["active", "desirable"],
    ["on", "active"],
  ] as const)("does not bundle incompatible %s / %s", (l, r) => {
    const { lab, a, b } = bundle(l, r);
    lab.run(7000);
    expect(cli(a, "sh et su")).toContain("Po1(SD)");
    expect(cli(b, "sh et su")).toContain("Fa0/1(s) Fa0/2(s)");
    expect(a.etherChannels()[0].members.every((m) => m.reason)).toBe(true);
  });

  it("removes members when negotiation messages expire and reestablishes after recovery", () => {
    const { lab, a, b } = bundle("active", "passive");
    lab.run(3000);
    expect(b.port("Po2")?.isUp).toBe(true);
    const po = a.channels.get(1)!;
    const send = po.hello;
    po.hello = () => {};
    lab.run(9000);
    expect(a.port("Po1")?.isUp).toBe(false);
    expect(b.port("Po2")?.isUp).toBe(false);
    po.hello = send;
    lab.run(3000);
    expect(a.port("Po1")?.isUp).toBe(true);
    expect(b.port("Po2")?.isUp).toBe(true);
  });

  it("forwards one copy per bundle, learns on the logical port and survives member loss", () => {
    const { lab, a, b, first, second } = bundle("on", "on");
    const pc = lab.pc("source", "10.2.0.1"),
      server = lab.pc("target", "10.2.0.2");
    lab.link(pc, "Fa0", a, "Fa0/3");
    lab.link(server, "Fa0", b, "Fa0/3");
    lab.run(1000);
    let requests = 0;
    lab.net.on((e) => {
      if (e.type === "tx" && e.tx.from === a.id && e.tx.to === b.id && e.tx.frame.payload.kind === "arp" && e.tx.frame.payload.op === "request")
        requests++;
    });
    expect(lab.ping(pc, "10.2.0.2").kind).toBe("reply");
    expect(requests).toBe(1);
    expect(a.port("Po1")!.stats.inPackets).toBeGreaterThan(0);
    expect(a.port("Po1")!.stats.outPackets).toBeGreaterThan(0);
    cli(a, "clear counters po1");
    expect(a.port("Po1")!.stats.outPackets).toBe(0);
    expect(a.macTableEntries().find((x) => x.mac === server.nic.mac)?.port).toBe("Po1");
    lab.net.disconnect(first.id);
    expect(cli(a, "sh et su")).toContain("Fa0/1(D) Fa0/2(P)");
    expect(a.port("Po1")?.stpState).toBe("forwarding");
    expect(lab.ping(pc, "10.2.0.2").kind).toBe("reply");
    lab.net.disconnect(second.id);
    expect(a.port("Po1")?.isUp).toBe(false);
    expect(lab.ping(pc, "10.2.0.2").kind).not.toBe("reply");
    lab.link(a, "Fa0/1", b, "Fa0/1");
    lab.run(500);
    expect(lab.ping(pc, "10.2.0.2").kind).toBe("reply");
  });

  it("retains the logical address on a layer 3 bundle until the last member fails", () => {
    const lab = new Lab();
    const a = lab.add<Switch>("l3switch", "A"),
      b = lab.add<Switch>("l3switch", "B");
    for (const [sw, host] of [
      [a, 1],
      [b, 2],
    ] as const) {
      cli(
        sw,
        "configure terminal",
        "ip routing",
        "interface Port-channel 3",
        "no switchport",
        "ip address 10.9.8." + host + " 255.255.255.252",
        "interface range gi1/0/1-2",
        "no switchport",
        "channel-group 3 mode on",
      );
    }
    const first = lab.link(a, "Gi1/0/1", b, "Gi1/0/1"),
      second = lab.link(a, "Gi1/0/2", b, "Gi1/0/2");
    lab.run(100);
    expect(cli(a, "sh et su")).toContain("Po3(RU)");
    expect(cli(a, "show ip interface brief")).toMatch(/Port-channel3 +10\.9\.8\.1 +YES +manual +up +up/);
    expect(lab.ping(a, "10.9.8.2").kind).toBe("reply");
    lab.net.disconnect(second.id);
    expect(lab.ping(a, "10.9.8.2").kind).toBe("reply");
    expect(a.stack.routingTable().some((t) => t.code === "C" && t.iface === "Port-channel3")).toBe(true);
    lab.net.disconnect(first.id);
    expect(a.stack.routingTable().some((t) => t.code === "C" && t.iface === "Port-channel3")).toBe(false);
  });

  it("rejects multiple peers, mixed modes, and logical cables", () => {
    const { lab, a, b, second } = bundle("on", "on");
    const rogue = lab.sw("C");
    cli(rogue, "conf t", "int fa0/1", "channel-group 2 mode on");
    lab.net.disconnect(second.id);
    lab.link(a, "Fa0/2", rogue, "Fa0/1");
    lab.run(3000);
    expect(a.port("Po1")?.isUp).toBe(false);
    expect(b.port("Po2")?.isUp).toBe(false);
    expect(() => lab.link(a, "Po1", b, "Po2")).toThrow(/physical/);
    cli(a, "conf t", "int fa0/2", "channel-group 1 mode passive");
    expect(a.etherChannels()[0].protocol).toBe("mixed");
  });

  it("uses the aggregate for trunk changes and excludes a mismatched member", () => {
    const { lab, a, b } = bundle("on", "on");
    for (const [sw, id] of [
      [a, 1],
      [b, 2],
    ] as const) {
      cli(sw, "conf t", "int po" + id, "switchport mode trunk", "switchport trunk allowed vlan 10,20");
      expect(sw.portCfg(sw.port("Fa0/2")!).allowed).toEqual([10, 20]);
    }
    lab.run(1000);
    expect(cli(a, "show interfaces trunk")).toContain("Po1");
    cli(a, "conf t", "int fa0/2", "switchport trunk allowed vlan 10");
    expect(cli(a, "sh et su")).toContain("Fa0/1(P) Fa0/2(s)");
    expect(cli(b, "sh et su")).toContain("Fa0/1(P) Fa0/2(s)");
    cli(a, "conf t", "int Po1", "shutdown");
    expect(b.port("Po2")?.isUp).toBe(false);
    cli(a, "conf t", "int Po1", "no shutdown");
    expect(b.port("Po2")?.isUp).toBe(true);
  });

  it("preserves ambiguous legacy groups without guessing a negotiation mode", () => {
    const { a, b, lab } = bundle("on", "on");
    for (const p of a.channels.get(1)!.members) delete a.portCfg(p).channelMode;
    a.applyConfig();
    lab.run(3000);
    expect(a.port("Po1")?.isUp).toBe(false);
    expect(b.port("Po2")?.isUp).toBe(false);
    expect(cli(a, "sh run")).not.toContain("mode active");
    expect(cli(a, "sh et su")).toContain("channel mode unknown");
  });

  it("keeps member status distinct from an inter-switch VLAN mismatch", () => {
    const { lab, a, b, second } = bundle("active", "passive");
    cli(a, "conf t", "int po1", "switchport mode trunk", "switchport trunk native vlan 20", "switchport trunk allowed vlan 10,20");
    cli(b, "conf t", "int po2", "switchport mode trunk", "switchport trunk allowed vlan 10");
    lab.run(5000);
    expect(a.channels.get(1)!.active).toHaveLength(2);
    expect(b.channels.get(2)!.diagnostics()).toEqual(["native-vlan-mismatch", "trunk-allowed-mismatch"]);
    cli(b, "conf t", "int po2", "switchport trunk native vlan 20", "switchport trunk allowed vlan 20,10");
    lab.run(5000);
    expect(a.channels.get(1)!.diagnostics()).toEqual([]);
    lab.net.disconnect(second.id);
    expect(b.channels.get(2)!.diagnostics()).toEqual(["degraded"]);
    expect(b.channels.get(2)!.states[1]).toMatchObject({ state: "D", reason: "not connected" });
    cli(b, "conf t", "int po3");
    expect(b.channels.get(3)!.diagnostics()).toEqual(["no-members"]);
    expect(b.channels.get(3)!.protocol).toBe("unknown");
  });

  it("uses the lower LACP system and port priority at both ends for a cross-wired ninth member", () => {
    const lab = new Lab(), a = lab.sw("A"), b = lab.sw("B");
    fastStp(a, b);
    cli(a, "conf t", "lacp system-priority 100", "int range fa0/1-9", "channel-group 1 mode active",
      "int fa0/9", "lacp port-priority 1");
    cli(b, "conf t", "lacp system-priority 200", "int range fa0/1-9", "channel-group 2 mode passive");
    const wires = Array.from({ length: 9 }, (_, i) => lab.link(a, "Fa0/" + (i+1), b, "Fa0/" + (9-i)));
    lab.run(6000);
    expect(a.channels.get(1)!.active).toHaveLength(8);
    expect(b.channels.get(2)!.active).toHaveLength(8);
    expect(cli(a, "sh et su")).toContain("Fa0/8(H) Fa0/9(P)");
    expect(cli(b, "sh et su")).toContain("Fa0/1(P) Fa0/2(H)");
    expect(a.channels.get(1)!.diagnostics()).toEqual([]);
    expect(cli(a, "sh run")).toContain("lacp system-priority 100");
    expect(cli(a, "sh run")).toContain("lacp port-priority 1");
    lab.net.disconnect(wires[0].id);
    lab.run(3000);
    expect(a.channels.get(1)!.active).toHaveLength(8);
    expect(cli(a, "sh et su")).toContain("Fa0/8(P)");
    expect(cli(b, "sh et su")).toContain("Fa0/2(P)");
  });

  it("keeps explicit PT copper Gigabit uplinks across import without guessing from the cable", () => {
    const project = (type: string, cable: string) => {
      const device = '<DEVICE><ENGINE><TYPE model="3560-24PS">MultiLayerSwitch</TYPE>' +
        '<PORT><TYPE>' + type + '</TYPE></PORT><RUNNINGCONFIG>' +
        '<LINE>interface GigabitEthernet0/1</LINE><LINE>channel-group 1 mode on</LINE>' +
        '</RUNNINGCONFIG></ENGINE></DEVICE>';
      const link = '<LINK><CABLE><TYPE>' + cable + '</TYPE><FROM>0</FROM><TO>1</TO>' +
        '<PORT>GigabitEthernet0/1</PORT><PORT>GigabitEthernet0/1</PORT></CABLE></LINK>';
      const result = convertPacketTracerXml('<PACKETTRACER5><NETWORK><DEVICES>' + device + device +
        '</DEVICES><LINKS>' + link + '</LINKS></NETWORK></PACKETTRACER5>');
      const {net} = loadProject(result.project);
      net.advance(5000);
      expect(result.report.physicalPorts?.pt0["GigabitEthernet1/1/1"]).toBe("GigabitEthernet0/1");
      return net.devices.get("pt0") as Switch;
    };
    const copper = project("eCopperGigabitEthernet", "eCrossOver");
    expect(copper.port("Gi1/1/1")!.media).toBe("copper");
    expect(copper.channels.get(1)!.states[0].state).toBe("P");
    expect(project("eFiberGigabitEthernet", "eFiber").port("Po1")!.isUp).toBe(true);
    expect(project("eCopperGigabitEthernet", "eFiber").port("Po1")!.isUp).toBe(false);
    expect(project("eFiberGigabitEthernet", "eCrossOver").channels.get(1)!.states[0].reason).toContain("incompatible media");
    expect(project("unknown", "eCrossOver").port("Po1")!.isUp).toBe(false);
  });

  it.each([
    ["0200.0000.0041", true],
    ["0200.0000.0042", false],
  ] as const)("uses the wired MAC %s when testing sticky port security", (address, accepted) => {
    const config = ["interface FastEthernet0/1", "switchport mode access", "switchport port-security",
      "switchport port-security mac-address sticky", "switchport port-security mac-address sticky 0200.0000.0041"];
    const xml = '<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE><TYPE>Switch</TYPE><RUNNINGCONFIG>' +
      config.map(c => '<LINE>' + c + '</LINE>').join("") +
      '</RUNNINGCONFIG></ENGINE></DEVICE><DEVICE><ENGINE><TYPE>Pc</TYPE>' +
      '<PORT><TYPE>eBluetooth</TYPE><MACADDRESS>0200.0000.0041</MACADDRESS></PORT>' +
      '<PORT><TYPE>eCopperFastEthernet</TYPE><MACADDRESS>' + address + '</MACADDRESS>' +
      '<IP>192.0.2.42</IP><SUBNET>255.255.255.0</SUBNET></PORT></ENGINE></DEVICE>' +
      '</DEVICES><LINKS><LINK><CABLE><TYPE>eStraightThrough</TYPE><FROM>0</FROM><TO>1</TO>' +
      '<PORT>FastEthernet0/1</PORT><PORT>FastEthernet0</PORT></CABLE></LINK></LINKS></NETWORK></PACKETTRACER5>';
    const { net } = loadProject(convertPacketTracerXml(xml).project);
    net.advance(50000);
    const sw = net.devices.get("pt0") as Switch;
    expect(sw.port("Fa0/1")!.isUp).toBe(accepted);
    expect(sw.portCfg("FastEthernet0/1").errDisabled).toBe(accepted ? undefined : "psecure-violation");
  });

  it("supports both explicit removal and device/port Auto-MDIX without altering lab defaults", () => {
    const lab = new Lab(),
      a = lab.sw("A"),
      b = lab.sw("B");
    const cable = lab.link(a, "Fa0/1", b, "Fa0/1", "straight");
    expect(cable.isUp).toBe(false);
    cli(a, "conf t", "int fa0/1", "mdix auto");
    expect(cable.isUp).toBe(true);
    cli(a, "conf t", "int fa0/1", "speed 100");
    expect(cable.isUp).toBe(false);
    cli(a, "conf t", "int fa0/1", "speed auto", "no mdix auto");
    expect(cable.isUp).toBe(false);
    b.cfg.autoMdix = true;
    b.applyConfig();
    expect(cable.isUp).toBe(true);
    cli(a, "conf t", "int fa0/1", "channel-group 3 mode active", "no channel-group 3");
    expect(a.portCfg(a.port("Fa0/1")!).channelGroup).toBeUndefined();
    cli(b, "conf t", "int fa0/1", "channel-group 4 mode active", "no interface po4");
    expect(b.port("Po4")).toBeUndefined();
    expect(b.portCfg(b.port("Fa0/1")!).channelGroup).toBeUndefined();
  });
});
