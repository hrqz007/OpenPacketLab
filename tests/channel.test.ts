// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { Lab, fastStp } from "./helpers";
import { CliSession } from "../src/engine/cli/session";
import { loadProject, serializeProject } from "../src/engine/project";
import type { Switch } from "../src/engine/devices/switch";
import type { ChannelMode } from "../src/engine/devices/channel";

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
