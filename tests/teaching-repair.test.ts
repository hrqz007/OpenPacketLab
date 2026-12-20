// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { describe, expect, it } from "vitest";
import { runTeachingRepair } from "../scripts/teaching/browser.js";
import type { RepairTrial } from "../scripts/teaching/repair";
import { CliSession } from "../src/engine/cli/session";
import type { Switch } from "../src/engine/devices/switch";
import { getPacketCounters } from "../src/engine/packets";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";

function network(devices: string[], links: string[]) {
  return (
    "<PACKETTRACER5><NETWORK><DEVICES>" +
    devices.join("") +
    "</DEVICES><LINKS>" +
    links.join("") +
    "</LINKS></NETWORK></PACKETTRACER5>"
  );
}
function wire(a: number, pa: string, b: number, pb: string, cross = false) {
  return (
    "<LINK><CABLE><TYPE>" +
    (cross ? "eCrossOver" : "eStraightThrough") +
    "</TYPE><FROM>" +
    a +
    "</FROM><TO>" +
    b +
    "</TO><PORT>" +
    pa +
    "</PORT><PORT>" +
    pb +
    "</PORT></CABLE></LINK>"
  );
}
function device(type: string, ...commands: string[]) {
  return (
    "<DEVICE><ENGINE><TYPE>" +
    type +
    "</TYPE><RUNNINGCONFIG>" +
    commands.map((c) => "<LINE>" + c + "</LINE>").join("") +
    "</RUNNINGCONFIG></ENGINE></DEVICE>"
  );
}
function pc(ip: string, gateway: string) {
  return (
    "<DEVICE><ENGINE><TYPE>Pc</TYPE><PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER><IP>" +
    ip +
    "</IP><SUBNET>255.255.255.0</SUBNET><PORT_GATEWAY>" +
    gateway +
    "</PORT_GATEWAY></PORT></ENGINE></DEVICE>"
  );
}
function block(device: string, ...lines: string[]) {
  return { device, commands: ["enable", "configure terminal", ...lines, "end"] };
}

const a = "FastEthernet0/2",
  b = "FastEthernet0/5",
  nic = "FastEthernet0";
const transit = network(
  [
    device(
      "MultiLayerSwitch",
      "ip routing",
      "interface " + a,
      "no switchport",
      "ip address 172.24.1.1 255.255.255.252",
      "no shutdown",
    ),
    device(
      "MultiLayerSwitch",
      "ip routing",
      "interface " + b,
      "no switchport",
      "ip address 172.24.1.6 255.255.255.252",
      "no shutdown",
    ),
  ],
  [wire(0, a, 1, b, true)],
);
const fix: RepairTrial = {
  ids: ["SW9", "SW3"],
  blocks: [block("SW3", "interface " + b, "ip address 172.24.1.2 255.255.255.252")],
  probe: { kind: "network", pairs: [{ a: "SW9", pa: a, b: "SW3", pb: b, ipA: "172.24.1.1", ipB: "172.24.1.2" }] },
};

describe("disposable repair verification", () => {
  it("resolves original interface labels after saving and loading, without overriding native names", () => {
    const { project } = convertPacketTracerXml(transit);
    const roundtrip = serializeProject(loadProject(project).net, { name: "test" });
    const sw = loadProject(roundtrip).net.devices.get("pt1") as Switch;
    expect(sw.importedPorts.get(b)).toBe("GigabitEthernet1/0/5");
    const cli = new CliSession(sw);
    cli.open();
    for (const line of fix.blocks[0].commands) cli.input(line);
    expect(cli.mode).toBe("priv");
    expect(cli.buffer).not.toMatch(/%Invalid/);
    expect(sw.stack.ifByName("GigabitEthernet1/0/5")?.ip).toBe("172.24.1.2");
    sw.loadPortNames({
      "GigabitEthernet1/0/4": b,
      "GigabitEthernet1/0/5": b,
      "GigabitEthernet1/0/6": "GigabitEthernet1/0/7",
    });
    expect(sw.importedPorts.size).toBe(0);
  });
  it("requires actual one-hop replies on the indicated cable in both directions and restores the seed", () => {
    const state = getPacketCounters(),
      fn = Math.random;
    const r = runTeachingRepair(transit, fix);
    expect(r).toMatchObject({ passed: true, mapped: 1, lines: 5, metrics: [{ before: 0, after: 8, total: 8 }] });
    expect(JSON.stringify(r)).not.toMatch(/172\.24|SW3|SW9|interface/);
    expect(runTeachingRepair(transit, fix)).toEqual(r);
    expect(getPacketCounters()).toEqual(state);
    expect(Math.random).toBe(fn);
    expect(runTeachingRepair(transit.replace("172.24.1.6", "172.24.1.2"), fix).passed).toBe(false);
  });
  it("does not release a partial, extraneous or malformed block", () => {
    for (const lines of [
      ["interface FastEthernet0/17", "ip address 172.24.1.2 255.255.255.252"],
      ["interface " + b, "ip address 172.24.1.2 255.255.255.252", "shutdown"],
      ["interface " + b, "ip address 172.24.1.2 255.255.255.252\nexit"],
      ["interface " + b, "ip address 172.24.1.9 255.255.255.252"],
    ])
      expect(runTeachingRepair(transit, { ...fix, blocks: [block("SW3", ...lines)] }).passed).toBe(false);
    expect(runTeachingRepair(transit, { ...fix, ids: ["SW9", "SW9"] }).passed).toBe(false);
    expect(runTeachingRepair(transit, { ...fix, blocks: [] }).passed).toBe(false);
    expect(runTeachingRepair("<!DOCTYPE x>" + transit, fix).passed).toBe(false);
  });
  it("tests the printer address and gateway together, including access from another subnet", () => {
    const xml = network(
      [
        device(
          "MultiLayerSwitch",
          "ip routing",
          "interface " + a,
          "no switchport",
          "ip address 10.9.0.1 255.255.255.0",
          "no shutdown",
          "!",
          "interface " + b,
          "no switchport",
          "ip address 10.9.1.1 255.255.255.0",
          "no shutdown",
        ),
        pc("10.7.1.9", "10.8.1.1"),
        pc("10.9.1.10", "10.9.1.1"),
      ],
      [wire(0, a, 1, nic), wire(0, b, 2, nic)],
    );
    const probe = { kind: "host" as const, device: "PC5", ip: "10.9.0.9", gateway: "10.9.0.1", mask: "255.255.255.0" };
    const input = { ids: ["SW5", "PC5", "PC7"], blocks: [], probe };
    expect(runTeachingRepair(xml, input)).toMatchObject({ passed: true, lines: 0 });
    expect(runTeachingRepair(xml, { ...input, probe: { ...probe, ip: "10.7.1.9" } }).passed).toBe(false);
    expect(runTeachingRepair(xml, { ...input, probe: { ...probe, ip: "10.9.1.10", gateway: "10.9.1.1" } }).passed).toBe(
      false,
    );
  });
  it("demands a reproduced loop and a retained branch path", () => {
    const xml = network(
      [
        device(
          "Router",
          "interface " + a,
          "ip address 172.24.1.1 255.255.255.252",
          "no shutdown",
          "!",
          "ip route 0.0.0.0 0.0.0.0 172.24.1.2",
        ),
        device(
          "MultiLayerSwitch",
          "ip routing",
          "interface " + b,
          "no switchport",
          "ip address 172.24.1.2 255.255.255.252",
          "no shutdown",
          "!",
          "interface " + a,
          "no switchport",
          "ip address 10.6.0.1 255.255.255.0",
          "no shutdown",
          "!",
          "ip route 0.0.0.0 0.0.0.0 172.24.1.1",
        ),
        pc("10.6.0.2", "10.6.0.1"),
      ],
      [wire(0, a, 1, b), wire(1, a, 2, nic)],
    );
    const del = "no ip route 0.0.0.0 0.0.0.0 172.24.1.2";
    const trial: RepairTrial = {
      ids: ["R5", "SW1", "PC3"],
      probe: { kind: "mutual", router: "R5", branch: "SW1" },
      blocks: [block("R5", "ip route 10.6.0.0 255.255.255.0 172.24.1.2", del)],
    };
    expect(runTeachingRepair(xml, trial)).toMatchObject({ passed: true, lines: 5 });
    expect(runTeachingRepair(xml, { ...trial, blocks: [block("R5", del)] }).passed).toBe(false);
  });
});

describe("cabled VLAN reachability and recovery", () => {
  const access = "FastEthernet0/1",
    other = "FastEthernet0/3",
    spare = "FastEthernet0/4";
  const accessSw = device(
    "Switch",
    "vlan 10",
    "!",
    "interface " + access,
    "switchport mode access",
    "switchport access vlan 10",
    "!",
    "interface " + a,
    "switchport mode trunk",
    "switchport trunk allowed vlan 1,10",
    "!",
  );
  const gateway = device(
    "MultiLayerSwitch",
    "ip routing",
    "vlan 10",
    "!",
    "interface Vlan10",
    "ip address 10.9.0.1 255.255.255.0",
    "no shutdown",
    "!",
    "interface " + other,
    "switchport trunk encapsulation dot1q",
    "switchport mode trunk",
    "switchport trunk allowed vlan 1,10",
    "!",
  );
  const client = pc("10.9.0.25", "10.9.0.1");
  const main = wire(0, a, 1, other, true),
    clientLink = wire(0, access, 2, nic);
  it("unplugs the tested uplink, proves failover, then reconnects and requires convergence", () => {
    const xml = network(
      [accessSw, gateway, client, device("MultiLayerSwitch")],
      [main, clientLink, wire(0, spare, 3, access, true), wire(3, a, 1, spare, true)],
    );
    const trunk = (port: string) => [
      "interface " + port,
      "switchport trunk encapsulation dot1q",
      "switchport mode trunk",
      "switchport trunk allowed vlan 1,10",
      "exit",
    ];
    const t: RepairTrial = {
      ids: ["SW1", "SW2", "PC1", "SW3"],
      probe: {
        kind: "backup",
        device: "SW1",
        port: a,
        peer: "SW2",
        remote: other,
        gateway: "SW2",
        vlan: 10,
        sources: ["PC1"],
      },
      blocks: [
        block("SW1", "interface " + spare, "switchport mode trunk", "switchport trunk allowed vlan 1,10", "exit"),
        block("SW3", "vlan 10", "exit", ...trunk(access), ...trunk(a)),
        block("SW2", ...trunk(spare)),
      ],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({
      passed: true,
      metrics: [
        { before: 0, after: 4, total: 4 },
        { before: 1, after: 1, total: 1 },
      ],
    });
    expect(runTeachingRepair(xml, { ...t, blocks: t.blocks.slice(0, 1) }).passed).toBe(false);
  });
  it("uses the target trunk and rejects a spurious result on an unrelated cable", () => {
    const xml = network([accessSw.replace("allowed vlan 1,10", "allowed vlan 1"), gateway, client], [main, clientLink]);
    const t: RepairTrial = {
      ids: ["SW1", "SW2", "PC1"],
      probe: {
        kind: "service",
        topic: "trunk",
        devices: ["SW1", "SW2"],
        ports: [
          { device: "SW1", port: a },
          { device: "SW2", port: other },
        ],
        vlan: 10,
      },
      blocks: [block("SW1", "interface " + a, "switchport trunk allowed vlan add 10")],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({ passed: true, metrics: [{ before: 0, after: 4, total: 4 }] });
    if (t.probe.kind === "service") t.probe.ports[0].port = access;
    expect(runTeachingRepair(xml, t).passed).toBe(false);
  });
});

describe("service-specific proof", () => {
  it("requires real translations on the exit, even if unmodified packets could always reach the server", () => {
    const inside = "GigabitEthernet0/0",
      outside = "GigabitEthernet0/1";
    const xml = network(
      [
        device(
          "Router",
          "interface " + inside,
          "ip address 10.5.2.1 255.255.255.0",
          "no shutdown",
          "!",
          "interface " + outside,
          "ip address 203.0.113.1 255.255.255.0",
          "no shutdown",
          "!",
        ),
        pc("10.5.2.10", "10.5.2.1"),
        pc("203.0.113.2", "203.0.113.1")
          .replace("Pc", "Server")
          .replace("</ENGINE>", "<HTTP_SERVER><ENABLED>1</ENABLED></HTTP_SERVER></ENGINE>"),
      ],
      [wire(0, inside, 1, nic, true), wire(0, outside, 2, nic, true)],
    );
    const t: RepairTrial = {
      ids: ["R1", "PC1", "SRV1"],
      probe: { kind: "service", topic: "nat", devices: ["R1"], ports: [{ device: "R1", port: outside }] },
      blocks: [
        block(
          "R1",
          "access-list 99 permit 10.5.2.0 0.0.0.255",
          "interface " + inside,
          "ip nat inside",
          "exit",
          "interface " + outside,
          "ip nat outside",
          "exit",
          "ip nat inside source list 99 interface " + outside + " overload",
        ),
      ],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({
      passed: true,
      metrics: [
        { before: 0, after: 4, total: 4 },
        { before: 3, after: 3, total: 3 },
      ],
    });
    t.blocks[0].commands.splice(-2, 1);
    expect(runTeachingRepair(xml, t).passed).toBe(false);
  });
  it("correlates an actual remote lease with a client that can use its gateway", () => {
    const server = pc("192.168.1.2", "192.168.1.1")
      .replace("Pc", "Server")
      .replace(
        "</ENGINE>",
        "<DHCP_SERVER><ENABLED>1</ENABLED><POOLS><POOL><NAME>lan</NAME><DEFAULT_ROUTER>10.6.0.1</DEFAULT_ROUTER>" +
          "<START_IP>10.6.0.10</START_IP><MASK>255.255.255.0</MASK><MAX_USERS>8</MAX_USERS></POOL></POOLS></DHCP_SERVER></ENGINE>",
      );
    const dhcp = pc("", "").replace("</PORT>", "<PORT_DHCP_ENABLE>true</PORT_DHCP_ENABLE></PORT>");
    const xml = network(
      [
        device(
          "MultiLayerSwitch",
          "ip routing",
          "vlan 10",
          "!",
          "interface Vlan10",
          "ip address 10.6.0.1 255.255.255.0",
          "no shutdown",
          "!",
          "interface " + a,
          "switchport mode access",
          "switchport access vlan 10",
          "!",
          "interface " + b,
          "no switchport",
          "ip address 192.168.1.1 255.255.255.0",
          "no shutdown",
          "!",
        ),
        dhcp,
        server,
      ],
      [wire(0, a, 1, nic), wire(0, b, 2, nic)],
    );
    const t: RepairTrial = {
      ids: ["SW1", "PC1", "SRV1"],
      probe: { kind: "service", topic: "helper", devices: ["SW1"], ports: [], vlan: 10 },
      blocks: [block("SW1", "interface Vlan10", "ip helper-address 192.168.1.2")],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({ passed: true, metrics: [{ before: 0, after: 4, total: 4 }] });
    t.blocks[0].commands[3] = "ip helper-address 192.168.1.3";
    expect(runTeachingRepair(xml, t).passed).toBe(false);
  });
});

describe("service acceptance depends on real forwarding", () => {
  const nicPort = "FastEthernet0/1",
    client = pc("10.6.0.22", "10.6.0.1");
  const gw = [
    "ip routing",
    "vlan 10",
    "!",
    "interface Vlan10",
    "ip address 10.6.0.1 255.255.255.0",
    "no shutdown",
    "!",
  ];
  const access = (f: string) => ["interface " + f, "switchport mode access", "switchport access vlan 10", "!"];
  it("checks the snooping binding and protects a previously working lease", () => {
    const dhcp = client.replace("</PORT>", "<PORT_DHCP_ENABLE>true</PORT_DHCP_ENABLE></PORT>");
    const server = pc("10.6.0.2", "10.6.0.1")
      .replace("Pc", "Server")
      .replace(
        "</ENGINE>",
        "<DHCP_SERVER><ENABLED>1</ENABLED><POOLS><POOL><NAME>lan</NAME><DEFAULT_ROUTER>10.6.0.1</DEFAULT_ROUTER>" +
          "<START_IP>10.6.0.10</START_IP><MASK>255.255.255.0</MASK><MAX_USERS>8</MAX_USERS></POOL></POOLS></DHCP_SERVER></ENGINE>",
      );
    const xml = network(
      [
        device(
          "MultiLayerSwitch",
          ...gw,
          "ip dhcp snooping",
          "!",
          ...access(a),
          ...access(b).slice(0, -1),
          "ip dhcp snooping trust",
          "!",
        ),
        dhcp,
        server,
      ],
      [wire(0, a, 1, nic), wire(0, b, 2, nic)],
    );
    const t: RepairTrial = {
      ids: ["SW1", "PC1", "SRV1"],
      probe: { kind: "service", topic: "snoop", devices: ["SW1"], ports: [], vlan: 10 },
      blocks: [block("SW1", "ip dhcp snooping vlan 10")],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({ passed: true });
    expect(runTeachingRepair(xml.replace("ip dhcp snooping trust", "!"), t).passed).toBe(false);
  });
  it("requires traffic on a re-enabled inter-switch cable", () => {
    const xml = network(
      [
        device("MultiLayerSwitch", ...gw, ...access(a)),
        device("Switch", "vlan 10", "!", ...access(nicPort), ...access(a).slice(0, -1), "shutdown", "!"),
        client,
      ],
      [wire(0, a, 1, a, true), wire(1, nicPort, 2, nic)],
    );
    const t: RepairTrial = {
      ids: ["SW1", "SW2", "PC1"],
      probe: { kind: "service", topic: "off", devices: ["SW2"], ports: [{ device: "SW2", port: a }], vlan: 10 },
      blocks: [block("SW2", "interface " + a, "no shutdown")],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({ passed: true });
    expect(
      runTeachingRepair(
        xml.replace(
          "shutdown</LINE><LINE>!</LINE></RUNNINGCONFIG>",
          "no shutdown</LINE><LINE>!</LINE></RUNNINGCONFIG>",
        ),
        t,
      ).passed,
    ).toBe(false);
  });
  it("requires a working two-member LACP group at both ends", () => {
    const xml = network(
      [
        device("MultiLayerSwitch", ...gw, ...access(a), ...access(b)),
        device("Switch", "vlan 10", "!", ...access(nicPort), ...access(a), ...access(b)),
        client,
      ],
      [wire(0, a, 1, a, true), wire(0, b, 1, b, true), wire(1, nicPort, 2, nic)],
    );
    const bundle = (id: string) =>
      block(
        id,
        "interface " + a,
        "channel-group 1 mode active",
        "exit",
        "interface " + b,
        "channel-group 1 mode active",
        "exit",
      );
    const t: RepairTrial = {
      ids: ["SW1", "SW2", "PC1"],
      probe: { kind: "service", topic: "channel", devices: ["SW1", "SW2"], ports: [], vlan: 10 },
      blocks: [bundle("SW1"), bundle("SW2")],
    };
    expect(runTeachingRepair(xml, t)).toMatchObject({ passed: true });
    expect(runTeachingRepair(xml, { ...t, blocks: [t.blocks[0]] }).passed).toBe(false);
  });
});
