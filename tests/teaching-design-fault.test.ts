// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { describe, expect, it } from "vitest";
import { runDesignFault, runTeachingFaults, runTeachingLab, runTeachingPat } from "../scripts/teaching/browser.js";
import { getPacketCounters } from "../src/engine/packets";

function scene(devs: string[], links: string[]) {
  return (
    "<PACKETTRACER5><NETWORK><DEVICES>" +
    devs.join("") +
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
function ios(type: string, ...commands: string[]) {
  return (
    "<DEVICE><ENGINE><TYPE>" +
    type +
    "</TYPE><RUNNINGCONFIG>" +
    commands.map((c) => "<LINE>" + c + "</LINE>").join("") +
    "</RUNNINGCONFIG></ENGINE></DEVICE>"
  );
}
function host(ip: string, gateway: string, server = false) {
  return (
    "<DEVICE><ENGINE><TYPE>" +
    (server ? "Server" : "Pc") +
    "</TYPE><PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER><IP>" +
    ip +
    "</IP><SUBNET>255.255.255.0</SUBNET><PORT_GATEWAY>" +
    gateway +
    "</PORT_GATEWAY></PORT>" +
    (server ? "<HTTP_SERVER><ENABLED>1</ENABLED></HTTP_SERVER>" : "") +
    "</ENGINE></DEVICE>"
  );
}
const nic = "FastEthernet0",
  left = "GigabitEthernet0/0",
  right = "GigabitEthernet0/1";
const p = (i: number) => "FastEthernet0/" + i;
function edge(overload: boolean) {
  return ios(
    "Router",
    "interface " + left,
    "ip address 10.2.0.1 255.255.255.0",
    "ip nat inside",
    "no shutdown",
    "!",
    "interface " + right,
    "ip address 203.0.113.1 255.255.255.0",
    "ip nat outside",
    "no shutdown",
    "!",
    "access-list 1 permit 10.2.0.0 0.0.0.255",
    ...(overload ? ["ip nat inside source list 1 interface " + right + " overload"] : []),
  );
}
function topology(overload = true) {
  return scene(
    [
      edge(overload),
      ios("Switch"),
      ios("Switch"),
      host("10.2.0.2", "10.2.0.1"),
      host("10.2.0.3", "10.2.0.1", true),
      host("203.0.113.2", "203.0.113.1", true),
      host("203.0.113.3", "203.0.113.1"),
      host("10.2.0.9", "10.2.0.100"),
    ],
    [
      wire(0, left, 1, p(1)),
      wire(0, right, 2, p(1)),
      wire(1, p(2), 3, nic),
      wire(1, p(3), 4, nic),
      wire(2, p(2), 5, nic),
      wire(2, p(3), 6, nic),
      wire(1, p(4), 7, nic),
    ],
  );
}
const ids = ["R9", "SW5", "SW6", "PC4", "SRV9", "SRV6", "PC8", "PC1"];
describe("browser PAT comparisons", () => {
  it("compares only a saved baseline from the same project, even with identical routes", () => {
    const xml = topology();
    // Same router, devices and paths. Only the external hosts' return gateway differs.
    const other = xml.replaceAll("<PORT_GATEWAY>203.0.113.1", "<PORT_GATEWAY>203.0.113.9");
    const saved = runTeachingLab(xml);
    const second = runTeachingLab(other);
    expect(second.routes).toEqual(saved.routes);
    expect(runTeachingPat(other, saved)).toBeUndefined();
    expect(runTeachingPat(xml, second)).toBeUndefined();
    expect(runTeachingPat(xml, structuredClone(saved))).toBeUndefined();
    expect(runTeachingPat(xml, runTeachingLab(xml, "restore"))).toBeUndefined();
    expect(runTeachingPat(xml, saved)?.samples.map(s => [s.protocol, s.reply])).toEqual([
      ["icmp", true], ["http", true],
    ]);
    expect(runTeachingPat(other, second)?.samples.map(s => [s.protocol, s.reply])).toEqual([
      ["icmp", false], ["http", false],
    ]);
  });

  it("keeps the original observation and the host random state intact across trials", () => {
    const xml = topology();
    const random = Math.random;
    const counters = getPacketCounters();
    const baseline = runTeachingLab(xml);
    const snapshot = structuredClone(baseline);
    const first = runTeachingPat(xml, baseline);
    expect(first?.samples.length).toBeGreaterThan(0);
    runTeachingFaults(xml);
    expect(() => runTeachingLab("<!DOCTYPE demo>" + xml)).toThrow();
    expect(runTeachingPat(xml, baseline)).toEqual(first);
    expect(baseline).toEqual(snapshot);
    expect(runTeachingLab(xml)).toEqual(snapshot);
    expect(runTeachingPat(topology(false), runTeachingLab(topology(false)))).toBeUndefined();
    expect(JSON.stringify(baseline)).not.toContain("<PACKETTRACER5>");
    expect(Math.random).toBe(random);
    expect(getPacketCounters()).toEqual(counters);
  });
});

describe("whole-device and cable fault experiments", () => {
  it("separates inside and outside, actual PAT, reachable peers, original losses and recovery", () => {
    const r = runDesignFault(topology(), { ids, device: "R9" });
    expect(r).toMatchObject({ state: "tested", wait: 240, removed: 2 });
    expect(r.metrics.find((x) => x.kind === "gateway")).toMatchObject({
      total: 1,
      down: 0,
      restored: 1,
      excluded: 1,
      lost: ["PC4"],
    });
    expect(r.metrics.find((x) => x.kind === "internal")).toMatchObject({
      target: "SRV9",
      total: 2,
      down: 2,
      restored: 2,
      path: ["PC4", "SW5", "SRV9"],
    });
    expect(r.metrics.find((x) => x.kind === "external")).toMatchObject({
      target: "SRV6",
      total: 1,
      down: 0,
      restored: 1,
      excluded: 1,
      path: ["PC4", "SW5", "R9", "SW6", "SRV6"],
    });
    expect(r.metrics.find((x) => x.kind === "http")).toMatchObject({ total: 3, down: 2, restored: 3, lost: ["PC4"] });
    expect(r.metrics.find((x) => x.kind === "pat")).toMatchObject({ total: 1, down: 0, restored: 1, excluded: 1 });
    expect(JSON.stringify(r)).not.toMatch(/10\.2\.|203\.0|PC8|ip nat|http\/1/i);
  });
  it("uses one original named cable, leaves unaffected paths intact and restores deterministic state", () => {
    const req = { ids, device: "R9", peer: "SW6", port: right };
    const state = getPacketCounters(),
      rng = Math.random;
    const saved = topology(false);
    const r = runDesignFault(saved, req);
    expect(r).toMatchObject({ state: "tested", removed: 1, peer: "SW6", port: right });
    expect(r.metrics.some((x) => x.kind === "pat")).toBe(false);
    expect(r.metrics.find((x) => x.kind === "gateway")).toMatchObject({ total: 1, down: 1, restored: 1 });
    expect(r.metrics.find((x) => x.kind === "external")).toMatchObject({ total: 1, down: 0, restored: 1 });
    expect(runDesignFault(saved, req)).toEqual(r);
    expect(getPacketCounters()).toEqual(state);
    expect(Math.random).toBe(rng);
  });
  it("refuses aliases that do not identify an exact link and never echoes arbitrary user text", () => {
    for (const req of [
      { ids, device: "R9", peer: "SW6", port: left },
      { ids, device: "invalid-name" },
      { ids, device: "SW5", port: "Secret" },
      { ids: ids.slice(1), device: "SW6" },
      { ids: ids.map((x) => (x === "R9" ? "SW5" : x)), device: "SW5" },
    ]) {
      const result = runDesignFault(topology(), req);
      expect(result).toMatchObject({ state: "unsupported", removed: 0, wait: 0, metrics: [] });
      expect(JSON.stringify(result)).not.toMatch(/Secret|invalid-name/);
    }
    expect(runDesignFault("<!DOCTYPE demo>" + topology(), { ids, device: "R9" }).state).toBe("unsupported");
  });
  it("does not guess which parallel cable was requested or treat a disabled VLAN as a working alternative", () => {
    const uplink = (i: number, allowed: string) => [
      "interface " + p(i),
      "switchport mode trunk",
      "switchport trunk allowed vlan " + allowed,
      "!",
    ];
    const xml = scene(
      [
        ios(
          "Switch",
          "vlan 10",
          "!",
          "interface " + p(1),
          "switchport mode access",
          "switchport access vlan 10",
          "!",
          ...uplink(2, "1,10"),
          ...uplink(3, "1"),
        ),
        ios(
          "MultiLayerSwitch",
          "ip routing",
          "vlan 10",
          "!",
          "interface Vlan10",
          "ip address 10.1.0.1 255.255.255.0",
          "no shutdown",
          "!",
          ...uplink(2, "1,10"),
          ...uplink(3, "1"),
        ),
        host("10.1.0.5", "10.1.0.1"),
      ],
      [wire(0, p(1), 2, nic), wire(0, p(2), 1, p(2), true), wire(0, p(3), 1, p(3), true)],
    );
    const req = { ids: ["SW1", "SW2", "PC1"], device: "SW2", peer: "SW1" };
    expect(runDesignFault(xml, req).state).toBe("unsupported");
    const active = runDesignFault(xml, { ...req, port: "Fa0/2" });
    expect(active).toMatchObject({
      state: "tested",
      removed: 1,
      metrics: [{ total: 1, down: 0, restored: 1, extra: ["PC1"] }],
    });
    expect(runDesignFault(xml, { ...req, port: p(3) })).toMatchObject({
      state: "partial",
      removed: 1,
      metrics: [{ total: 1, down: 1, restored: 1 }],
    });
  });
});

describe("server access topology", () => {
  const sw = ios("Switch");
  const gw = ios(
    "MultiLayerSwitch",
    "ip routing",
    "interface Vlan1",
    "ip address 10.7.0.1 255.255.255.0",
    "no shutdown",
    "!",
  );
  const config = { ids: ["SW1", "SW2", "SRV1", "PC1"], device: "SW1", peer: "SW2", port: "Fa0/1" };
  it("records direct server gateway loss separately from the client-to-server workload", () => {
    const xml = scene(
      [sw, gw, host("10.7.0.10", "10.7.0.1", true), host("10.7.0.20", "10.7.0.1")],
      [wire(0, p(1), 1, p(1), true), wire(0, p(2), 2, nic), wire(1, p(3), 3, nic)],
    );
    expect(runDesignFault(xml, config)).toMatchObject({
      state: "tested",
      removed: 1,
      metrics: [
        {
          kind: "gateway",
          target: "SW2",
          total: 1,
          down: 0,
          restored: 1,
          lost: ["SRV1"],
          path: ["SRV1", "SW1", "SW2"],
        },
        { kind: "internal", target: "SRV1", total: 1, down: 0, restored: 1, lost: ["PC1"] },
        {
          kind: "http",
          target: "SRV1",
          total: 1,
          down: 0,
          restored: 1,
          lost: ["PC1"],
          path: ["PC1", "SW2", "SW1", "SRV1"],
        },
      ],
    });
  });
  it("cannot claim a healthy or failed path if the project never had a working baseline", () => {
    const xml = scene([sw, gw, host("10.7.0.10", "10.7.0.99")], [wire(0, p(1), 1, p(1), true), wire(0, p(2), 2, nic)]);
    const result = runDesignFault(xml, { ...config, ids: ["SW1", "SW2", "PC1"] });
    expect(result).toMatchObject({ state: "unsupported", metrics: [], removed: 0, wait: 0 });
    expect(result.reason).toContain("基线");
  });
});
