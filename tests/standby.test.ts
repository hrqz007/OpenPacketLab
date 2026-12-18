// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { it, expect, describe } from "vitest";
import { Lab, fastStp, routerIf } from "./helpers";
import { CliSession } from "../src/engine/cli/session";
import { loadProject, serializeProject } from "../src/engine/project";
import { Router } from "../src/engine/devices/router";
function cmd(d: Router, ...commands: string[]) {
  const s = new CliSession(d);
  s.attach(() => {});
  s.open();
  for (const c of ["enable", ...commands]) s.input(c);
  s.detach();
  expect(s.buffer).not.toMatch(/%\s*(Invalid|Incomplete|Ambiguous)/i);
  return s.buffer;
}
function pair(preempt = true, version = 2, sameVIP = true) {
  const lab = new Lab(),
    sw = lab.sw("SW"),
    a = lab.router("A"),
    b = lab.router("B");
  fastStp(sw);
  const h = lab.pc("H", "10.1.0.33", "255.255.255.0", "10.1.0.254");
  lab.link(sw, "Fa0/1", h, "Fa0");
  for (const [j, d] of [a, b].entries()) {
    routerIf(d, "GigabitEthernet0/0", "10.1.0." + (j + 1));
    lab.link(sw, "Fa0/" + (2 + j), d, "Gi0/0");
    cmd(
      d,
      "conf t",
      "interface gi0/0",
      "standby version " + (j ? version : 2),
      "standby 7 ip 10.1.0." + (j && !sameVIP ? 253 : 254),
      "standby 7 priority " + (j ? 100 : 115),
      "standby 7 timers 1 4",
      ...(preempt ? ["standby 7 preempt"] : []),
    );
  }
  lab.run(16000);
  return { lab, sw, a, b, h };
}
describe("HSRP teaching subset", () => {
  it("elects over the wire, forwards through a virtual MAC, fails over and preempts", () => {
    const { lab, a, b, h } = pair();
    expect(a.standby.rows()[0]).toMatchObject({ role: "Active", priority: 115, version: 2, peers: 1 });
    expect(b.standby.rows()[0].role).toBe("Standby");
    expect(cmd(a, "show standby brief")).toContain("Active local");
    expect(lab.reach(h, "10.1.0.254")).toBe(true);
    expect(h.stack.arp.get("10.1.0.254")?.mac).toBe("00:00:0c:9f:f0:07");
    a.setPower(false);
    lab.run(1000);
    expect(b.standby.rows()[0].role).toBe("Standby");
    lab.run(6000);
    expect(b.standby.rows()[0].role).toBe("Active");
    expect(lab.reach(h, "10.1.0.254")).toBe(true);
    a.setPower(true);
    lab.run(12000);
    expect(a.standby.rows()[0].role).toBe("Active");
    expect(b.standby.rows()[0].role).toBe("Standby");
  });
  it("preserves a healthy incumbent with preemption disabled", () => {
    const { lab, a, b } = pair(false);
    a.setPower(false);
    lab.run(8000);
    a.setPower(true);
    lab.run(15000);
    expect(b.standby.rows()[0].role).toBe("Active");
    expect(a.standby.rows()[0].role).toBe("Standby");
  });
  it.each([
    [1, true],
    [2, false],
  ] as const)("does not fabricate an adjacency when version/VIP mismatches %s", (v, same) => {
    const { a, b } = pair(true, v, same);
    for (const d of [a, b]) {
      expect(d.standby.rows()[0].peers).toBe(0);
      expect(d.standby.rows()[0].mismatches).toBeGreaterThan(0);
    }
  });
  it("reacts to a tracked interface and persists groups, not live elections", () => {
    const { lab, a, b } = pair();
    cmd(a, "conf t", "interface gi0/0", "standby 7 track gi0/1 30");
    lab.run(6000);
    expect(a.standby.rows()[0].priority).toBe(85);
    expect(b.standby.rows()[0].role).toBe("Active");
    const { net } = loadProject(serializeProject(lab.net, { name: "fixture" }));
    const r = net.devices.get(a.id) as Router;
    expect(r.standby.rows()).toHaveLength(0);
    expect(cmd(r, "show running-config")).toContain("standby 7 priority 115");
    net.advance(60000);
    expect(r.standby.rows()[0].role).toBe("Standby");
  });
});
