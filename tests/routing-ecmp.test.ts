// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { Lab, routerIf } from "./helpers";
import { type Router } from "../src/engine/devices/router";
import { defaultOspf, defaultRip } from "../src/engine/devices/routing";
import { runningConfig, showIpProtocols, showIpRoute } from "../src/engine/cli/show";
import { CliSession } from "../src/engine/cli/session";

const target = "10.254.0.0";
const uplink = "GigabitEthernet0/";
const routes = (r: Router, network = target) => r.stack.routingTable().filter((p) => p.network === network);

function configure(routers: Router[], protocol: "ospf" | "rip") {
  for (const [i, r] of routers.entries()) {
    if (protocol === "ospf") {
      r.cfg.routing.ospf = {
        ...defaultOspf(10),
        routerId: "10.250.0." + (i + 1),
        networks: [{ network: "10.0.0.0", wildcard: "0.255.255.255", area: 0 }],
      };
    } else {
      r.cfg.routing.rip = { ...defaultRip(), version: 2, networks: ["10.0.0.0"], autoSummary: false };
    }
    r.applyConfig();
  }
}

function connect(lab: Lab, a: Router, left: number, b: Router, right: number, n: number) {
  const link = lab.link(a, "Gi0/" + left, b, "Gi0/" + right);
  routerIf(a, uplink + left, "10.0." + n + ".1");
  routerIf(b, uplink + right, "10.0." + n + ".2");
  return link;
}

function parallel(protocol: "ospf" | "rip") {
  const lab = new Lab();
  const a = lab.router("A"), b = lab.router("B");
  const one = connect(lab, a, 0, b, 0, 1);
  const two = connect(lab, a, 1, b, 1, 2);
  routerIf(b, "Loopback0", "10.254.0.1");
  configure([a, b], protocol);
  lab.run(30000);
  return { lab, a, b, one, two };
}

describe("equal-cost routing in a virtual teaching topology", () => {
  it.each(["ospf", "rip"] as const)("%s retains distinct first hops to the same peer, removes just one failed path", (protocol) => {
    const { lab, a, one, two } = parallel(protocol);
    expect(routes(a).map((p) => p.nextHop)).toEqual(["10.0.1.2", "10.0.2.2"]);
    const next = (addr: string) => a.stack.lookup(addr)?.nextHop;
    expect(next("10.254.0.1")).toBe(next("10.254.0.1"));
    expect(next("10.254.0.1")).not.toBe(next("10.254.0.2"));
    lab.net.disconnect(one.id);
    expect(next("10.254.0.2")).toBe("10.0.2.2");
    lab.run(2000);
    expect(routes(a).map((p) => p.nextHop)).toEqual(["10.0.2.2"]);
    lab.net.disconnect(two.id);
    lab.run(2000);
    expect(routes(a)).toHaveLength(0);
  });

  it.each(["ospf", "rip"] as const)("%s persists the installation limit and restores equal paths after removing it", (protocol) => {
    const { lab, a } = parallel(protocol);
    const s = new CliSession(a);
    s.attach(() => {});
    s.open();
    const run = (...lines: string[]) => lines.forEach((line) => s.input(line));
    run("enable", "conf t", protocol === "ospf" ? "router ospf 10" : "router rip", "maximum-paths 1");
    lab.run(2000);
    expect(routes(a)).toHaveLength(1);
    expect(runningConfig(a)).toContain(" maximum-paths 1");
    expect(showIpProtocols(a)).toContain("Maximum path: 1");
    if (protocol === "ospf")
      expect(a.routing.ospfCandidates.filter((r) => r.network === target)).toHaveLength(2);
    run("no maximum-paths", "end");
    lab.run(2000);
    expect(runningConfig(a)).not.toContain(" maximum-paths");
    expect(routes(a)).toHaveLength(2);
  });

  it("keeps all candidates across a tagged trunk, limits the RIB and drops passive adjacencies", () => {
    const lab = new Lab();
    const a = lab.router("A"), b = lab.router("B");
    lab.link(a, "Gi0/0", b, "Gi0/0");
    for (const [index, r] of [a, b].entries()) {
      r.ifCfg(uplink + 0).shutdown = false;
      for (let tag = 101; tag < 109; tag++) {
        const sub = r.ifCfg(uplink + "0." + tag);
        sub.dot1q = tag;
        sub.ip = "10.2." + tag + "." + (index + 1);
        sub.mask = "255.255.255.0";
      }
      r.applyConfig();
    }
    routerIf(b, "Loopback0", "10.254.0.1");
    configure([a, b], "ospf");
    lab.run(30000);
    expect(a.routing.ospfCandidates.filter((r) => r.network === target)).toHaveLength(8);
    expect(routes(a)).toHaveLength(6);
    a.cfg.routing.ospf!.passive.push(uplink + "0.101");
    a.applyConfig();
    lab.run(200);
    expect(a.routing.ospfCandidates.filter((r) => r.network === target)).toHaveLength(7);
    expect(routes(a)).toHaveLength(6);
    expect(routes(a).some((p) => p.iface === uplink + "0.101")).toBe(false);
    expect(routes(a, "10.2.101.0")[0].code).toBe("C");
  });

  it("propagates a shortest-path DAG through a diamond and a common tail without duplicate first hops", () => {
    const lab = new Lab();
    const [a, b, c, d, e] = ["A", "B", "C", "D", "E"].map((name) => lab.router(name));
    connect(lab, a, 0, b, 0, 1);
    connect(lab, a, 1, c, 0, 2);
    connect(lab, b, 1, d, 0, 3);
    connect(lab, c, 1, d, 1, 4);
    connect(lab, d, 2, e, 0, 5);
    routerIf(e, "Loopback0", "10.254.0.1");
    configure([a, b, c, d, e], "ospf");
    expect(lab.net.runUntil(60000, 25000)).toBeLessThan(25000);
    expect(routes(a).map((p) => p.nextHop)).toEqual(["10.0.1.2", "10.0.2.2"]);
    const seq = a.routing.lsdb.get(a.routing.routerId())!.seq;
    lab.run(60000);
    expect(a.routing.lsdb.get(a.routing.routerId())!.seq).toBe(seq);
    expect(routes(a)).toHaveLength(2);
    a.ifCfg(uplink + 1).ospfCost = 50;
    a.applyConfig();
    lab.run(2000);
    expect(routes(a).map((p) => p.nextHop)).toEqual(["10.0.1.2"]);
  });

  it("originate distributes a reachable OSPF E2 default only while there is an installed upstream route", () => {
    const { lab, a, b } = parallel("ospf");
    b.cfg.routing.ospf!.defaultOriginate = true;
    b.cfg.routes.push({ network: "0.0.0.0", mask: "0.0.0.0", nextHop: "192.0.2.2", ad: 1 });
    b.applyConfig();
    lab.run(2000);
    expect(routes(a, "0.0.0.0")).toHaveLength(0);
    const outside = lab.router("Outside");
    const link = lab.link(b, "Gi0/2", outside, "Gi0/0");
    routerIf(b, uplink + 2, "192.0.2.1");
    routerIf(outside, uplink + 0, "192.0.2.2");
    lab.run(2000);
    expect(routes(a, "0.0.0.0")).toHaveLength(2);
    for (const entry of routes(a, "0.0.0.0"))
      expect(entry).toMatchObject({ code: "O", candidateDefault: true, subtype: "E2", ad: 110, metric: 1 });
    const first = showIpRoute(a, "ospf");
    expect(first).toContain("O*E2");
    expect(first).toBe(showIpRoute(a, "ospf"));
    lab.net.disconnect(link.id);
    lab.run(2000);
    expect(routes(a, "0.0.0.0")).toHaveLength(0);
  });

  it("withdraws a RIP prefix on both paths before the route expiry timer", () => {
    const { lab, a, b } = parallel("rip");
    b.ifCfg("Loopback0").shutdown = true;
    b.applyConfig();
    lab.run(5000);
    expect(routes(a)).toHaveLength(0);
  });
});
