// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
import { describe, expect, it } from "vitest";
import { CliSession } from "../src/engine/cli/session";
import { runningConfig, showIpIntBrief } from "../src/engine/cli/show";
import { Router } from "../src/engine/devices/router";
import type { Host } from "../src/engine/devices/host";
import type { Switch } from "../src/engine/devices/switch";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";
import { Lab, routerIf } from "./helpers";

const slot = Array.from({length:16}, (_,i)=> "FastEthernet1/" + i);
function fixture(commands: string[], hardware = true) {
  const module = hardware ? "<MODULE><MODEL>NM-ESW-161</MODEL></MODULE>" : "";
  const xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE><TYPE>Router</TYPE>" +
    module + "<RUNNINGCONFIG>" + commands.map(c => "<LINE>" + c + "</LINE>").join("") +
    "</RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
  const {project,report}=convertPacketTracerXml(xml);
  return {report,r:loadProject(project).net.devices.get("pt0") as Router};
}
function run(dev: Router | Switch, ...commands: string[]) {
  const session = new CliSession(dev);
  session.attach(()=>{});
  session.open();
  for(const c of ["enable","configure terminal",...commands,"end"]) session.input(c);
  session.detach();
  return session.buffer;
}
function configure(dev: Router | Switch, ...commands: string[]) {
  expect(run(dev, ...commands)).not.toMatch(/%\s*(Invalid|Unknown|Incomplete|Ambiguous)/i);
}
describe("router with an EtherSwitch bank",()=>{
  it("imports all 16 disconnected ports without overwriting a routed port",()=>{
    const {report,r}=fixture(["no ipv6 cef","spanning-tree mode pvst","interface FastEthernet0/0",
      "ip address 10.0.2.1 255.255.255.0","no shutdown","!",
      ...slot.flatMap(n=>["interface "+n,"switchport mode access","shutdown","!"]),
      "interface Vlan1","no ip address","shutdown","end"]);
    expect(report.unsupportedCommands).toEqual([]);
    expect(report.dormant).toEqual({cefOff:1,pvstIdle:0});
    expect(r.fabric?.ports).toHaveLength(16);
    for (const n of slot) {
      expect(r.port(n)?.adminUp).toBe(false);
      expect(r.fabric?.portCfg(n).mode).toBe("access");
      expect(r.stack.ifByName(n)).toBeUndefined();
    }
    expect(r.stack.ifByName("Vlan1")?.isUp()).toBe(false);
    const routed=Object.values(r.cfg.interfaces).find(c=>c.ip==="10.0.2.1");
    expect(routed?.shutdown).toBe(false);
    expect(showIpIntBrief(r)).toMatch(/Vlan1.*administratively down/);
    expect(runningConfig(r).match(/switchport mode access/g)).toHaveLength(16);
  });
  it("does not turn an invalid bank index into a spare routed port",()=>{
    const {report,r}=fixture(["interface FastEthernet1/0","switchport mode access","!","interface FastEthernet1/16","shutdown","!"]);
    expect(report.unsupportedCommands.map(c=>c.command)).toEqual(["interface FastEthernet1/16","shutdown"]);
    expect(r.port("FastEthernet1/16")).toBeUndefined();
  });
  it("separates inactive router defaults, rejects positive unsupported commands and a fictitious switchport",()=>{
    const {r,report}=fixture(["no ipv6 cef","spanning-tree mode pvst","interface Vlan1","no ip address","shutdown","!","ipv6 cef"],false);
    expect(report.dormant).toEqual({cefOff:1,pvstIdle:1});
    expect(report.unsupportedCommands.map(x=>x.command)).toEqual(["ipv6 cef"]);
    expect(r.fabric).toBeUndefined();
    expect(runningConfig(r)).toContain("no ipv6 cef");
    expect(run(r,"interface GigabitEthernet0/0","switchport mode access")).toMatch(/%\s*Invalid/i);
    expect(run(r,"interface Vlan4095")).toMatch(/%\s*Invalid/i);
  });
  it("switches within one access VLAN only, routes through the SVI and responds to shutdown",()=>{
    const l=new Lab(), r=l.router("R");
    expect(r.installModule(slot)).toBe(true);
    const a=l.pc("A","10.10.0.2",undefined,"10.10.0.1"), b=l.pc("B","10.10.0.3");
    const c=l.pc("C","10.10.0.4"), outside=l.pc("Remote","10.40.0.2",undefined,"10.40.0.1");
    routerIf(r,"GigabitEthernet0/0","10.40.0.1");
    configure(r,"interface FastEthernet1/0","switchport mode access","switchport access vlan 10",
      "interface FastEthernet1/1","switchport mode access","switchport access vlan 10",
      "interface FastEthernet1/15","switchport mode access","switchport access vlan 30",
      "interface Vlan10","ip address 10.10.0.1 255.255.255.0","no shutdown");
    for(const [h,i] of [[a,0],[b,1],[c,15]] as const) l.link(h,h.nic.name,r,slot[i]);
    l.link(outside,outside.nic.name,r,"GigabitEthernet0/0");
    l.run(45000);
    expect(l.reach(a,"10.10.0.3")).toBe(true);
    expect(l.reach(a,"10.10.0.4")).toBe(false);
    expect(l.reach(a,"10.10.0.1")).toBe(true);
    expect(l.reach(a,"10.40.0.2")).toBe(true);
    configure(r,"interface FastEthernet1/1","shutdown");
    expect(l.reach(a,"10.10.0.3")).toBe(false);
    configure(r,"interface FastEthernet1/1","no shutdown");
    l.run(45000);
    expect(l.reach(a,"10.10.0.3")).toBe(true);
    const copy=new Lab();
    copy.net=loadProject(serializeProject(l.net,{name:"roundtrip"})).net;
    copy.run(45000);
    expect(copy.net.links.size).toBe(4);
    expect(copy.reach(copy.net.devices.get(a.id) as Host,"10.40.0.2")).toBe(true);
    expect(copy.reach(copy.net.devices.get(a.id) as Host,"10.10.0.4")).toBe(false);
  });
  it("carries tagged traffic only on allowed trunks, with one STP path for parallel links",()=>{
    const l=new Lab(), r=l.router("R"), sw=l.sw("S");
    r.installModule(slot);
    const a=l.pc("A","10.5.0.2");
    configure(r,"spanning-tree mode pvst","vlan 5","exit","interface Vlan5",
      "ip address 10.5.0.1 255.255.255.0","no shutdown",
      "interface range FastEthernet1/0-1","switchport mode trunk","switchport trunk allowed vlan 5");
    configure(sw,"interface FastEthernet0/1","switchport access vlan 5",
      "interface range FastEthernet0/2-3","switchport mode trunk","switchport trunk allowed vlan 5");
    l.link(a,a.nic.name,sw,"FastEthernet0/1");
    for (const i of [0,1]) l.link(sw,"FastEthernet0/"+(i+2),r,slot[i]);
    l.run(70000);
    expect(l.net.stormWarning).toBeFalsy();
    const paths=[0,1].filter(i=>r.port(slot[i])?.stpState==="forwarding" && sw.port("FastEthernet0/"+(i+2))?.stpState==="forwarding");
    expect(paths.length).toBe(1);
    expect(l.reach(a,"10.5.0.1")).toBe(true);
    configure(r,"interface range FastEthernet1/0-1","switchport trunk allowed vlan 6");
    l.run(45000);
    expect(l.reach(a,"10.5.0.1")).toBe(false);
    expect(run(r,"interface GigabitEthernet0/0","switchport mode trunk")).toMatch(/%\s*Invalid/);
    expect(run(r,"interface FastEthernet1/1","ip address 10.77.0.3 255.255.255.0")).toMatch(/%\s*Invalid/);
  });
});
