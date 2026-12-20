// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { expect, it } from "vitest";
import { radiusStudy } from "../scripts/teaching/radius";
import { Host } from "../src/engine/devices/host";
import { Router } from "../src/engine/devices/router";
import { ImportBoundary } from "../src/engine/devices/boundary";
import { autoCable, Network, type Port } from "../src/engine/network";

const client = [
  "aaa new-model",
  "aaa authentication login LAB-AUTH group radius local",
  "aaa authorization network LAB-AUTH local",
  "crypto map STAGE client authentication list LAB-AUTH",
  "interface GigabitEthernet0/0",
  "ip address 10.5.0.1 255.255.255.0",
  "crypto map STAGE",
  "!",
  "radius-server host 10.2.2.8 auth-port 1645",
].join("\n");
const server = "<ACS_SERVER><ENABLED>1</ENABLED><RADIUS_SETTINGS><AUTH_PORT>1645</AUTH_PORT></RADIUS_SETTINGS>" +
  "<USERS><USER/></USERS><ACS_CLIENTS><CLIENT><HOST_IP>10.5.0.1</HOST_IP><SERVER_TYPE>RADIUS</SERVER_TYPE>" +
  "</CLIENT></ACS_CLIENTS></ACS_SERVER>";
const fw = [
  "interface Ethernet0/0", "switchport access vlan 3",
  "interface Ethernet0/1", "switchport access vlan 2",
  "interface Vlan3", "nameif untrusted", "security-level 0", "ip address 10.5.0.2 255.255.255.0",
  "interface Vlan2", "nameif lan", "security-level 100", "ip address 10.2.2.1 255.255.255.0",
  "access-list R extended permit udp host 10.5.0.1 host 10.2.2.8 eq 1645",
  "access-list S extended permit udp 10.2.2.0 255.255.255.0 10.5.0.0 255.255.255.0",
  "access-group R in interface untrusted", "access-group S in interface lan",
].join("\n");

function experiment(cfg = client, acs = server, firewall = fw) {
  const net = new Network();
  const router = new Router("pt0", "router");
  const host = new Host("pt1", "server", "host");
  const asa = new ImportBoundary("pt2", "fw", "firewall", "ASA");
  asa.setPorts(["Ethernet0/1", "Ethernet0/0"]);
  for (const d of [router, host, asa]) net.add(d);
  const mask = "255.255.255.0";
  host.ipConfig = { mode: "static", ip: "10.2.2.8", mask, gateway: "10.2.2.1", dns: "" };
  Object.assign(router.ifCfg("GigabitEthernet0/0"), { ip: "10.5.0.1", mask, shutdown: false });
  router.cfg.routes.push({ network: "10.2.2.0", mask, nextHop: "10.5.0.2", ad: 1 });
  const wire = (a: Port, b: Port) => net.connect(a,b,autoCable(a,b)!);
  wire(router.port("GigabitEthernet0/0")!, asa.port("Ethernet0/0")!);
  wire(host.nic, asa.port("Ethernet0/1")!);
  router.applyConfig();
  host.applyConfig();
  net.advance(45000);
  const withCfg = (lines: string) =>
    "<RUNNINGCONFIG>" + lines.split("\n").map(l=>"<LINE>"+l+"</LINE>").join("") + "</RUNNINGCONFIG>";
  const device = (type: string, body: string) => "<DEVICE><ENGINE><TYPE>" + type + "</TYPE>" + body + "</ENGINE></DEVICE>";
  const xml = "<PACKETTRACER5><NETWORK><DEVICES>" +
    device("Router", withCfg(cfg)) + device("Server", acs) + device("ASA", withCfg(firewall)) +
    "</DEVICES></NETWORK></PACKETTRACER5>";
  const events: string[] = [];
  net.on(e => {
    if (e.type !== "delivered" || e.tx.status !== "delivered") return;
    const f = e.tx.frame.payload;
    if (f.kind === "ipv4" && f.payload.kind === "udp" && f.payload.data.kind === "raw")
      events.push(e.tx.to + ":" + f.payload.data.text);
  });
  const rows = radiusStudy(xml,net);
  expect(router.stack.udp.has(50160)).toBe(false);
  expect(host.stack.udp.has(1645)).toBe(false);
  return { rows, events, router, net, host };
}

it("carries independent accept, reject and no-response controls over the saved ASA policies",()=>{
  const {rows, events, net, router, host} = experiment();
  expect(rows).toEqual([{
    device:"pt0",list:1,server:"pt1",boundary:"pt2", entry:"vpn",path:"roundtrip",service:"ready",
    users:true, local:false, fallback:true,accept:"permit",reject:"deny",timeout:"empty",
  }]);
  expect(events).toEqual(expect.arrayContaining(["pt1:AAA-test-0-accept","pt0:AAA-test-0-accept-reply",
    "pt1:AAA-test-0-reject","pt0:AAA-test-0-reject-reply","pt1:AAA-test-0-silence"]));
  expect(events).not.toContain("pt0:AAA-test-0-silence-reply");
  expect(JSON.stringify(rows)).not.toMatch(/10\.|STAGE|LAB-AUTH|1645/);
  // After the test, neither replayed test markers nor unrelated UDP cross the restricted ASA.
  let unrelated = 0;
  host.stack.udp.set(1645,()=>unrelated++);
  for (const text of ["unrelated","AAA-test-0-accept"]) router.stack.sendUdp("10.2.2.8",50160,1645,{kind:"raw",text});
  net.advance(800);
  expect(unrelated).toBe(0);
});

it("only selects local after an unanswered request, never after Access-Reject",()=>{
  const { rows } = experiment("username SELDOM\n"+client+"\nline vty 0 4\nlogin authentication LAB-AUTH");
  expect(rows[0]).toMatchObject({local:true,entry:"both",accept:"permit",reject:"deny",timeout:"local"});
  expect(JSON.stringify(rows)).not.toContain("SELDOM");
  expect(experiment(client.replace("group radius local","group radius")).rows[0])
    .toMatchObject({fallback:false,timeout:"deny"});
});

it.each([
  ["<ENABLED>1","<ENABLED>0","off"],
  ["<AUTH_PORT>1645","<AUTH_PORT>1812","port"],
  ["<HOST_IP>10.5.0.1","<HOST_IP>10.5.0.9","client"],
  ["<SERVER_TYPE>RADIUS","<SERVER_TYPE>TACACS","client"],
])("does not synthesize a response when server state changes at %s",(a,b,state)=>{
  const { rows, events } = experiment(client,server.replace(a,b));
  expect(rows[0]).toMatchObject({service:state,path:"oneway",accept:"untested",reject:"untested"});
  expect(events.some(e=>e.endsWith("-reply"))).toBe(false);
});

it("never injects a positive decision when server has no user declaration",()=>{
  const { rows, events } = experiment(client,server.replace("<USER/>",""));
  expect(rows[0]).toMatchObject({users:false,accept:"untested",reject:"deny",path:"roundtrip"});
  expect(events.some(e=>e.includes("accept"))).toBe(false);
});

it.each([
  ["R extended permit udp","R extended deny udp","unreached"],
  ["eq 1645","eq bootps","unreached"],
  ["eq 1645","eq 1812","unreached"],
  ["S extended permit udp","S extended deny udp","oneway"],
  ["access-group S","access-group Unknown","limited"],
  ["nameif lan","nameif lan\nshutdown","limited"],
])("honors both ASA directions and skips incomplete policies (%s → %s)",(a,b,path)=>{
  const { rows,events } = experiment(client,server,fw.replace(a,b));
  expect(rows[0]).toMatchObject({path,accept:"untested",reject:"untested",boundary:"pt2"});
  expect(events.some(e=>e.startsWith("pt0:"))).toBe(false);
});

it("requires a referenced login list, unambiguous server and supported method order",()=>{
  for (const cfg of [client.replace("crypto map STAGE\n","crypto map UNUSED\n"),
    client.replace("aaa new-model","no aaa new-model"),
    client + "\nradius-server host 10.2.2.9 auth-port 1645",
    client.replace("group radius local","local group radius"),
    client + "\nip radius source-interface Loopback9"]) {
    const {rows,events}=experiment(cfg);
    expect(rows[0]).toMatchObject({path:"unknown", timeout:"untested"});
    expect(events).toEqual([]);
  }
  expect(experiment("username SELDOM").rows).toEqual([]);
});

it("preserves list ordinals, handles default VTY bindings and reports output caps",()=>{
  const {rows}=experiment("aaa authentication login AUX local\n"+client
    .replace(/LAB-AUTH/g,"default").replace("crypto map STAGE\n","!\n")+"\nline vty 0 4");
  expect(rows[0]).toMatchObject({entry:"line",list:2,path:"roundtrip"});
  const many=experiment(Array.from({length:13},(_,i)=>"aaa authentication login name"+i+" group radius").join("\n"));
  expect(many.rows).toHaveLength(12);
  expect(many.rows[11].overflow).toBe(true);
});
