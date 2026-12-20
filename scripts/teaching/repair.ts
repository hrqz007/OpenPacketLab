// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
// Replay structured fixes in two fresh, identically seeded labs. Addresses,
// terminal output and the actual project remain inside the disposable worker.
import { broadcastOf, intToIp, ipToInt, isValidIp, isValidMask, networkOf, sameSubnet } from "../../src/engine/addr";
import { CliSession } from "../../src/engine/cli/session";
import { Host } from "../../src/engine/devices/host";
import { Router } from "../../src/engine/devices/router";
import { Switch } from "../../src/engine/devices/switch";
import type { Device, Network, Port } from "../../src/engine/network";
import { loadProject } from "../../src/engine/project";
import { installAsaDhcp } from "../../src/interop/asaDhcp";
import { convertPacketTracerXml, type ImportReport } from "../../src/interop/packettracer";
import { child, kids, parseXml } from "../../src/interop/xml";
import { extraMetrics, extraSample, type ExtraProbe } from "./repairExtensions";

type Pair = { a: string; pa: string; b: string; pb: string; ipA: string; ipB: string };
type Mutual = { kind: "mutual"; router: string; branch: string };
type Backup = { kind: "backup"; device: string; port: string; peer: string; remote: string; gateway: string; vlan: number; sources: string[] };
type Endpoint = { kind: "host"; device: string; ip: string; mask: string; gateway: string };
type Block = { device: string; commands: string[] };
type Probe = Mutual | { kind: "network"; pairs: Pair[] } | Backup | Endpoint | ExtraProbe;
export type RepairTrial = { ids: string[]; blocks: Block[]; probe: Probe };
type Metric = { label: string; total: number; lower?: boolean };
type Result = { passed: boolean; reason: string; metrics: (Metric & { before: number; after: number })[]; mapped: number; lines: number };
type Source = Host | Router | Switch;
type Echo = { reply: boolean; links: string[]; hops: string[]; drops: {device: string; reason: string}[]; nat: boolean };
type Stats = Pick<Result,"mapped"|"lines">;
export type RepairLab = {
  net: Network; devices: Map<string, Device>; trial: RepairTrial; changed: boolean;
  advance: (ms: number) => void; port: (name: string, iface: string) => Port;
  echo: (source: Source, dst: string, ttl?: number) => Echo;
};
const budget = new Error("budget");
const incomplete = new Error("incomplete");
const cliFailed = new Error("cli");
const wrongPort = new Error("port");
const regressed = new Error("regression");
function requireTrue(ok: unknown, error = incomplete): asserts ok {
  if (!ok) throw error;
}
function ip(s: string) {
  return isValidIp(s) && intToIp(ipToInt(s)) === s && !/^(?:0|127|2(?:2[4-9]|[34]\d|5[0-5]))\./.test(s);
}
function usable(a: string, mask: string) {
  return ip(a) && isValidMask(mask) && mask !== "0.0.0.0" && a !== networkOf(a, mask) && a !== broadcastOf(a, mask);
}
// A client across a public NAT boundary cannot initiate a session to a
// private host. Prefer a routed client from the same address scope.
function privateIp(a: string) {
  return /^(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\./.test(a);
}
function ios(d?: Device): d is Router | Switch {
  return d instanceof Router || d instanceof Switch;
}
function host(lab: RepairLab, name: string) {
  const d = lab.devices.get(name);
  requireTrue(d instanceof Host && d.powered && d.nic.isUp);
  return d;
}
function router(lab: RepairLab, name: string) {
  const d = lab.devices.get(name);
  requireTrue(ios(d) && d.stack.forwarding && d.powered);
  return d;
}
function endpoints(net: Network) {
  return [...net.devices.values()].filter((d): d is Host => d instanceof Host && d.powered && d.nic.isUp &&
    !d.ipConflict && usable(d.active.ip, d.active.mask) && (d.ipConfig.mode !== "dhcp" || d.dhcp.state === "bound"));
}
function physical(d: Device | undefined, name: string, report: ImportReport): Port {
  requireTrue(ios(d) && /^(?:(?:Fast|Gigabit|TenGigabit)?Ethernet|Serial)\d{1,4}(?:\/\d{1,4}){0,2}$/.test(name), wrongPort);
  const names = report.physicalPorts?.[d.id] ?? {};
  const candidates = d.ports.filter(p => names[p.name] === name);
  const native = d.port(name);
  requireTrue(candidates.length === 1 && (!native || native === candidates[0]) &&
    (native || d.importedPorts.get(name) === candidates[0].name), wrongPort);
  return candidates[0];
}

function allowed(command: string, kind: Probe["kind"]) {
  if (command === "exit") return true;
  if (kind === "mutual") return /^(?:ip route [\d.]+ [\d.]+|no ip route 0\.0\.0\.0 0\.0\.0\.0) [\d.]+$/.test(command);
  if (command.startsWith("interface ")) return true; // Strict source port resolution below.
  if (kind === "network") return /^(?:no (?:shutdown|switchport|ip address)|ip address [\d.]+ 255\.255\.255\.252)$/.test(command);
  if (kind === "backup") return /^(?:vlan \d{1,4}|switchport (?:mode trunk|trunk (?:encapsulation dot1q|allowed vlan (?:add |1,)\d{1,4})))$/.test(command);
  return /^(?:no shutdown|switchport (?:mode trunk|trunk (?:encapsulation dot1q|(?:allowed vlan add|native vlan) \d{1,4}))|channel-group \d{1,3} mode (?:active|passive|desirable|auto|on)|ip dhcp snooping vlan \d{1,4}|(?:no )?ip helper-address [\d.]+|access-list \d{1,2} permit [\d.]+ [\d.]+|ip nat (?:inside|outside)|ip nat inside source list \d{1,2} interface \S+ overload)$/.test(command);
}
function apply(lab: RepairLab, block: Block, stats: Stats) {
  const { device, commands } = block;
  const d = lab.devices.get(device);
  const probe = lab.trial.probe;
  requireTrue(ios(d) && d.powered && Array.isArray(commands) && commands.length >= 4 && stats.lines + commands.length <= 96 &&
    commands[0] === "enable" && commands[1] === "configure terminal" && commands.at(-1) === "end", cliFailed);
  const s = new CliSession(d);
  if (probe.kind === "mutual") {
    const branch = router(lab,probe.branch);
    const next = d.stack.routingTable().filter(r=>r.code === "S" && r.prefix===0);
    requireTrue(device === probe.router && next.length===1 && next[0].nextHop &&
      branch.stack.isLocalIp(next[0].nextHop) && commands.at(-2)==="no ip route 0.0.0.0 0.0.0.0 "+next[0].nextHop &&
      commands.slice(2,-2).every(line=>line.startsWith("ip route ")),cliFailed);
  }
  if (probe.kind === "backup") requireTrue(d instanceof Switch);
  let expected: string | undefined;
  try {
    s.open();
    for (const [i, line] of commands.entries()) {
      requireTrue(!s.pending && !s.hidden && !s.busy && !s.closed && typeof line === "string" &&
        line.length <= 152 && !/[^a-z0-9,./ -]/i.test(line), cliFailed);
      if (i >= 2 && i < commands.length - 1) requireTrue(allowed(line, probe.kind), cliFailed);
      const ref = /(?:^| )interface (\S+)(?: overload)?$/.exec(line);
      if (probe.kind === "network") {
        if (ref) {
          const p=probe.pairs.find(pair=>(pair.a===device && ref[1]===pair.pa)||(pair.b===device && ref[1]===pair.pb));
          requireTrue(p,wrongPort);
          expected = p.a===device ? p.ipA : p.ipB;
        }
        if(line.startsWith("ip address ")) requireTrue(line==="ip address "+expected+" 255.255.255.252",cliFailed);
      }
      if (probe.kind === "backup") {
        if (ref) requireTrue(!(device===probe.device && ref[1]===probe.port) &&
          !(device===probe.peer && ref[1]===probe.remote) && !ref[1].startsWith("Vlan"),wrongPort);
        if (/^(vlan |switchport trunk allowed )/.test(line)) requireTrue(Number(/\d+$/.exec(line)?.[0])===probe.vlan,cliFailed);
      }
      if (ref && !/^Vlan\d{1,4}$/.test(ref[1])) {
        const target = lab.port(device, ref[1]);
        if (target.name !== ref[1]) stats.mapped++;
      } else requireTrue(!line.startsWith("interface ") || !!ref, cliFailed);
      // The original label, not a rewritten transcript, must be accepted.
      s.buffer = "";
      s.input(line);
      requireTrue(!s.closed && !s.busy && !s.pending && !s.hidden && !/^\s*%(?!SYS-5-CONFIG_I)/m.test(s.buffer) &&
        !/invalid input|incomplete command|unknown command|ambiguous command|bad mask/i.test(s.buffer), cliFailed);
      if (i === 0 || i === commands.length - 1) requireTrue(s.mode === "priv", cliFailed);
      if (i === 1) requireTrue(s.mode === "config", cliFailed);
      stats.lines++;
    }
  } finally {
    s.detach();
  }
}


function echoProbe(net: Network, advance: RepairLab["advance"]): RepairLab["echo"] {
  let seq = 0;
  return (src, dst, ttl = 20) => {
    requireTrue(ip(dst) && ttl >= 1 && ttl <= 64);
    const e: Echo = {reply:false,links:[],hops:[],drops:[],nat:false};
    const ident = src.stack.newEchoIdent();
    let id: number | undefined;
    const off = net.on(evt => {
      if (evt.type === "drop") {
        const p = evt.drop.frame.payload;
        if (p.kind === "ipv4" && p.id === id && p.dst === dst)
          e.drops.push({device:evt.drop.device, reason:evt.drop.reason});
      }
      if (evt.type !== "tx" && evt.type !== "delivered") return;
      const p = evt.tx.frame.payload;
      if (p.kind !== "ipv4" || p.dst !== dst || p.payload.kind !== "icmp" || p.payload.type !== "echo-request" || p.payload.seq !== seq) return;
      if (evt.type === "tx" && evt.tx.from === src.id && p.payload.ident === ident) id = p.id;
      if (evt.type !== "delivered" || evt.tx.status !== "delivered" || p.id !== id) return;
      e.links.push(evt.tx.linkId);
      e.hops.push(evt.tx.from);
      const d = net.devices.get(evt.tx.from);
      if (src instanceof Host && d instanceof Router && p.src !== src.active.ip) {
        const translated = p.payload.ident;
        if (d.natTable.some(t => t.insideLocal === src.active.ip && t.insideGlobal === p.src &&
          (t.proto === "any" || (t.proto === "icmp" && t.insideLocalPort === ident && t.insideGlobalPort === translated)))) e.nat = true;
      }
    });
    try {
      src.stack.sendEcho(dst,{ident,seq:++seq,timeout:1400,ttl},r=>{e.reply = r.kind === "reply" && r.from === dst;});
      advance(1450);
    } finally {
      off();
    }
    return e;
  };
}

function batch(l: RepairLab, from: Source, to: string, ttl = 20) {
  for (let i = 0; i < 3; i++) l.echo(from, to, ttl); // Let ARP settle along multi-hop paths.
  return Array.from({length:4}, () => l.echo(from,to,ttl));
}
function count(l: RepairLab, from: Source, to: string) {
  return batch(l, from, to).filter(r => r.reply).length;
}

function direct(l: RepairLab, x: Pair) {
  const a = router(l, x.a), b = router(l, x.b);
  const left = l.port(x.a, x.pa), right = l.port(x.b, x.pb);
  const mask = "255.255.255.252";
  requireTrue(a !== b && left.peer === right && left.link && right.peer === left, wrongPort);
  requireTrue(x.ipA !== x.ipB && usable(x.ipA,mask) && usable(x.ipB,mask) && sameSubnet(x.ipA,x.ipB,mask));
  const f = a.stack.ifByName(left.name), g = b.stack.ifByName(right.name);
  if (l.changed) {
    requireTrue(f?.ip === x.ipA && f.mask === mask && g?.ip === x.ipB && g.mask === mask &&
      f.isUp() && g.isUp() && ![...l.devices.values()].some(d =>
        (ios(d) || d instanceof Host) && ((d !== a && d.stack.isLocalIp(x.ipA)) || (d !== b && d.stack.isLocalIp(x.ipB)))));
  }
  // A routed detour (or reply from another interface) cannot satisfy the direct-link test.
  const replies = (src: Source, to: string | undefined) => to && ip(to)
    ? batch(l,src,to,1).filter(r=>r.reply && r.links.length === 1 && r.links[0] === left.link!.id).length : 0;
  const successes = replies(a,g?.ip) + replies(b,f?.ip);
  if (!l.changed) requireTrue(successes < 8);
  return successes;
}

function loop(l: RepairLab, p: Mutual) {
  const a = router(l, p.router), b = router(l, p.branch);
  const hop = a.ports.find(q=>q.peer?.device === b && q.isUp);
  requireTrue(hop && hop.peer);
  const aIP = a.stack.ifByName(hop.name)?.ip, bIP = b.stack.ifByName(hop.peer.name)?.ip;
  requireTrue(aIP && bIP);
  const branchIfs = b.stack.activeIfs().filter(f=>f.ip !== bIP);
  const targets = branchIfs.map(f => endpoints(l.net).find(h=>h.active.gateway === f.ip && sameSubnet(h.active.ip,f.ip!,f.mask!)));
  requireTrue(targets.length && targets.length <= 8 && targets.every(h=>!!h));
  const dst = ["203.0.113.77", "192.0.2.123", "198.51.100.199"].find(x=>
    [a,b].every(d => !d.stack.routingTable().some(r=>r.prefix && networkOf(x,r.mask)===r.network)));
  requireTrue(dst && b.stack.lookup(dst)?.nextHop === aIP);
  const old = a.stack.lookup(dst);
  if (!l.changed) requireTrue(old?.nextHop === bIP && old.route.prefix === 0);
  else requireTrue(old?.nextHop !== bIP);
  const src = a.ports.map(o=>o.peer?.device).find((d):d is Router|Switch => ios(d) && d !== b &&
    !!a.stack.activeIfs().find(f=>f.ip === d.stack.lookup(dst)?.nextHop)) ?? a;
  const set = batch(l, src, dst, 12);
  const loops = set.filter(r=>r.hops.filter(h=>h===a.id).length >= 2 && r.hops.filter(h=>h===b.id).length >= 2 &&
    r.drops.some(d=>d.reason.includes("TTL expired"))).length;
  // A failed probe alone is not enough. It must stop at the repaired router
  // because it has no default, or reach a destination via another route.
  if (l.changed) requireTrue(set.every(r=>r.reply || (!old &&
    (src === a || r.drops.some(d=>d.device === a.id && d.reason.startsWith("No route"))))));
  else requireTrue(loops === set.length);
  let ok = 0;
  for (const h of targets) {
    const next = a.stack.lookup(h!.active.ip);
    requireTrue(next?.nextHop === bIP && (!l.changed || next.route.prefix > 0));
    ok += count(l, a, h!.active.ip);
  }
  return { loops, ok, total:targets.length*4 };
}

function changeHost(l: RepairLab, p: Endpoint) {
  const h = host(l, p.device);
  requireTrue(h.ipConfig.mode === "static" && usable(p.ip,p.mask) && usable(p.gateway,p.mask) &&
    p.ip !== p.gateway && sameSubnet(p.ip,p.gateway,p.mask));
  const others = [...l.devices.values()].filter(d=>d !== h);
  requireTrue(!others.some(d=>(ios(d)||d instanceof Host) && d.stack.isLocalIp(p.ip)));
  requireTrue(others.some(d=>ios(d) && (d.stack.activeIfs().some(f=>f.ip===p.gateway && f.mask===p.mask) ||
    d.standby.rows().some(s=>s.vip===p.gateway && s.role==="Active"))));
  h.ipConfig = {...h.ipConfig,ip:p.ip,mask:p.mask,gateway:p.gateway};
  h.applyConfig();
}

function address(l: RepairLab, p: Endpoint) {
  const h = host(l,p.device);
  const others = endpoints(l.net).filter(d=>d!==h);
  const local = others.find(d=>sameSubnet(d.active.ip,p.ip,p.mask));
  const remote = others.filter(d=>!sameSubnet(d.active.ip,p.ip,p.mask) && ip(d.active.gateway) &&
    privateIp(d.active.ip)===privateIp(p.ip));
  const src = remote.find(d=>d.kind!=="server") ?? remote[0], dst = remote.find(d=>d.kind==="server") ?? remote[0];
  requireTrue(src && dst && ip(h.active.ip) && !h.ipConflict);
  const gateway = count(l,h,p.gateway);
  const peers = count(l,h,dst.active.ip) + count(l,src,h.active.ip) + (local?count(l,h,local.active.ip):0);
  if (l.changed) requireTrue(!h.ipConflict && h.active.ip===p.ip && h.active.gateway===p.gateway && h.active.mask===p.mask);
  return { gateway, peers, total:local?12:8 };
}


function backup(l: RepairLab, p: Backup) {
  const a = l.port(p.device,p.port), b = l.port(p.peer,p.remote), cable = a.link;
  requireTrue(cable && a.peer === b && a.device instanceof Switch && p.sources.length && p.sources.length<=5 &&
    new Set(p.sources).size === p.sources.length);
  const source = p.sources.map(k=>host(l,k)), gw = source[0].active.gateway;
  const gateway = router(l,p.gateway);
  requireTrue(gateway.stack.activeIfs().some(f=>f.ip===gw) &&
    source.every(h=>h.active.gateway===gw && h.nic.peer?.device===a.device &&
      a.device instanceof Switch && a.device.portCfg(h.nic.peer).accessVlan===p.vlan));
  const transit = endpoints(l.net).filter(d=>d.kind==="pc" && ip(d.active.gateway) && d.active.gateway!==gw &&
    privateIp(d.active.ip)===privateIp(gw)).slice(0,2);
  const sample = (main:boolean) => {
    let total = 0;
    for(const h of source) {
      h.stack.clearArp();
      for(let i=0;i<4;i++){
        const r=l.echo(h,gw);
        if(r.reply && r.links.includes(cable.id)===main) total++;
      }
    }
    const local = source.length>1?count(l,source[1],source[0].active.ip):0;
    const cross = transit.map(h=>count(l,h,source[0].active.ip));
    if(transit.length)cross.push(count(l,source[1]??source[0],transit[0].active.ip));
    return {total,local,cross};
  };
  const before = sample(true);
  l.net.disconnect(cable.id);
  l.advance(90000);
  const failed = sample(false);
  l.net.connect(cable.a,cable.b,cable.cable,cable.id);
  l.advance(90000);
  const recovered = sample(true);
  const n = source.length*4;
  requireTrue(before.total===n && recovered.total===n && (source.length===1 ||
    [before,failed,recovered].every(t=>t.local===4)), regressed);
  requireTrue(l.changed || failed.total<n);
  // Track cross-network service only for working controls. If a probe that
  // worked at baseline no longer works after repair, metric totals differ.
  const usable = before.cross.map((v,i)=>v===4 && recovered.cross[i]===4 ? i : -1).filter(i=>i>=0);
  return {gateway:failed.total, total:n, cross:usable.reduce((s,i)=>s+failed.cross[i],0), samples:usable.length*4};
}

function measure(l:RepairLab): {metrics:Metric[];values:number[]} {
  const p=l.trial.probe;
  switch(p.kind) {
    case "mutual": {
      const r=loop(l,p);
      return {metrics:[{label:"未知目标环路",total:4,lower:true},{label:"下游业务应答",total:r.total}],values:[r.loops,r.ok]};
    }
    case "host": {
      const r=address(l,p);
      return {metrics:[{label:"到网关应答",total:4},{label:"终端互通",total:r.total}],values:[r.gateway,r.peers]};
    }
    case "network": {
      requireTrue(p.pairs.length>0 && p.pairs.length<=6);
      const total=p.pairs.reduce((n,x)=>n+direct(l,x),0);
      return {metrics:[{label:"指定直连口双向应答",total:p.pairs.length*8}],values:[total]};
    }
    case "backup": {
      const r=backup(l,p);
      const metrics:Metric[]=[{label:"断线后到网关",total:r.total}];
      const values=[r.gateway];
      if(r.samples){metrics.push({label:"断线后跨网段应答",total:r.samples});values.push(r.cross);}
      return {metrics,values};
    }
    default:
      return {metrics:extraMetrics(p),values:extraSample(l,p)};
  }
}

type Check = { src:string; dst:string; http:boolean };
function controls(net:Network,exclude?:Device) {
  const all=endpoints(net).filter(h=>h!==exclude && ip(h.active.gateway));
  const clients=all.filter(h=>h.kind!=="server");
  const servers=all.filter(h=>h.services?.http?.enabled);
  const result:Check[]=[];
  const distinct=(items:Host[]) => items.filter((h,i)=>items.findIndex(o=>o.active.gateway===h.active.gateway)===i);
  const sources=distinct(clients).slice(0,3);
  const services=distinct(servers);
  // Probe different zones, including the last HTTP zone, often an external lab service.
  for(const x of sources) {
    result.push({src:x.id,dst:"",http:false});
    const y=clients.find(k=>k.active.gateway!==x.active.gateway);
    if(y)result.push({src:x.id,dst:y.id,http:false});
    for(const t of new Set([services[0],services.at(-1)])){
      if(!t || t===x || x.active.gateway===t.active.gateway)continue;
      result.push({src:x.id,dst:t.id,http:false},{src:x.id,dst:t.id,http:true});
    }
  }
  return result;
}
function guard(l:RepairLab,checks:Check[]) {
  const values:number[]=[];
  for(const check of checks) {
    const h=l.net.devices.get(check.src),dst=l.net.devices.get(check.dst);
    requireTrue(h instanceof Host);
    const target=dst instanceof Host?dst.active.ip:h.active.gateway;
    if(!ip(target)) {values.push(0);continue;}
    if(check.http) {
      let ok=false;
      h.stack.tcpRequest(target,80,"GET / HTTP/1.0\r\n\r\n",r=>{ok=r.ok && /^HTTP\/1\.[01] 200\b/.test(String(r.data));});
      l.advance(4000);
      values.push(ok?1:0);
    } else {
      let r=l.echo(h,target);
      for(let k=0;!r.reply && k<3;k++)r=l.echo(h,target);
      values.push(r.reply?(r.nat?2:1):0);
    }
  }
  return values;
}

export function repair(xml:string, trial:RepairTrial, seeded:<T>(run:()=>T)=>T):Result {
  const stats={mapped:0,lines:0};
  const metrics:Result["metrics"]=[];
  const result=(passed:boolean,reason:string):Result=>({passed,reason,metrics,...stats});
  const deadline = performance.now()+10000;
  let remaining=900000;
  const check=()=>requireTrue(remaining>0 && performance.now()<deadline,budget);
  try {
    requireTrue(xml && xml.length<=18*1024*1024 && !/<!DOCTYPE|<!ENTITY/i.test(xml));
    const {ids,probe,blocks}=trial;
    requireTrue(Array.isArray(ids)&&ids.length>0&&ids.length<=160&&new Set(ids).size===ids.length&&
      ids.every(id=>/^[A-Z]+\d{1,4}$/.test(id))&&Array.isArray(blocks)&&blocks.length<=8&&
      (probe.kind==="host"?blocks.length===0:blocks.length>0));
    const root=parseXml(xml);
    const scene=child(child(root,"PACKETTRACER5")??root.children[0],"NETWORK");
    requireTrue(scene && kids(child(scene,"DEVICES"),"DEVICE").length===ids.length &&
      kids(child(scene,"LINKS"),"LINK").length<=224);
    check();
    const {project,report}=seeded(()=>convertPacketTracerXml(xml,"Repair copy",{tryAmbiguousDhcp:false}));
    requireTrue(!report.skippedLinks.length && !report.skippedDevices.length);
    function run(changed:boolean) {
      check();
      const {net}=loadProject(structuredClone(project));
      installAsaDhcp(net,scene!);
      const devices=new Map<string,Device>();
      ids.forEach((id,i)=>{const d=net.devices.get("pt"+i);if(d)devices.set(id,d);});
      const advance=(ms:number)=>{
        const until=net.time+ms;
        for(;;){
          check();
          const cap=Math.min(1500,remaining);
          const n=net.runUntil(until,cap);
          remaining-=n;
          if(net.stormWarning)throw budget;
          if(n<cap)break;
        }
      };
      const lab:RepairLab={net,devices,advance,changed,trial,port:(id,name)=>physical(devices.get(id),name,report),echo:echoProbe(net,advance)};
      advance(240000);
      const checks=controls(net,probe.kind==="host"?devices.get(probe.device):undefined);
      if(changed){
        for(const block of blocks)apply(lab,block,stats);
        if(probe.kind==="host")changeHost(lab,probe);
      }
      advance(probe.kind==="network"?240000:90000);
      const protectedFlows=guard(lab,checks);
      const measured=measure(lab);
      check();
      return {...measured,protectedFlows,checks};
    }
    const a=seeded(()=>run(false));
    const b=seeded(()=>run(true));
    requireTrue(a.metrics.length>0 && a.metrics.length===a.values.length &&
      b.values.length===a.values.length && JSON.stringify(a.metrics)===JSON.stringify(b.metrics));
    let fixed=true,improved=false;
    a.metrics.forEach((m,i)=>{
      const before=a.values[i],after=b.values[i];
      requireTrue(Number.isInteger(m.total) && m.total>0 && [before,after].every(n=>Number.isInteger(n)&&n>=0&&n<=m.total));
      if(after!==(m.lower?0:m.total))fixed=false;
      if(m.lower?before>after:after>before)improved=true;
      metrics.push({...m,before,after});
    });
    requireTrue(JSON.stringify(a.checks)===JSON.stringify(b.checks));
    const working=a.protectedFlows.filter(Boolean).length;
    if(working){
      const pat=probe.kind==="service" && probe.topic==="nat";
      const kept=a.protectedFlows.filter((state,i)=>state!==0 &&
        (b.protectedFlows[i]===state || (pat && state===1 && b.protectedFlows[i]===2))).length;
      metrics.push({label:"原有抽测业务",total:working,before:working,after:kept});
      if(kept!==working)throw regressed;
    }
    if(!improved)return result(false,"没有复现故障或修改后没有改善，暂不提供写入命令。");
    if(!fixed)return result(false,"修改后仍有探测未通过，请核对链路两端和回程。");
    return result(true,"仿真副本复测通过，结论仅覆盖所测路径。");
  }catch(e){
    return result(false,e===budget?"仿真超出试验范围，暂不提供写入命令。":
      e===wrongPort?"未能唯一对应原工程的接口和连线。":
      e===regressed?"原有业务或恢复后的路径未通过复测。":
      e===cliFailed?"仿真终端未完整接受配置，请核对设备型号和命令。":
      "现有工程或仿真条件不足，未能确认修复效果。");
  }
}
