// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import type {RepairLab} from "./repair";
import { Host } from "../../src/engine/devices/host";
import { Switch } from "../../src/engine/devices/switch";
import { Router } from "../../src/engine/devices/router";
import { isValidIp,networkOf,intToIp,ipToInt } from "../../src/engine/addr";

export type ExtraProbe = {kind:"service", topic:string, devices:string[], ports:{device:string;port:string}[],vlan?:number};
const labels:Record<string,string>={snoop:"新租约与监听绑定",helper:"目标服务器租约与网关",nat:"本出口转换及回包",off:"指定链路实际转发",trunk:"指定链路到网关",channel:"双端成组及业务转发"};
export function extraMetrics(p:ExtraProbe){
 if(!Object.hasOwn(labels,p.topic))throw Error("unsupported");
 return [{label:labels[p.topic],total:4}];
}
const usable=(ip?:string):ip is string=>!!ip&&isValidIp(ip)&&ip!=="0.0.0.0";
function validHost(h:Host){
 return !h.ipConflict&&usable(h.active.ip)&&usable(h.active.gateway)&&h.nic.isUp;
}
function take(l:RepairLab,h:Host,target:string,accept:(e:ReturnType<RepairLab["echo"]>)=>boolean){
 l.echo(h,target);l.echo(h,target);
 let ok=0;
 for(let n=0;n<4;n++){
  const e=l.echo(h,target);
  if(e.reply&&accept(e))ok++;
 }
 return ok;
}
// Run the same preselected workload on both sides, never accept successful
// traffic taking an unrelated path or a lease from a different server.
export function extraSample(l:RepairLab,p:ExtraProbe):number[]{
 const {blocks}=l.trial;
 const hosts=[...l.devices.values()].filter((d):d is Host=>d instanceof Host&&d.powered);
 const lines=blocks.flatMap(b=>b.commands);
 const first=l.devices.get(blocks[0].device);
 if(p.topic==="snoop"||p.topic==="helper"){
  const snoop=p.topic==="snoop";
  const v=Number(lines.find(x=>x.startsWith("ip dhcp snooping vlan "))?.split(" ").at(-1)||p.vlan);
  const server=lines.find(x=>x.startsWith("ip helper-address "))?.split(" ").at(-1);
  if(!v||v>4094||(snoop?!(first instanceof Switch):!usable(server)))throw Error("scope");
  const h=hosts.find(h=>{
   const end=h.nic.peer;
   return h.ipConfig.mode==="dhcp"&&end?.device instanceof Switch&&end.device.portCfg(end).accessVlan===v&&
   (!snoop||(end.device===first&&!end.device.portCfg(end).dhcpSnoopingTrust));
  });
  if(!h)throw Error("no-client");
  h.release();l.advance(1500);h.renew();l.advance(30000);
  const lease=h.dhcp.lease;
  if(!validHost(h)||h.dhcp.state!=="bound"||!lease||lease.ip!==h.active.ip||!usable(lease.server))return [0];
  const owner=[...l.devices.values()].some(d=>(d instanceof Router||d instanceof Host||d instanceof Switch)&&
   d.stack.isLocalIp(lease.server!)&&d.dhcpServer?.bindings.get(h.nic.mac)?.ip===lease.ip);
  if(!owner)return [0];
  if(snoop){
   if(!(first instanceof Switch)||!first.snooping.active.has(v)||!first.snooping.bindings(l.net.time).some(b=>b.ip===lease.ip&&b.mac===h.nic.mac&&b.vlan===v&&b.port===h.nic.peer?.name))return [0];
  }else if(lease.server!==server || !blocks.some(b=>l.devices.get(b.device)?.id && (l.devices.get(b.device) as Router|Switch).stack.isLocalIp(lease.relay||"")))return [0];
  return [take(l,h,h.active.gateway,()=>true)];
 }
 if(p.topic==="nat"&&first instanceof Router){
  const nets=lines.filter(x=>x.startsWith('access-list ')).map(x=>x.split(" ").slice(-2));
  const outside=p.ports.find(q=>q.device===blocks[0].device);
  if(!outside||!nets.length)throw Error("egress");
  const exit=l.port(outside.device,outside.port).link?.id;
  if(!exit)throw Error("outside");
  const targets=hosts.filter(h=>validHost(h)&&h.kind==="server"&&h.ipConfig.mode!=="dhcp");
  let minimum=4;
  for(const [net,wildcard] of nets){
   const h=hosts.find(x=>validHost(x)&&networkOf(x.active.ip,intToIp(~ipToInt(wildcard)>>>0))===net);
   if(!h)throw Error("client");
   const server=targets.find(t=>t!==h&&first.stack.lookup(t.active.ip)?.iface.name===l.port(outside.device,outside.port).name);
   if(!server)throw Error("server");
   minimum=Math.min(minimum,take(l,h,server.active.ip,e=>e.nat&&e.links.includes(exit)&&e.hops.includes(first.id)));
  }
  return [minimum];
 }
 const ids=new Set<string>();
 if(p.topic==="channel"){
  if(blocks.length!==2)throw Error("pair");
  for(const b of blocks){
   const sw=l.devices.get(b.device);
   const group=Number(b.commands.find(c=>c.startsWith("channel-group "))?.split(" ")[1]);
   if(!(sw instanceof Switch)||!group)throw Error('channel');
   const ch=sw.etherChannels().find(c=>c.group===group);
   if(!ch?.port.isUp||ch.members.length!==2||ch.members.some(m=>m.state!=="P"||!m.port.link))return [0];
   ch.members.forEach(m=>ids.add(m.port.link!.id));
  }
  if(ids.size!==2)throw Error("members");
 }else if(p.topic==="trunk"||p.topic==="off"){
  for(const x of p.ports){
   const port=l.port(x.device,x.port);
   if(!port.link)throw Error("link");
   ids.add(port.link.id);
  }
  if(ids.size!==1)throw Error("ambiguous");
 }else throw Error("unsupported");
 const sample=hosts.filter(h=>{
  const n=h.nic.peer;
  return validHost(h)&&h.ipConfig.mode!=="dhcp"&&(!p.vlan||n?.device instanceof Switch&&n.device.portCfg(n).accessVlan===p.vlan);
 }).sort((a,b)=>Number(blocks.some(t=>l.devices.get(t.device)===b.nic.peer?.device))-Number(blocks.some(t=>l.devices.get(t.device)===a.nic.peer?.device))).slice(0,6);
 if(!sample.length)throw Error("sample");
 for(const h of sample){
  const x=take(l,h,h.active.gateway,e=>e.links.some(id=>ids.has(id)));
  if(x===4)return [x];
 }
 return [0];
}
