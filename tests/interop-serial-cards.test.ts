// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { expect, it } from "vitest";
import { Router } from "../src/engine/devices/router";
import { loadProject, serializeProject } from "../src/engine/project";
import { convertPacketTracerXml } from "../src/interop/packettracer";

function router(id: string, lines: string[]) {
  return "<DEVICE><ENGINE><TYPE model='2811'>Router</TYPE><NAME>" + id + "</NAME><SAVE_REF_ID>" + id +
    "</SAVE_REF_ID><RUNNINGCONFIG>" + lines.map((l) => "<LINE>" + l + "</LINE>").join("") +
    "</RUNNINGCONFIG></ENGINE></DEVICE>";
}

function cable(fromPort: string, peer: string, dce: string) {
  return "<LINK><CABLE><TYPE>eSerial</TYPE><FROM>A</FROM><PORT>" + fromPort +
    "</PORT><TO>" + peer + "</TO><PORT>Serial0/0/0</PORT><DCEDEV>" + dce +
    "</DCEDEV><DCEPORT>" + (dce === "A" ? fromPort : "Serial0/0/0") + "</DCEPORT></CABLE></LINK>";
}

it("retains two wired module ports in addition to two idle slots through a project round-trip", () => {
  const xml = "<PACKETTRACER5><NETWORK><DEVICES>" + router("A", [
    "interface Serial0/0/0", "shutdown", "interface Serial0/0/1", "shutdown",
    "interface Serial0/4/0", "ip address 10.5.0.1 255.255.255.252", "clock rate 64000", "no shutdown",
    "interface Serial0/4/1", "ip address 10.5.0.5 255.255.255.252", "no shutdown", "description Serial0/5/0",
  ]) + router("B", ["interface Serial0/0/0", "ip address 10.5.0.2 255.255.255.252", "no shutdown"]) +
    router("C", ["interface Serial0/0/0", "ip address 10.5.0.6 255.255.255.252", "clock rate 64000", "no shutdown"]) +
    "</DEVICES><LINKS>" + cable("Serial0/4/0", "B", "A") + cable("Serial0/4/1", "C", "C") +
    "</LINKS></NETWORK></PACKETTRACER5>";
  const { project, report } = convertPacketTracerXml(xml);
  expect(report.skippedLinks).toEqual([]);
  const roundTrip = serializeProject(loadProject(project).net, { name: "Modular" });
  const { net } = loadProject(JSON.parse(JSON.stringify(roundTrip)));
  const a = net.devices.get("pt0") as Router;
  expect(a.ports.filter((p) => p.media === "serial")).toHaveLength(4);
  expect(a.port("Serial0/5/0")).toBeUndefined();
  expect(a.port("Serial0/0/0")!.link).toBeUndefined();
  expect(net.links.size).toBe(2);
  const dce = a.port("Se0/4/0")!, dte = a.port("Se0/4/1")!;
  expect(a.isDce(dce)).toBe(true);
  expect(a.isDce(dte)).toBe(false);
  expect(a.serialProtocolUp(dce)).toBe(true);
  expect(a.serialProtocolUp(dte)).toBe(true);
  expect(a.stack.ifByName(dte.name)?.ip).toBe("10.5.0.5");
  a.ifCfg(dce.name).clockRate = undefined;
  expect(a.serialProtocolUp(dce)).toBe(false);
  expect(a.serialProtocolUp(dte)).toBe(true);
});

it("bounds extra physical slots and does not allocate logical or duplicate interfaces", () => {
  const r = new Router("r", "R");
  for (const invalid of ["Serial0/0/0", "Serial2/2/0.80", "Serial", "GigabitEthernet0/3"])
    expect(r.addSerialPort(invalid)).toBe(false);
  for (let i = 0; i < 20; i++) r.addSerialPort("Serial0/4/" + i);
  expect(r.ports.filter((p) => p.media === "serial")).toHaveLength(16);
  expect(r.ifCfg("Serial0/4/1").shutdown).toBe(true);
});
