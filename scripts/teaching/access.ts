// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
// See scripts/teaching/PROBES-LICENSE.
import { loadProject, type ProjectFile } from "../../src/engine/project";
import type { ImportReport } from "../../src/interop/packettracer";
import { radiusStudy } from "./radius";
import { vpnStudy } from "./vpn";
import { installAsaDhcp } from "../../src/interop/asaDhcp";
import { child, parseXml } from "../../src/interop/xml";

/** Evaluate only the saved teaching profile. Separate disposable topologies keep
 * AAA transport traffic out of both the VPN test and ordinary service counters.
 * The sole cross-study input is the decision of the matching local login list. */
export function accessStudy(
  xml: string,
  project: ProjectFile,
  ports: ImportReport["physicalPorts"],
  stable: boolean,
  inspect: { radius: boolean; vpn: boolean },
) {
  const end = Date.now() + 9000;
  const copy = (restoreDhcp = false) => {
    const { net } = loadProject(structuredClone(project));
    if (restoreDhcp) {
      // Run saved DHCP with the same limited ASA relay path as the baseline.
      // Never introduce inferred static addresses or touch the AAA copy.
      const root = parseXml(xml);
      installAsaDhcp(net, child(child(root, "PACKETTRACER5") ?? root.children[0], "NETWORK"));
    }
    let budget = 250000;
    while (net.time < 240000 && budget > 0 && Date.now() < end) {
      budget -= net.runUntil(
        Math.min(240000, net.time + 10000),
        Math.min(5000, budget),
      );
    }
    if (net.time < 240000 || budget <= 0 || Date.now() >= end)
      throw Error("access budget");
    return net;
  };
  let radius: ReturnType<typeof radiusStudy> = [];
  let vpn: ReturnType<typeof vpnStudy> = [];
  let limited = !stable;
  if (stable) {
    if (inspect.radius) {
      try {
        radius = radiusStudy(xml, copy());
      } catch {
        limited = true;
      }
    }
    if (inspect.vpn) {
      try {
        vpn = vpnStudy(xml, copy(true), ports, radius);
      } catch {
        limited = true;
      }
    }
  }
  return {
    radius,
    vpn,
    limited:
      limited ||
      (inspect.radius && !radius.length) ||
      (inspect.vpn && !vpn.length) ||
      radius.some((r) => r.overflow || r.path === "limited") ||
      vpn.some((r) => r.overflow),
  };
}
