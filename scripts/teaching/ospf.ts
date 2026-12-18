// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import type { Router } from "../../src/engine/devices/router";
import type { Switch } from "../../src/engine/devices/switch";
import { OSPF_DEFAULT_PATHS } from "../../src/engine/devices/routing";

/** Snapshot taken at the route sampling instant, before service probes.
 * A process candidate may lose either at maximum-paths or at RIB selection. */
export function ospfObservations(devices: (Router | Switch)[], ports: Record<string, Record<string, string>> = {}) {
  // A router ID alone cannot identify duplicate-RID projects. Do not ascribe
  // a packet to a specific peer when the complete (RID, source) is ambiguous.
  const speakers = new Map<string, { peerDevice: string; peerIface: string } | null>();
  for (const d of devices) {
    if (!d.powered || !d.cfg.routing.ospf) continue;
    const rid = d.routing.routerId();
    for (const { iface } of d.routing.ospfIfs()) {
      if (d.routing.ospfPassive(iface.name)) continue;
      const key = rid + "|" + iface.ip;
      speakers.set(key, speakers.has(key) ? null : { peerDevice: d.id, peerIface: iface.name });
    }
  }
  return devices.flatMap((d) => {
    const cfg = d.cfg.routing.ospf;
    if (!cfg) return [];
    const process = d.routing;
    const ifs = process.ospfIfs();
    const full = [...process.ospfNeighbors.values()].filter((n) => n.state === "FULL");
    const selected = new Set(d.stack.dynamic.get("ospf"));
    const installed = new Set(d.stack.forwarding ? d.stack.routingTable() : []);
    const groups = new Map<string, {
      destination: string; metric: number; candidates: number; selected: number; installed: number;
    }>();
    for (const route of process.ospfCandidates) {
      const destination = route.network + "/" + route.prefix;
      const row = groups.get(destination) ?? { destination, metric: route.metric, candidates: 0, selected: 0, installed: 0 };
      row.candidates++;
      if (selected.has(route)) row.selected++;
      if (installed.has(route)) row.installed++;
      groups.set(destination, row);
    }
    return [{
      device: d.id,
      limit: cfg.maximumPaths ?? OSPF_DEFAULT_PATHS,
      limitSource: cfg.maximumPaths === undefined ? "teaching-default" : "configured",
      matchingInterfaces: ifs.length,
      passiveInterfaces: ifs.filter(({ iface }) => process.ospfPassive(iface.name)).length,
      areas: new Set(ifs.map((i) => i.area)).size,
      full: full.length,
      distinctPeers: new Set(full.map((n) => n.rid)).size,
      rejections: process.ospfRejections(),
      rejectedPeers: process.rejectedOspfPeers().slice(0, 16).map(({ iface, reason, rid, src }) => {
        const peer = speakers.get(rid + "|" + src);
        return { iface, reason, ...peer, sourcePort: ports[d.id]?.[iface],
          peerSourcePort: peer ? ports[peer.peerDevice]?.[peer.peerIface] : undefined };
      }),
      groups: [...groups.values()].filter((g) => g.candidates > 1),
    }];
  });
}
