// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { simulateXml } from "./evaluate";
import { faultExperiments } from "./faults";
import { patExperiment } from "./pat";
import { repair, type RepairTrial } from "./repair";
import { designFault, type FaultRequest } from "./designFault";
import { withMacState } from "../../src/engine/addr";
import { getPacketCounters, setPacketCounters } from "../../src/engine/packets";

// Equal route tables do not identify a project (host gateways may differ).
// Keep the exact input only for eligible baselines in this disposable worker.
// No XML or identifier is added to the result or carried across a structured clone.
const patInputs = new WeakMap<ReturnType<typeof simulateXml>, string>();

// Run synchronously in an isolated, disposable worker with a host-side time limit.
// The full result contains private addresses. Keep it in memory in that worker.
export function runTeachingLab(xml: string, profile: "saved" | "restore" = "saved") {
  if (profile !== "saved" && profile !== "restore") throw Error("profile");
  const result = seeded(() => simulateXml(xml, profile === "restore" ? "restore" : false));
  if (profile === "saved" && result.services?.nat.probes.some(p => p.status === "translated_reply")) {
    patInputs.set(result, xml);
  }
  return result;
}

export function runTeachingFaults(xml: string) {
  return seeded(() => faultExperiments(xml));
}

export function runTeachingPat(xml: string, baseline: ReturnType<typeof simulateXml>) {
  if (typeof xml !== "string" || patInputs.get(baseline) !== xml) return;
  return seeded(() => patExperiment(xml, baseline));
}

export function runTeachingRepair(xml: string, trial: RepairTrial) {
  return repair(xml, trial, seeded);
}

export function runDesignFault(xml: string, req: FaultRequest) {
  return seeded(() => designFault(xml, req));
}

function seeded<T>(run: () => T) {
  const original = Math.random;
  const counters = getPacketCounters();
  let state = 17;
  // Same generated MACs, packet sequence and random stream as the original
  // saved run, even if an optional experiment ran earlier in this worker.
  Math.random = () => (state = (1664525 * state + 1013904223) >>> 0) / 4294967296;
  setPacketCounters({ uid: 1, ipId: 1 });
  try {
    return withMacState({ counter: 1, used: new Set() }, run);
  } finally {
    setPacketCounters(counters);
    Math.random = original;
  }
}
