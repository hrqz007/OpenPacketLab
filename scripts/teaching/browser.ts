// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { simulateXml } from "./evaluate";

// Run synchronously in an isolated, disposable worker with a host-side time limit.
// The full result contains private addresses. Keep it in memory in that worker.
export function runTeachingLab(xml: string, profile: "saved" | "restore" = "saved") {
  if (profile !== "saved" && profile !== "restore") throw Error("profile");
  const original = Math.random;
  let state = 17;
  Math.random = () => (state = (1664525 * state + 1013904223) >>> 0) / 4294967296;
  try {
    return simulateXml(xml, profile === "restore" ? "restore" : false);
  } finally {
    Math.random = original;
  }
}
