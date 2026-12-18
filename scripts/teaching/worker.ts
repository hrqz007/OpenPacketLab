// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { simulate, redact } from "./evaluate";
const seed = Number(process.argv[3] ?? 17);
let state = seed >>> 0;
Math.random = () => (state = (1664525 * state + 1013904223) >>> 0) / 4294967296;
(async () => {
  const profile = process.argv[2];
  if (!Number.isSafeInteger(seed) || !["saved", "restore", "hypothesis", "cold-arp"].includes(profile)) throw Error();
  const result = await simulate(readFileSync(0), profile === "restore" ? "restore" : profile === "hypothesis", profile === "cold-arp");
  const safe = redact(result);
  safe.source.version = result.source.version;
  process.stdout.write(JSON.stringify({ ...safe, seed }) + "\n");
})().catch(() => {
  process.stderr.write("Invalid, unsupported or oversized lab. No verdict.\n");
  process.exitCode = 1;
});
