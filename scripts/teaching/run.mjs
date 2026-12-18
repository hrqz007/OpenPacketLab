// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
// Call with a local lab file or "-" (binary stdin). No simulated packet leaves the child.
import { readFileSync, statSync, readSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
const worker = fileURLToPath(new URL("../../.teaching-build/worker.cjs", import.meta.url));
const limit = 8388608;
const [file, profile = "saved", seed = "17"] = process.argv.slice(2);
function read() {
  if (file === "-") {
    const b = Buffer.alloc(limit + 1);
    let i = 0;
    while (i < b.length) {
      const n = readSync(0, b, i, b.length - i, null);
      if (!n) break;
      i += n;
    }
    return b.subarray(0, i);
  }
  if (!file || !/\.pkt$/i.test(file)) throw Error();
  const s = statSync(file);
  if (!s.isFile() || s.size > limit) throw Error();
  return readFileSync(file);
}
try {
  if (!["saved", "restore", "hypothesis", "cold-arp"].includes(profile) || !/^\d{1,9}$/.test(seed)) throw Error();
  const input = read();
  if (!input.length || input.length > limit) throw Error();
  const child = spawnSync(process.execPath, ["--permission", "--max-old-space-size=384", worker, profile, seed], {
    input,
    timeout: 30000,
    maxBuffer: 6 * 1024 * 1024,
    windowsHide: true,
    env: { SystemRoot: process.env.SystemRoot ?? "", LANG: "C.UTF-8" },
  });
  if (child.error || child.status !== 0) throw Error();
  const r = JSON.parse(child.stdout.toString("utf8"));
  if (
    r.schema !== "opl-teaching/1" ||
    r.profile !== profile ||
    r.gradeAllowed !== false ||
    r.officialRuntime !== false ||
    r.sha256 !== createHash("sha256").update(input).digest("hex")
  )
    throw Error();
  process.stdout.write(child.stdout);
} catch {
  console.error(
    "Lab rejected, incomplete or unavailable. Check Node 24, the worker build and a .pkt file up to 8 MiB. No verdict.",
  );
  process.exitCode = 2;
}
