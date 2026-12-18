// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { build } from "vite";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
const here = dirname(fileURLToPath(import.meta.url));
await build({
  configFile: false,
  publicDir: false,
  logLevel: "warn",
  root: resolve(here, "../.."),
  build: {
    ssr: resolve(here, "worker.ts"),
    target: "node24",
    outDir: resolve(here, "../../.teaching-build"),
    emptyOutDir: false,
    minify: false,
    rolldownOptions: { external: ["node:crypto", "node:fs"], output: { format: "cjs", entryFileNames: "worker.cjs" } },
  },
  ssr: { noExternal: true },
});
