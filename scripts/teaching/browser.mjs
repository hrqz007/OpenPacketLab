// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
// Browser-only library. No Packet Tracer container decoder, HTTP API or filesystem.
import { build } from "vite";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../../", import.meta.url));
await build({
  configFile: false, publicDir: false, root,
  build: {
    target: "es2022", outDir: ".teaching-build", emptyOutDir: false, minify: true,
    lib: { entry: "scripts/teaching/browser.ts", formats: ["es"], fileName: () => "opl.js" },
    rolldownOptions: {
      external: ["node:crypto"],
      treeshake: { moduleSideEffects: false },
      output: { banner: "/*! OpenPacketLab engine (Apache-2.0). Copyright 2026 The OpenPacketLab contributors. Modified 2026 BTTC Network Teaching Team. Independent teaching probes (MITNC-1.0). See accompanying LICENSE, NOTICE and PROBES-LICENSE. */" },
      plugins: [{
        name: "teaching-browser-boundary",
        generateBundle(_, bundle) {
          for (const file of Object.values(bundle)) {
            if (file.type !== "chunk" || file.imports.length || file.dynamicImports.length ||
                Object.keys(file.modules).some(x => x.includes("node_modules") || x.includes("pktcodec"))) {
              throw new Error("Unexpected dependency in browser build: " + JSON.stringify([file.imports, file.dynamicImports, Object.keys(file.modules)]));
            }
          }
        },
      }],
    },
  },
});
