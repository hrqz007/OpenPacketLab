// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { Device, Port, type DeviceConfig } from "../network";
import type { EthernetFrame } from "../packets";

/** Preserve known wired endpoints without inventing Wi-Fi associations or an ASA policy. */
export class ImportBoundary extends Device {
  readonly autoMdix = true;
  constructor(
    id: string,
    name: string,
    readonly kind: "ap" | "firewall",
    readonly model: string,
  ) {
    super(id, name);
  }
  setPorts(names: string[]) {
    this.ports = [...new Set(names)]
      .filter((n) => typeof n === "string" && /^[\w/ .-]{1,50}$/.test(n))
      .slice(0, 64)
      .map((n) => new Port(this, n, n, "copper", 100));
  }
  receive(_port: Port, frame: EthernetFrame) {
    this.drop(frame, "Imported boundary: wireless/ASA forwarding is not simulated");
  }
  serialize(): DeviceConfig {
    return { hostname: this.hostname, wired: this.ports.map((p) => p.name) };
  }
  load(cfg: DeviceConfig) {
    this.setPorts(Array.isArray(cfg.wired) ? cfg.wired : []);
  }
}
