// Modified by BTTC Network Teaching Team (2026) for independent teaching simulations.
// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { Device, Port, type DeviceConfig } from "../network";
import type { EthernetFrame } from "../packets";
import { BROADCAST_MAC, broadcastOf, inNetwork, ipToInt, isValidIp, isValidMask, networkOf } from "../addr";
import { IpStack, type L3If } from "../ipstack";
import { DhcpServer } from "../services";

/** A local wireless LAN is a separate broadcast domain, even when its WAN is wired. */
export interface RadioLan {
  ip: string;
  mask: string;
  start: string;
  max: number;
  gateway: string;
  dns: string;
  lease?: number;
}

export function validRadioLan(lan: RadioLan) {
  if (!lan || typeof lan.ip !== "string" || typeof lan.mask !== "string" || typeof lan.start !== "string"
    || typeof lan.gateway !== "string" || typeof lan.dns !== "string") return false;
  if (!isValidIp(lan.ip) || !isValidMask(lan.mask) || lan.mask === "0.0.0.0" || !isValidIp(lan.start)
    || !Number.isSafeInteger(lan.max) || lan.max <= 0 || (lan.lease !== undefined && (!Number.isFinite(lan.lease) || lan.lease <= 0))) return false;
  const base = networkOf(lan.ip, lan.mask), end = broadcastOf(lan.ip, lan.mask);
  return lan.ip !== base && lan.ip !== end && inNetwork(lan.start, lan.ip, lan.mask)
    && lan.start !== base && ipToInt(lan.start) + lan.max - 1 < ipToInt(end)
    && (!lan.dns || isValidIp(lan.dns)) && (!lan.gateway || isValidIp(lan.gateway));
}

/** A saved single-radio infrastructure network may supply a conditional L2
 * association. Other imports, including firewalls, still default to a boundary. */
export class ImportBoundary extends Device {
  readonly autoMdix = true;
  radioMode: "boundary" | "bridged" | "local" = "boundary";
  private radioPorts: Port[] = [];
  private lan?: RadioLan;
  private lanIf?: L3If;
  private lanStack?: IpStack;
  dhcpServer?: DhcpServer;

  get stack() {
    return this.lanStack ??= new IpStack(this, false, () => this.lanIf ? [this.lanIf] : []);
  }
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

  isWirelessPort(port: Port) {
    return this.radioPorts.includes(port);
  }

  /** One virtual wireless link per station. A router's Internet port is never
   * part of the WLAN. No radio keys or historical leases are persisted. */
  addStation(lan?: RadioLan): Port | undefined {
    const mode = lan ? "local" : "bridged";
    if (this.kind !== "ap" || this.radioPorts.length >= 512
      || (this.radioMode !== "boundary" && this.radioMode !== mode)
      || (lan && !validRadioLan(lan)) || (!lan && this.ports.length - this.radioPorts.length !== 1)) return;
    const name = "RadioStation" + (this.radioPorts.length + 1);
    if (this.port(name)) return;
    const port = new Port(this, name, name, "wireless", 100);
    this.ports.push(port);
    this.radioPorts.push(port);
    this.radioMode = mode;
    if (lan && !this.lanIf) {
      this.lan = lan;
      this.lanIf = {
        name: "WirelessLAN", ip: lan.ip, mask: lan.mask, mac: port.mac,
        isUp: () => this.radioPorts.some(p => p.isUp),
        output: f => this.forwardRadio(f),
      };
      const server = this.dhcpServer = new DhcpServer(this.stack);
      server.pools = [{
        name: "WirelessLAN", network: networkOf(lan.ip, lan.mask), mask: lan.mask,
        start: lan.start, max: lan.max, lease: lan.lease,
        defaultRouter: lan.gateway && lan.gateway !== "0.0.0.0" ? lan.gateway : undefined,
        dns: lan.dns && lan.dns !== "0.0.0.0" ? lan.dns : undefined,
      }];
      this.stack.udp.set(67, (pkt, udp, iface) => {
        if (udp.data.kind === "dhcp" && !udp.data.relayIp) server.handle(iface, pkt, udp.data);
      });
    }
    return port;
  }

  private forwardRadio(frame: EthernetFrame, source?: Port) {
    let matched = false;
    for (const p of this.radioPorts) {
      if (!p.isUp || p === source || (frame.dst !== BROADCAST_MAC && p.peer?.mac !== frame.dst)) continue;
      this.send(p, frame);
      matched = true;
    }
    return matched;
  }

  receive(port: Port, frame: EthernetFrame) {
    if (this.radioMode === "boundary" || (this.radioMode === "local" && !this.isWirelessPort(port))) {
      this.drop(frame, "Imported boundary: forwarding is not simulated");
      return;
    }
    // No tagged SSIDs, wireless distribution links or control-plane tunneling.
    if (frame.vlan !== undefined || !["arp", "ipv4"].includes(frame.payload.kind)) return;
    if (this.isWirelessPort(port) && port.peer?.mac !== frame.src) return;
    const matched = this.forwardRadio(frame, port);
    if (this.lanIf) {
      if (frame.dst === this.lanIf.mac || frame.dst === BROADCAST_MAC) this.stack.receive(this.lanIf, frame);
    } else if (this.isWirelessPort(port) && (!matched || frame.dst === BROADCAST_MAC)) {
      const uplink = this.ports[0];
      if (uplink.isUp) this.send(uplink, frame);
    }
  }
  override stop() {
    this.lanStack?.reset();
    this.dhcpServer?.reset();
  }
  serialize(): DeviceConfig {
    return {
      hostname: this.hostname, wired: this.ports.filter(p => !this.isWirelessPort(p)).map(p => p.name),
      ...(this.radioPorts.length ? { radioMode: this.radioMode, stations: this.radioPorts.length, lan: this.lan } : {}),
    };
  }
  load(cfg: DeviceConfig) {
    this.radioMode = "boundary";
    this.radioPorts = [];
    this.lan = this.lanIf = this.lanStack = this.dhcpServer = undefined;
    this.setPorts(Array.isArray(cfg.wired) ? cfg.wired : []);
    if (typeof cfg.stations === "number" && Number.isInteger(cfg.stations) && cfg.stations <= 512) {
      if (cfg.radioMode === "local") {
        if (!validRadioLan(cfg.lan as RadioLan)) return;
      } else if (cfg.radioMode !== "bridged" || cfg.lan !== undefined || /^wirelessrouter$/i.test(this.model.replace(/[\s_-]/g, ""))) return;
      for (let i = 0; i < cfg.stations; i++) this.addStation(cfg.lan as RadioLan | undefined);
    }
  }
}
