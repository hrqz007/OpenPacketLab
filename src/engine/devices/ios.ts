// Shared base for devices managed through the IOS-style CLI (switches,
// routers, multilayer switches): common settings, LLDP, startup config.

import { BROADCAST_MAC } from "../addr";
import { Device, type DeviceConfig, type Port } from "../network";
import { nextUid, type EthernetFrame, type LldpPdu } from "../packets";

export const LLDP_MAC = "01:80:c2:00:00:0e";
export const STP_MAC = "01:80:c2:00:00:00";

export interface IosCommon {
  enableSecret?: string;
  enablePassword?: string;
  consolePassword?: string;
  consoleLogin: boolean;
  vtyPassword?: string;
  vtyLogin: "none" | "password" | "local";
  vtyTransport: "telnet" | "ssh" | "all" | "none";
  banner?: string;
  domainName?: string;
  users: { name: string; secret: string; privilege: number }[];
  passwordEncryption: boolean;
  sshKeyBits: number; // 0 = no key generated
  domainLookup: boolean;
  lldp: boolean;
  cdp: boolean;
  logging: { host?: string; synchronous: boolean };
  execTimeout: number;
  clockOffsetMs: number;
  /** Lines of unparsed but accepted configuration so nothing typed is lost. */
  extra: string[];
}

export function defaultIos(): IosCommon {
  return {
    consoleLogin: false,
    vtyLogin: "none",
    vtyTransport: "all",
    users: [],
    passwordEncryption: false,
    sshKeyBits: 0,
    domainLookup: true,
    lldp: true,
    cdp: true,
    logging: { synchronous: false },
    execTimeout: 10,
    clockOffsetMs: 0,
    extra: [],
  };
}

export interface LldpNeighbor {
  device: string;
  localPort: string;
  remotePort: string;
  model: string;
  capabilities: string;
  ip?: string;
  time: number;
}

export abstract class IosDevice extends Device {
  // Physical labels survive config reloads, but never redirect a native port.
  readonly importedPorts = new Map<string, string>();

  loadPortNames(mapping: unknown) {
    this.importedPorts.clear();
    if (!mapping || typeof mapping !== "object") return;
    const seen = new Set<string>();
    for (const [target, original] of Object.entries(mapping)) {
      if (typeof original !== "string" || !/^(?:(?:Fast|Gigabit|TenGigabit)?Ethernet|Serial)\d{1,3}(?:\/\d{1,3}){0,2}$/.test(original) ||
          this.port(original) || this.port(target)?.name !== target ||
          target.startsWith("Serial") !== original.startsWith("Serial")) continue;
      if (seen.has(original)) this.importedPorts.delete(original);
      else this.importedPorts.set(original, target);
      seen.add(original);
    }
  }

  ios: IosCommon = defaultIos();
  startup?: DeviceConfig;
  neighbors = new Map<string, LldpNeighbor>();
  bootTime = 0;
  abstract readonly capabilities: string;
  /** Messages for the CLI (link up/down etc.). */
  lastLinkState = new Map<string, boolean>();

  override start() {
    this.bootTime = this.net?.time ?? 0;
    this.every(30000, () => this.sendLldp(), 500);
  }

  override stop() {
    this.neighbors.clear();
  }

  mgmtIp(): string | undefined {
    return undefined;
  }

  /** Native VLAN of a trunk port (switches), advertised like CDP does. */
  trunkNative(_p: Port): number | undefined {
    return undefined;
  }

  sendLldp() {
    if (!this.ios.lldp && !this.ios.cdp) return;
    for (const p of this.ports) {
      if (!p.isUp || p.media === "console") continue;
      const pdu: LldpPdu = {
        kind: "lldp",
        systemName: this.hostname,
        portId: p.name,
        model: this.model,
        capabilities: this.capabilities,
        mgmtIp: this.mgmtIp(),
        duplex: p.media === "copper" ? p.oper.duplex : undefined,
        nativeVlan: this.trunkNative(p),
      };
      this.send(p, { uid: nextUid(), src: p.mac, dst: LLDP_MAC, type: "lldp", payload: pdu });
    }
    const now = this.net?.time ?? 0;
    for (const [k, n] of this.neighbors) if (now - n.time > 120000) this.neighbors.delete(k);
  }

  handleLldp(port: Port, frame: EthernetFrame): boolean {
    if (frame.type !== "lldp" || frame.payload.kind !== "lldp") return false;
    const p = frame.payload;
    this.neighbors.set(port.name, {
      device: p.systemName,
      localPort: port.name,
      remotePort: p.portId,
      model: p.model,
      capabilities: p.capabilities,
      ip: p.mgmtIp,
      time: this.net?.time ?? 0,
    });
    if (this.ios.cdp) {
      if (p.duplex && port.media === "copper" && p.duplex !== port.oper.duplex)
        this.log(`%CDP-4-DUPLEX_MISMATCH: duplex mismatch discovered on ${port.name} (not ${p.duplex === "full" ? "full" : "half"} duplex), with ${p.systemName} ${p.portId} (${p.duplex} duplex).`);
      const mine = this.trunkNative(port);
      if (p.nativeVlan !== undefined && mine !== undefined && p.nativeVlan !== mine)
        this.log(`%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on ${port.name} (${mine}), with ${p.systemName} ${p.portId} (${p.nativeVlan}).`);
    }
    return true;
  }

  /** Logs IOS-style link change messages. */
  override onLinkChange(port: Port) {
    const up = port.isUp;
    const prev = this.lastLinkState.get(port.name);
    if (prev === up) return;
    this.lastLinkState.set(port.name, up);
    if (prev === undefined && !up) return;
    this.log(`%LINK-5-CHANGED: Interface ${port.name}, changed state to ${up ? "up" : port.adminUp ? "down" : "administratively down"}`);
    this.schedule(up ? 1000 : 1, () => {
      this.log(`%LINEPROTO-5-UPDOWN: Line protocol on Interface ${port.name}, changed state to ${up ? "up" : "down"}`);
    });
    if (!up) this.neighbors.delete(port.name);
    else this.schedule(1500, () => this.sendLldp());
  }

  abstract serializeRunning(): DeviceConfig;
  abstract loadRunning(cfg: DeviceConfig): void;
  /** Restores factory defaults (without startup config). */
  abstract factoryReset(): void;

  override serialize(): DeviceConfig {
    return {
      running: this.serializeRunning(), startup: this.startup ? structuredClone(this.startup) : undefined,
      ...(this.importedPorts.size ? { physicalPorts: Object.fromEntries([...this.importedPorts].map(([label, target]) => [target, label])) } : {}),
    };
  }

  override load(cfg: DeviceConfig) {
    if (cfg.running) this.loadRunning(cfg.running as DeviceConfig);
    this.loadPortNames(cfg.physicalPorts);
    this.startup = cfg.startup ? structuredClone(cfg.startup as DeviceConfig) : undefined;
  }

  saveStartup() {
    this.startup = structuredClone(this.serializeRunning());
  }

  eraseStartup() {
    this.startup = undefined;
  }

  reload() {
    this.stop();
    this.net?.clearOwner(this.id);
    this.factoryReset();
    if (this.startup) this.loadRunning(structuredClone(this.startup));
    this.lastLinkState.clear();
    this.start();
    for (const p of this.ports) if (p.link) this.net?.linkChanged(p.link);
  }

  /** IP stack used for management traffic (syslog). */
  get mgmtStack(): { sendUdp(dst: string, sp: number, dp: number, data: { kind: "syslog"; severity: number; text: string }): unknown } | undefined {
    return (this as unknown as { stack?: never }).stack;
  }

  override log(text: string) {
    super.log(text);
    if (text.startsWith("%")) this.syslog(text);
  }

  /** Sends a syslog message (UDP 514) to the configured logging host. */
  syslog(text: string) {
    const host = this.ios.logging.host;
    if (!host || !this.net || !this.powered) return;
    const sev = Number(/^%[A-Z0-9_]+-(\d)-/.exec(text)?.[1] ?? 6);
    // Sent after the current event so link-change logs go out once routing has settled.
    this.schedule(5, () => this.mgmtStack?.sendUdp(host, 514, 514, { kind: "syslog", severity: sev, text: `${this.hostname}: ${text}` }));
  }
}

export function isBroadcastOrMulticast(mac: string) {
  return mac === BROADCAST_MAC || (parseInt(mac.slice(0, 2), 16) & 1) === 1;
}
