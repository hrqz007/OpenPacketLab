// Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
// SPDX-License-Identifier: Apache-2.0
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdirSync, writeFileSync } from "node:fs";
const here = dirname(fileURLToPath(import.meta.url));
const escape = (x) =>
  String(x ?? "—").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
function table(headers, rows) {
  if (!rows.length) return "<p class='muted'>没有可供核验的记录。</p>";
  const cells = (r, tag) => "<tr>" + r.map((c) => "<" + tag + ">" + escape(c) + "</" + tag + ">").join("") + "</tr>";
  return (
    "<div tabindex='0'><table><thead>" +
    cells(headers, "th") +
    "</thead><tbody>" +
    rows.map((r) => cells(r, "td")).join("") +
    "</tbody></table></div>"
  );
}
const profiles = {
  saved: "按存档仿真",
  restore: "按网关和 DNS 线索单独恢复 DHCP",
  hypothesis: "试验有冲突的 DHCP 客户端记录",
  "cold-arp": "试验三层交换机解析 ARP 时丢弃首包",
};
const issues = {
  "unsupported-option": "存在未支持的命令",
  "missing-vip": "缺少虚拟地址",
  "no-interface-address": "接口缺地址或掩码",
  "no-live-peer": "未见存活的对端",
  "vip-equals-local": "虚拟地址与本机地址相同",
  "interface-down": "接口未开启或链路未就绪",
  "version-group": "组号与版本不符",
  "invalid-vip-subnet": "虚拟地址无效或不在本子网",
  "unresolved-track": "跟踪接口无法匹配",
  "version-mismatch": "同组 Hello 的版本不同",
  "vip-mismatch": "同组 Hello 的虚拟地址不同",
  "group-mismatch": "相同虚拟地址使用了不同组号",
  "duplicate-interface-address": "不同发送端使用相同的接口地址",
  "timer-mismatch": "Hello 或保持时间不同，需核对",
  "no-members": "未导入成员口",
  "no-active-members": "没有转发成员",
  "single-member": "仅配置一个成员",
  "logical-shutdown": "逻辑口已关闭",
  "degraded": "部分成员未入组",
  "mode-mismatch": "两端工作模式不同",
  "native-vlan-mismatch": "两端本征 VLAN 不同",
  "trunk-allowed-mismatch": "两端允许的 VLAN 范围不同",
  "access-vlan-mismatch": "两端接入 VLAN 不同",
  "not connected": "未接线",
  "device powered off": "设备断电",
  "physical port disabled": "物理口关闭",
  "incompatible media or cabling": "介质或接线不兼容",
  "speed mismatch": "速率不匹配",
  "physical port unavailable": "物理口不可用",
  "missing partner": "未找到对端聚合组",
  "logical interface disabled": "逻辑口关闭",
  "channel mode unknown": "协商模式不明",
  "mixed protocols": "组内协议或模式不统一",
  "requires full duplex": "需全双工",
  "routed member mismatch": "成员口三层设置不一致",
  "switchport mode mismatch": "成员交换模式不一致",
  "trunk VLAN mismatch": "成员中继 VLAN 设置不一致",
  "access VLAN mismatch": "成员接入 VLAN 设置不一致",
  "mixed speeds": "组内成员速率不一致",
  "multiple partners or partner groups": "连向不同设备或聚合组",
  "incompatible negotiation modes": "两端协商模式不兼容",
  "waiting for partner": "等待对端协商",
  "member limit exceeded": "超过成员上限",
};
function issueLabel(code) {
  if (code?.startsWith("peer: ")) return "对端" + issueLabel(code.slice(6));
  return issues[code] ?? code;
}
const yn = (v) => (v ? "有" : "未观察到");
function page(x) {
  const s = x.source,
    i = x.imported;
  let h =
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;;style-src &apos;unsafe-inline&apos;"><title>网络问辩 · 网络仿真记录</title><style>body{margin:auto;max-width:1080px;background:#f4f8fa;color:#17354b;font:16px/1.75 system-ui,"Microsoft YaHei",sans-serif;padding:26px 5%}header{border-top:5px solid #078374;padding-top:16px}b,summary{color:#006a60}summary{cursor:pointer;margin:14px 0}h1{font-size:30px;margin:10px 0}h2{font-size:21px;margin:30px 0 10px}aside{background:#fff2db;border-left:4px solid #c0791a;padding:13px 20px}div{overflow:auto;border:1px solid #d6e2e9;border-radius:9px}table{border-collapse:collapse;white-space:nowrap;text-align:left;width:100%;background:white;font-size:15px}th,td{padding:9px 14px;border-bottom:1px solid #dee9ec}th{background:#dff0ed}.muted,footer{color:#536a7b;font-size:14px}footer{border-top:1px solid #d4dee4;margin-top:32px;padding-top:14px}small{overflow-wrap:anywhere} @media print{body{background:white}div{overflow:visible}table{white-space:normal;font-size:10pt}td,th{padding:4px}tr{break-inside:avoid}}</style></head><body>';
  h +=
    "<header><b>网络问辩　/　OpenPacketLab 教学分支</b><h1>" +
    escape(profiles[x.profile]) +
    "</h1>存档版本 " +
    escape(s.version) +
    "　·　种子 " +
    x.seed +
    "　·　路由采样至 " +
    Math.floor(x.clock.times.at(-1).ms / 1000) +
    " 秒</header>";
  h +=
    "<p>" +
    (x.clock.truncated ? "仿真提前终止。" : x.clock.stable ? "末三次路由采样一致。" : "末三次路由采样有差异。") +
    "服务检查在路由采样后进行。设备 ptN 按存档顺序从 0 编号，同一报告中的同一地址使用一致的 A 代号。</p>";
  h +=
    "<aside>独立仿真记录，未经 Cisco Packet Tracer 运行核对。" +
    (x.profile === "saved" ? "" : "本次额外条件只用于解释差异。") +
    "不能直接据此给学生评分。</aside>";
  h +=
    "<h2>01　导入范围</h2>" +
    table(
      ["对象", "物理连线", "链路开启", "部分建模的设备", "不参与转发的基础设施", "未支持的命令"],
      [
        [
          i.devices + " / " + s.devices,
          i.links + " / " + s.links,
          i.active,
          i.boundary.length,
          i.infrastructureOnly,
          i.unsupported,
        ],
      ],
    );
  h +=
    "<p>无线按存档参数模拟，不预测射频覆盖。防火墙仅核对受支持的 DHCP 中继。使用型号自动交叉默认值的交换机共 " +
    i.modelMdix +
    " 台。导入器报错数按指令统计，包含模拟器尚未支持的功能。</p>";
  if (i.boundary.length || i.missing.length)
    h +=
      "<details><summary>查看部分建模或未进入仿真的设备</summary>" +
      table(
        ["设备", "范围"],
        [
          ...i.boundary.map((b) => [b.device, b.kind === "ap" ? "无线设备，按关联条件建模" : "防火墙，按中继条件建模"]),
          ...i.missing.map((k) => [k, "未进入仿真"]),
        ],
      ) +
      "</details>";
  const routes = x.routes.filter((t) => t.forwarding);
  h +=
    "<h2>02　路由表</h2>" +
    table(
      ["设备", "目标网段数", "路径数", "OSPF", "RIP", "默认路由"],
      routes.map((t) => [
        t.device,
        new Set(t.routes.map((p) => p.destination)).size,
        t.routes.length,
        t.routes.filter((p) => p.code === "O").length,
        t.routes.filter((p) => p.code === "R").length,
        yn(t.routes.some((p) => p.destination.endsWith("/0"))),
      ]),
    );
  if (routes.length)
    h +=
      "<details><summary>逐条核对路由来源和下一跳</summary>" +
      table(
        ["设备", "协议", "目的网段", "下一跳", "出接口", "管理距离", "度量值"],
        routes.flatMap((t) =>
          t.routes.map((p) => [t.device, p.code + p.subtype, p.destination, p.via || "—", p.out, p.ad, p.metric]),
        ),
      ) +
      "</details>";
  if (x.ospf?.length) {
    const reasons = {
      area: "区域不一致", mask: "广播网掩码不同", subnet: "收发接口不在同一子网",
      timers: "Hello 或失效时间不同", duplicateRouterId: "Router ID 重复",
    };
    h += "<h3>OSPF 邻接与等价路径</h3>" +
      table(["设备", "匹配接口", "被动接口", "FULL 邻接", "不同对端 ID", "等价路径上限", "不匹配的对端接口"],
        x.ospf.map(d => [d.device, d.matchingInterfaces, d.passiveInterfaces, d.full, d.distinctPeers,
          d.limit + (d.limitSource === "configured" ? "（已配置）" : "（教学默认）"),
          Object.values(d.rejections).reduce((sum, n) => sum + n, 0)]));
    const bad = x.ospf.flatMap(d => d.rejectedPeers.map(p => [d.device, p.sourcePort ?? p.iface, p.peerDevice,
      p.peerSourcePort ?? p.peerIface, reasons[p.reason]]));
    if (bad.length) h += "<p>以下接口收到不匹配的 Hello。请核对两端配置，每台最多列出 16 条。</p>" +
      table(["接收方", "本端接口", "发送方", "对端接口", "需复核"], bad);
    const groups = x.ospf.flatMap(d => d.groups.map(g => [d.device, g.destination, g.metric,
      g.candidates, g.selected, g.installed]));
    if (groups.length) h += "<p>等价下一跳先受进程上限限制，再与静态路由等竞争入表。多个 VLAN 可能指向同一台设备，路径数不能直接当作独立冗余链路数。</p>" +
      table(["设备", "目的网段", "度量值", "等价候选", "进程选中", "路由表安装"], groups);
    if (i.rejected.ospf || x.ospf.some(d => d.areas > 1))
      h += "<aside>检测到跨区域配置或未支持的 OSPF 命令，请回到原工程核对路由表和邻接。</aside>";
  }
  const svc = x.services;
  h += "<h2>03　DHCP 自动取址</h2>";
  if (i.clientFlags.length)
    h +=
      "<aside>自动取址标记与客户端记录有冲突的终端有 " +
      escape(i.clientFlags.join("、")) +
      "。" +
      (x.profile === "restore" ? "已单独尝试恢复与地址池网关和 DNS 同时吻合的终端，结果仅供核验。"
        : x.profile === "hypothesis" ? "已在独立副本尝试取址，不能当作原存档成功。" : "本次未更改这些终端的取址方式。") +
      "</aside>";
  if (!svc || svc.limited) h += "<aside>部分服务探针未完成，结果有限。</aside>";
  if (svc) {
    const d = svc.dhcp;
    h +=
      "<p>核对到 " +
      d.verified +
      " 条与服务端相符的租约，共检查 " +
      d.clients +
      " 个启用取址的终端，其中 " + d.incomplete + " 个条件不足。</p>";
    if (x.clock.times.every((t) => Number.isInteger(t.clientLeases))) {
      h += "<p>各次采样的客户端租约数（与最终服务端核验分开统计）</p>" +
        table(x.clock.times.map((t) => t.ms / 1000 + " 秒"), [x.clock.times.map((t) => t.clientLeases)]);
    }
    if (i.wireless?.length) {
      const labels = {bridged: "模拟桥接", local: "本地地址池", "powered-off": "未通电或端口关闭",
        "no-match": "未匹配接入点", incompatible: "接入安全配置不一致", ambiguous: "接入点不唯一", unsupported: "条件未覆盖"};
      h += table(["终端", "接入设备", "无线条件", "存档有匹配租约"],
        i.wireless.map(w => [w.device, w.ap, labels[w.state], w.savedLease ? "有" : "未核实"]));
    }
    if (i.asaDhcp?.length) h += table(["防火墙", "中继范围", "转发报文数", "拒绝报文数"],
      i.asaDhcp.map(a => [a.device, a.status === "modeled" ? "DHCP 双区中继" : "未覆盖",
        a.status === "modeled" ? a.forwarded : "—", a.status === "modeled" ? a.denied : "—"]));
    if (d.inferred) h += "<p>根据配置推断并尝试恢复的 " + d.inferred + " 个终端中，" +
      d.inferredVerified + " 个同时满足租约两端相符、网关和 DNS 与原记录一致，且未观察到地址冲突。</p>";
    if (d.boundaryLimited) h += "<aside>有 " + d.boundaryLimited +
      " 个终端的中继报文指向的服务器与终端之间隔着未仿真的设备。请在原工程检查中继、路由和访问策略。</aside>";
    h += table(
      ["终端", "取址依据", "服务端", "地址", "状态", "最近一次客户端交互"],
      d.probes.map((p) => [
        p.device,
        p.inferred ? "网关与 DNS" : i.clientFlags.includes(p.device) ? "试验假设" : "存档启用",
        p.server,
        p.ip,
        p.conflict ? "地址冲突" : p.optionsMatch === false ? "返回选项与存档不符" : p.boundaryLimited ? "中继路径受限" :
          { verified: "两端相符", bound: "仅终端租约", unbound: "未取得租约", incomplete: "条件不足" }[p.status],
        p.exchange.join(" → ") || "—",
      ]),
    );
    h +=
      "<h2>04　NAT 与回包</h2><p>一次 ICMP 测试最多尝试 5 次。要分别核对每次转换和回包，HTTP 响应不能证明网页内容符合设计。</p>";
    h += table(
      ["端点", "出口", "协议", "发送序号", "观察到转换", "回复", "丢包事件"],
      svc.nat.probes.flatMap((p) =>
        (p.protocol === "icmp" ? p.echoes : [p]).map((e) => [
          p.source + " → " + p.target,
          p.device,
          p.protocol,
          e.seq ?? "—",
          yn(e.translated),
          yn(e.reply),
          e.observedDrops?.map((t) => t.device + " " + t.cause).join(" / ") || "—",
        ]),
      ),
    );
  }
  h += "<h2>05　HSRP 网关冗余</h2><p>本次仅观察当前角色。对端数量为零时，单机 Active 无法证明冗余有效。</p>";
  if (x.standbyIssues.length)
    h += table(
      ["设备", "接口", "组", "需复核"],
      x.standbyIssues.map((q) => [q.device, q.sourcePort ?? q.name, q.group, issueLabel(q.issue)]),
    );
  h += table(
    ["设备", "接口", "组", "虚拟地址", "角色", "有效优先级", "对端", "Hello 数", "冲突报文"],
    x.hsrp.map((q) => [q.device, q.sourcePort ?? q.name, q.group, q.vip, q.role, q.priority, q.peers, q.received, q.mismatches]),
  );
  const tracked = x.hsrp.flatMap(q => q.tracking.map(t =>
    [q.device, q.sourcePort ?? q.name, q.group, t.sourcePort ?? t.iface, t.up ? "开启" : "不可用", t.decrement, q.configuredPriority, q.priority]));
  if (tracked.length) h += table(["设备", "接口", "组", "跟踪接口", "状态", "降低值", "配置优先级", "有效优先级"], tracked);
  h +=
    "<h2>06　链路聚合</h2>" +
    table(
      ["设备", "组", "模式", "类型", "逻辑口", "成员状态", "需复核"],
      x.channels.map((c) => [
        c.device,
        c.group,
        c.protocol === "-" ? "静态" : c.protocol === "unknown" ? "未确定" : c.protocol,
        c.routed ? "三层" : "二层",
        c.up ? "开启" : "不可用",
        c.members.map((m) => (m.sourcePort ?? m.port) + " (" + m.state + ")").join(" / ") || "—",
        c.issues.map(issueLabel).join("、") || "—",
      ]),
    );
  h += "<p>P 表示已入组，H 表示 LACP 热备，s 表示挂起，D 表示不可用。成员入组与业务 VLAN 连通性分开核验。实际吞吐和故障恢复仍需测试。</p>";
  const members = x.channels.flatMap(c => c.members.map(m =>
    [c.device, c.group, m.sourcePort ?? m.port, m.mode, m.peer, m.peerSourcePort ?? m.peerPort, m.state, issueLabel(m.reason)]));
  if (members.length) h += "<details><summary>两端物理接口与协商记录</summary>" +
    table(["设备", "组", "本端接口", "模式", "对端", "对端接口", "状态", "未入组原因"], members) + "</details>";
  return h + "<footer>Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队</footer></body></html>";
}
try {
  const p = spawnSync(process.execPath, [join(here, "run.mjs"), ...process.argv.slice(2)], {
    timeout: 35000,
    windowsHide: true,
    maxBuffer: 8 * 1024 * 1024,
  });
  if (p.status !== 0) throw Error();
  const x = JSON.parse(p.stdout.toString("utf8"));
  const dir = join(here, "../../reports");
  mkdirSync(dir, { recursive: true });
  const base = join(dir, x.sha256.slice(0, 12) + "-" + Date.now());
  writeFileSync(base + ".json", JSON.stringify(x, null, 2), { flag: "wx" });
  writeFileSync(base + ".html", page(x), { flag: "wx" });
  console.log(base + ".html");
} catch {
  console.error("无法生成报告，请检查工程格式、运行环境与目录写入权限。");
  process.exitCode = 2;
}
