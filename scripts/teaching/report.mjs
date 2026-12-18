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
};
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
      ["对象", "连线", "链路开启", "仅保留接线的设备", "不参与转发的基础设施", "导入器报错"],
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
    "<p>保留无线设备、防火墙的有线接点，未验证无线关联或防火墙转发。使用型号自动交叉默认值的交换机共 " +
    i.modelMdix +
    " 台。导入器报错数按指令统计，包含模拟器尚未支持的功能。</p>";
  if (i.boundary.length || i.missing.length)
    h +=
      "<details><summary>查看仅保留接线或未进入仿真的设备</summary>" +
      table(
        ["设备", "范围"],
        [
          ...i.boundary.map((b) => [b.device, b.kind === "ap" ? "无线设备的有线接点" : "防火墙的有线接点"]),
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
  const svc = x.services;
  h += "<h2>03　DHCP 自动取址</h2>";
  if (i.clientFlags.length)
    h +=
      "<aside>自动取址标记与客户端记录有冲突的终端有 " +
      escape(i.clientFlags.join("、")) +
      "。" +
      (x.profile === "hypothesis" ? "已在独立副本尝试取址，不能当作原存档成功。" : "仅凭 IP 为空不能认定已开启 DHCP。") +
      "</aside>";
  if (!svc || svc.limited) h += "<aside>部分服务探针未完成，结果有限。</aside>";
  if (svc) {
    const d = svc.dhcp;
    h +=
      "<p>核对到 " +
      d.verified +
      " 条与服务端相符的租约，共检查 " +
      d.clients +
      " 个启用取址的终端。以下最多列出 16 条，重试记录为空可能已有租约。</p>";
    h += table(
      ["终端", "服务端", "地址", "状态", "重试窗口报文"],
      d.probes.map((p) => [
        p.device,
        p.server,
        p.ip,
        { verified: "两端相符", bound: "仅终端租约", unbound: "未取得租约", incomplete: "条件不足" }[p.status],
        p.dora.join(" → ") || "—",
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
      x.standbyIssues.map((q) => [q.device, q.name, q.group, issues[q.issue] ?? q.issue]),
    );
  h += table(
    ["设备", "接口", "组", "虚拟地址", "角色", "有效优先级", "对端", "Hello 数", "冲突报文"],
    x.hsrp.map((q) => [q.device, q.name, q.group, q.vip, q.role, q.priority, q.peers, q.received, q.mismatches]),
  );
  h +=
    "<h2>06　链路聚合</h2>" +
    table(
      ["设备", "组", "模式", "类型", "逻辑口", "成员状态"],
      x.channels.map((c) => [
        c.device,
        c.group,
        c.protocol === "-" ? "静态" : c.protocol,
        c.routed ? "三层" : "二层",
        c.up ? "开启" : "不可用",
        c.members.map((m) => m.port + " (" + m.state + ")").join(" / "),
      ]),
    );
  h += "<p>P 表示已入组，s 表示挂起，D 表示不可用。动态协商采用教学模型。实际吞吐和故障恢复仍需测试。</p>";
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
