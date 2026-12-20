# 网络问辩 · OpenPacketLab 教学开发分支

本分支从 [OpenPacketLab v0.1.7 的固定提交](https://github.com/Lin8x/OpenPacketLab/tree/38aff47724178091911491c5fc2221f8007c941c) 开始开发。保留 main 作为对照。这里的独立仿真结果用于准备课堂提问，不能替代 Packet Tracer 验收。

## 教学引擎 0.4　无线和中继

- 独立仿真依据同一客户端的四步交换、租约地址与有效服务端绑定进行核实。按 45、120、180、240 秒观察客户端租约变化，启动期自分配地址需等待收敛后重查。多个动态地址在同一池内可能随请求顺序变化。
- 对支持的无线网卡核对电源、接入目标、安全配置和唯一性。符合条件时建立单独计数的虚拟无线链路，模拟透明桥接或隔离的本地 DHCP 服务。无法据此判断射频覆盖、干扰、漫游及外网访问。不会在报告中输出无线认证参数。
- 导入时按工程中的真实桥地址和明确配置优先级的 VLAN 计算独立生成树，最多 64 个实例，其他 VLAN 采用基础模型。逐 VLAN 转发不代表命令行已完整还原设备显示。
- 在明确双区、访问规则和路由条件下支持 ASA 的 IPv4 DHCP 中继，处理双向 UDP 67 报文。其他流量和未知策略仍保持受限。报文计数不能代替客户端数量。
- 只有当前运行结果可以计入核实数。旧租约、推测开启 DHCP 的恢复试验、独立仿真、官方软件实测各自保留。结果不可直接用于扣分。

## 本地运行

Windows x64 便携包解压后双击根目录的“启动仿真.cmd”，或将一份工程拖到上面。reports 目录保留 HTML 和 JSON。开发者用下面的命令构建源码版，要求 Node.js 24。首次安装依赖需要联网，已构建的程序无需联网。

```sh
npm ci --ignore-scripts
npm run teaching:build
node scripts/teaching/report.mjs ./example.pkt
node scripts/teaching/run.mjs ./example.pkt saved 17
node scripts/teaching/run.mjs ./example.pkt restore 17
node scripts/teaching/run.mjs ./example.pkt hypothesis 17
node scripts/teaching/run.mjs ./example.pkt cold-arp 17
```

| 方式 | 用途 |
|---|---|
| saved | 按存档运行，默认不对未明确启用 DHCP 的终端强制取址 |
| restore | 在独立副本中只尝试恢复 `inferredDhcp` 所列终端。原样结果仍需保留 |
| hypothesis | 在独立副本中扩大到 `clientFlags` 中的全部冲突终端，含缺乏网关和 DNS 佐证的情况 |
| cold-arp | 在独立副本中试验三层交换机解析下一跳 ARP 时丢弃待发包，比较每次 ICMP 的差异 |

## DHCP 取址证据

1. `imported.clientFlags` 要求设备已开机、唯一网卡为已开启并接线的有线接口、IPv4 地址和掩码均为空，且唯一 DHCP 客户端映射与接口一致，但没有明确的启用标记。静态地址、部分手工配置、多网卡和断线终端都不参与推断。
2. `imported.inferredDhcp` 还要求主机与端口 DNS 一致、网关记录无冲突，且网关和 DNS 同时匹配已启用地址池，网关为池所在网段的可用地址。该筛选仅决定是否值得另做试验，不能证明学生已启用自动取址。恢复试验必须通过仿真报文获取新租约。
3. `services.dhcp.inferredVerified` 核对客户端和服务端的有效租约、原存档网关与 DNS，排除观察到的地址冲突。`exchange` 记录当前客户端事务，`dora` 限于额外重试窗口。选择服务器及匹配所请求的地址参考 [RFC 2131 §4.3.2](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.3.2)。中继发往远端的 Discover 和直接收到的 ACK 分开观察。
4. `unbound` 表示本次有链路但没有租约，`incomplete` 包括断电、缺少链路、超出预算等情况。若已观测到的所有中继目的都能唯一对应启用的服务器，且到这些服务器的所有物理路径均经过未实现的设备，计入 `boundaryLimited` 和 `incomplete`。这无法断言真实防火墙丢包。请在原工程核对终端取址方式、`show ip dhcp binding`、中继接口及回程路由。
5. 短租约支持 `lease 天 小时 分钟`。按 [RFC 2131 §4.4.5](https://www.rfc-editor.org/rfc/rfc2131.html#section-4.4.5) 的默认时间比例，在租期过半时尝试单播续租，未获响应则在 87.5% 时广播重绑定，过期后停止使用旧地址并重新发现。教学仿真采用固定计时，无随机抖动或服务器自定义 T1、T2。续租的交互可只含 Request 和 ACK。

## 智能体接口

以仓库根目录为工作目录，将本地工程作为二进制标准输入交给 run.mjs。默认随机种子为 17。宿主程序负责用户授权、并发限制、队列和任务时限。此接口没有调用语言模型。

```python
import asyncio
import hashlib
import json

async def run_lab(pkt: bytes):
    if not 0 < len(pkt) <= 8 * 1024 * 1024:
        raise ValueError("文件大小超限")
    proc = await asyncio.create_subprocess_exec(
        "node", "scripts/teaching/run.mjs", "-", "saved", "17",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    data, _ = await proc.communicate(pkt)
    if proc.returncode:
        raise RuntimeError("无法完成仿真，请在原模拟器复查")
    result = json.loads(data)
    if (result["sha256"] != hashlib.sha256(pkt).hexdigest()
            or result["schema"] != "opl-teaching/1"
            or result["officialRuntime"] is not False
            or result["gradeAllowed"] is not False):
        raise ValueError("证据来源不一致")
    return result
```

设备 ptN 按存档顺序从零编号。地址代号 A 仅在同一次报告内可比较。工程指纹留在本地。模型只需与课程问题有关的少量字段。不要向模型提供原作品或 evaluate.ts 内部含地址的结果，不要提交学生作品。

- 每次重建独立网络，按 45、120、180、240 秒采样。candidates 是 OSPF 可选路径，routes 是已安装路径。末三次采样一致也可能是一张空表。
- 路由采样后执行 DHCP 与出口测试。DHCP 对照客户租约和服务器绑定，逐台列出启用取址的终端，分时统计和服务端核对分别展示。NAT 最多 6 个探针，每个出口最多尝试 3 个源。ICMP 最多发送 5 次，逐次记录转换和回复。txDevices 和 observedDrops 可能包含洪泛旁支，不能直接推断唯一转发路径。HTTP 成功不能证明网页内容正确。
- 先看 imported、clock.truncated、services.limited 和 standbyIssues。样本有缺失、命令不支持或结果冲突时，应标记为待核验。比较假设试验时保留原样结果。达到上限或进程失败只能记录为未完成。
- 工具限制为 8 MiB、512 台设备及 512 条连线。最多处理 250000 个路由采样事件，服务探针独立限时、限事件数。子进程限制 30 秒、384 MiB 老生代堆。线上服务应另设多租户隔离及资源配额。

## 运行模型与限制

1. 恢复扩展串口、DCE 端、接口状态、VLAN、三层交换机 DHCP 池、服务器 DHCP 开关与地址范围。无线桥接和 ASA 仅支持本文明确列出的条件。未仿真电源设备或实现 DHCP Snooping。HTTP 内容为模拟页面。
2. OSPF 支持接口和进程两种启用方式、邻接参数校验、等价路径分阶段统计及外部默认路由 E2。详见 [OSPF 观察与判读](ospf-teaching.md)。RIP 维护多下一跳与失效更新。NAT 分别验证源地址改写、匹配的动态表项及返回结果。
3. HSRP 采用虚拟网络内的 UDP Hello，按版本、组、优先级、抢占和保持时间进行教学选举，支持虚拟 MAC、虚拟地址 ARP 与接口跟踪。未实现完整的二进制协议、认证和毫秒级计时。单机 Active 不足以证明冗余。参考 [Cisco HSRP 文档](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/network-services/network-services/m_fhp-hsrp-0.html)。
4. 静态及动态聚合使用独立逻辑口。协商和负载选择采用教学简化，详见 [EtherChannel 说明](etherchannel-teaching.md)。部分交换机型号默认启用自动交叉，需要自动速率和双工，参考 [Catalyst 3560 接口指南](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3560/software/release/15-0_2_se/configuration/guide/scg3560/swint.pdf#page=30)。

## 网关冗余与聚合的交叉核查

对 HSRP，先查 `standbyIssues`，再看同一广播域内各组的角色及收到的 Hello 数量。只有收到对应报文后才报告对端组号、版本、虚拟地址、计时器或接口地址冲突。冲突提示在报文保持时间后失效，累计冲突报文计数保留。计时器差异只作为复核线索。两个相互隔离的广播域可以合法地重复使用组号。

同一组可以用多条 `standby 7 track` 跟踪不同接口。采用 [Cisco 路由器 HSRP 跟踪示例](https://www.cisco.com/c/en/us/support/docs/ip/hot-standby-router-protocol-hsrp/9234-hsrpguidetoc.html) 的累计规则，未指定的降低值按每口 10 计算。部分平台的默认行为有差异，建议明确填写降低值。可用 `tracking`、`configuredPriority` 和 `priority` 核对失效的上联以及实际参选优先级。接口在线也可能没有通往目的网段的路由，应同时检查备用网关的路由表。

聚合接口的 `issues` 描述成员缺失、降级或两端接口模式及 VLAN 差异。注意区分未接线、挂起、LACP 热备和正常转发。源工程接口优先使用 `sourcePort` 和 `peerSourcePort`，没有明确映射时，仿真接口名需回到原工程核实。动态聚合采用教学规则，不能仅凭逻辑口开启就判定故障切换或业务可达。

## 检查与许可

运行 `npm run check`、`npm test`、`npm run build`、`npm run teaching:build` 和 `npm run teaching:browser`。仓库只提供合成测试。真实课堂项目和命令摘录保留在教师本地。

继承的 OpenPacketLab 文件遵循 Apache-2.0 与上游 NOTICE。课程团队独立编写的教学探针、DHCP 监听模块与对应测试按文件头所示的 [MITNC-1.0 许可](../scripts/teaching/PROBES-LICENSE) 提供。分发浏览器模块时一并保留 LICENSE、NOTICE 和 PROBES-LICENSE。

Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队

## 网络问辩浏览器模块

执行 `npm run teaching:browser` 生成 `.teaching-build/opl.js`。仅在可终止的浏览器工作线程内调用。宿主先校验工程和数量上限，再将已经解码的工程 XML 交给模块。每项实验都在独立的仿真副本中进行，原工程保持不变。

| 接口 | 用途 | 如何解读 |
| --- | --- | --- |
| `runTeachingLab(xml, "saved")` | 按保存的配置建立基线 | 先检查 `clock.stable` 和 `clock.truncated`。`restore` 单独用于对照推断的 DHCP 设置。 |
| `runTeachingPat(xml, saved)` | 在副本中撤掉单条出口地址复用规则 | 比较同一对终端的 ICMP 和 HTTP 回包。撤掉转换后仍能收到回包，说明该样本还存在其他可达条件。 |
| `runTeachingFaults(xml)` | 自动抽样检查上联中断和恢复 | `faultScope` 标明样本和覆盖范围。没有合适样本时不能判定冗余有效。 |
| `runDesignFault(xml, request)` | 隔离指定设备或链路，复测业务 | 分开查看原有故障、中断时新增的损失和恢复结果。`partial` 或 `unsupported` 需要补充验证。 |
| `runTeachingRepair(xml, trial)` | 在副本里执行限定范围内的配置并复测 | 只有目标通过且原来成功的抽测业务没有退化时才返回 `passed: true`。结果仅覆盖抽测路径。 |

### 避免混用不同工程的证据

```js
const saved = runTeachingLab(xml, "saved");
const pat = runTeachingPat(xml, saved);
```

PAT 对照必须在同一个工作线程中传入同一份 XML 和原始 `saved` 返回对象。换工程、复制对象、改用 `restore` 或证据不足时返回 `undefined`。即使路由表相同，外部服务器的默认网关也可能不同，混用会误判回程故障。

`access` 中的认证与 VPN 结果只表示教学模型覆盖的配置条件、模拟路径和样本。无法据此宣称实际设备已完成认证、协商或加密。

原始结果含私有地址。宿主应在本地转换设备代号、限制样本数量并校验字段，禁止将原始工程和结果直接提交给 AI。结束实验后释放基线对象并终止工作线程。仿真失败时保留静态材料，不能将缺少测试结果解释为配置失败。
