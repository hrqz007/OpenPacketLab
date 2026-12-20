# 网络问辩 · OpenPacketLab 教学开发分支

本分支从 [OpenPacketLab v0.1.7 的固定提交](https://github.com/Lin8x/OpenPacketLab/tree/38aff47724178091911491c5fc2221f8007c941c) 开始开发。保留 main 作为对照。这里的独立仿真结果用于准备课堂提问，不能替代 Packet Tracer 验收。

## 本地运行

Windows x64 便携包解压后双击根目录的“启动仿真.cmd”，或将一份工程拖到上面。reports 目录保留 HTML 和 JSON。开发者用下面的命令构建源码版，要求 Node.js 24。首次安装依赖需要联网，已构建的程序无需联网。

```sh
npm ci --ignore-scripts
npm run teaching:build
node scripts/teaching/report.mjs ./example.pkt
node scripts/teaching/run.mjs ./example.pkt saved 17
node scripts/teaching/run.mjs ./example.pkt hypothesis 17
node scripts/teaching/run.mjs ./example.pkt cold-arp 17
```

| 方式 | 用途 |
|---|---|
| saved | 按存档运行，默认不对未明确启用 DHCP 的终端强制取址 |
| hypothesis | 仅对存档中有对应 DHCP 客户端、唯一有线接口已开启且已接线、地址为空但启用标记缺失或冲突的终端尝试取址 |
| cold-arp | 在独立副本中试验三层交换机解析下一跳 ARP 时丢弃待发包，比较每次 ICMP 的差异 |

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
- 路由采样后执行 DHCP 与出口测试。DHCP 对照客户租约和服务器绑定，最多展示 16 台终端。NAT 最多 6 个探针，每个出口最多尝试 3 个源。ICMP 最多发送 5 次，逐次记录转换和回复。txDevices 和 observedDrops 可能包含洪泛旁支，不能直接推断唯一转发路径。HTTP 成功不能证明网页内容正确。
- 先看 imported、clock.truncated、services.limited 和 standbyIssues。样本有缺失、命令不支持或结果冲突时，应标记为待核验。比较假设试验时保留原样结果。达到上限或进程失败只能记录为未完成。
- 工具限制为 8 MiB、512 台设备及 512 条连线。最多处理 250000 个路由采样事件，服务探针独立限时、限事件数。子进程限制 30 秒、384 MiB 老生代堆。线上服务应另设多租户隔离及资源配额。

## 运行模型与限制

1. 恢复扩展串口、DCE 端、接口状态、VLAN、三层交换机 DHCP 池、服务器 DHCP 开关与地址范围。无线接入点、无线路由器和 ASA 仅保留有线边界。未自动创建无线连接、解释防火墙策略、仿真电源设备或实现 DHCP Snooping。HTTP 内容为模拟页面。
2. OSPF 支持等价候选、路径上限及外部默认路由 E2。RIP 维护多下一跳与失效更新。候选过多时，入表路径可能与具体设备及其收敛次序不同。NAT 分别验证源地址改写、匹配的动态表项及返回结果。
3. HSRP 采用虚拟网络内的 UDP Hello，按版本、组、优先级、抢占和保持时间进行教学选举，支持虚拟 MAC、虚拟地址 ARP 与接口跟踪。未实现完整的二进制协议、认证和毫秒级计时。单机 Active 不足以证明冗余。参考 [Cisco HSRP 文档](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/network-services/network-services/m_fhp-hsrp-0.html)。
4. 静态及动态聚合使用独立逻辑口。协商和负载选择采用教学简化，详见 [EtherChannel 说明](etherchannel-teaching.md)。部分交换机型号默认启用自动交叉，需要自动速率和双工，参考 [Catalyst 3560 接口指南](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3560/software/release/15-0_2_se/configuration/guide/scg3560/swint.pdf#page=30)。

## 检查与许可

运行 `npm run check`、`npm test`、`npm run build` 和 `npm run teaching:build`。仓库只提供合成测试。真实课堂项目和命令摘录保留在教师本地。

继承的 OpenPacketLab 文件遵循 Apache-2.0 与上游 NOTICE。探针与对应测试从网络问辩适配，见 [MITNC-1.0 许可](../scripts/teaching/PROBES-LICENSE)。

Copyright (c) 2026 包头师范学院-人工智能科研虚拟教研室、计算机网络课程教学团队
