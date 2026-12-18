# OSPF 观察与判读

教学引擎单独采集邻接和路由。两台设备能相互 ping 通时，仍应检查备用链路上是否建立了邻接。一个交换机可以经多个 VLAN 同时与同一对端互联，这些邻接可能共用一根上行线。

## 从配置到路由

1. 只对运行中且启用 IP 路由的设备计算 OSPF。接口需具备可用地址、掩码和链路。接口级 `ip ospf 1 area 0` 优先于进程内的 `network`。同一进程可设 `passive-interface default`，再用 `no passive-interface` 放开互联接口。被动接口的网段仍可发布。
2. 比较同一链路两侧的区域、广播网掩码和网段、Hello 及 Dead 时间，直接对端的 Router ID 也不能与本机相同。物理点对点串口不要求 Hello 掩码相同。进程号在本机有意义，两端可以不同。见 [RFC 2328 §10.5](https://www.rfc-editor.org/rfc/rfc2328.html#section-10.5)。
3. 显式 `ip ospf cost` 优先。否则通过参考带宽和接口的 `bandwidth` 或工作速率求开销，限制到 1–65535。原工程中能唯一匹配的 FastEthernet 物理口在虚拟千兆机箱中保留 100 Mbps 硬件上限。三层聚合口取已转发成员速率之和。未指定带宽的 SVI 使用教学值 100 Mbps。
4. 每条链路需有对应的反向通告。另一条并行链路的反向通告不能代替待查链路。保留所有最短路径的不同第一跳，再应用 `maximum-paths`。等价且仍有效的现有路径优先保留，按邻接建立先后补位，同时建立时再按地址和接口名排序。更低成本的路径仍然优先。见 [RFC 2328 §16.8](https://www.rfc-editor.org/rfc/rfc2328.html#section-16.8)。

## 读懂 JSON 报告

| 字段 | 含义 |
|---|---|
| `ospf[].matchingInterfaces`、`passiveInterfaces` | 当前匹配的活动接口数，以及其中的被动接口数，含不发送 Hello 的环回口 |
| `full`、`distinctPeers` | FULL 邻接条数、不同对端 Router ID 数。两者都不能直接等同于独立物理链路数 |
| `rejections`、`rejectedPeers` | 最近一个本端失效周期内收到的不匹配 Hello，按接收接口和源地址去重，明细每台最多 16 条。两端可能同时记录同一处问题 |
| `sourcePort`、`peerSourcePort` | 可唯一映射时的原工程物理口。不能唯一定位对端时，省略相关字段。仅有 `iface` 时应对照原工程检查接口名称 |
| `limit`、`limitSource` | 上限来自显式配置或教学默认值 6。未推断特定型号的硬件上限 |
| `groups[]` | 仅列存在多个等价第一跳的前缀。`candidates` 是选路候选数，`selected` 是进程选中的路径数，`installed` 是与静态路由等竞争后实际进入仿真路由表的数量 |

例如，同一网段有 8 条等价候选，进程允许 6 条，若同前缀可达的静态路由管理距离更低，最终 OSPF 入表数可以为 0。先检查当前路由来源，再决定是否追问。官方客户端多次运行可能出现不同的等价下一跳组合。应分别核对前缀、来源、开销、下一跳集合，不能只凭条目数差异判错。

遇到备用链路两端子网不一致时，先在工程副本修正接口地址，再核对该接口的新地址能否匹配本机的 OSPF `network`，或有没有接口级启用命令。若接口不再参与 OSPF，Hello 不匹配提示也可能消失。还要看对应邻接是否为 FULL，并在副本断开主链路后重新查看目标网段、默认路由和回程。这个场景在 [自动化测试](../tests/ospf-evidence.test.ts) 中有独立验证。

引擎使用单进程、单一链路状态数据库和简化的邻接建立流程。未完整模拟多区域汇总、DR/BDR 选举、认证、各类重分发或厂商特定的选路顺序。涉及上述功能、导入不完整或仿真提前结束时，应回到原工程执行 `show ip ospf neighbor`、`show ip protocols`、`show ip route` 和 `show running-config` 复核。
