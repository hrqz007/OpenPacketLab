# EtherChannel teaching model

This branch simulates a switch bundle as one logical interface. Its physical
members remain independent cables with their own state and traffic counters.
A group number is local to one switch. The opposite end may use a different
number. In the example below, both switches use their first two Fast Ethernet
ports.

| Lab switch A | Lab switch B |
|---|---|
| `interface range fa0/1 - 2` | `interface range fa0/1 - 2` |
| `channel-group 1 mode active` | `channel-group 2 mode passive` |
| `exit` | `exit` |
| `interface port-channel 1` | `interface port-channel 2` |
| `switchport mode trunk` | `switchport mode trunk` |
| `end` | `end` |
| `show etherchannel summary` | `show etherchannel summary` |

## Short verification exercise

1. Connect the two pairs of ports with compatible cables. Connect a PC on
   Fa0/3 of each switch. Use 192.0.2.10/24 and 192.0.2.11/24 on the PCs.
   Leave Fa0/3 in the default access VLAN.
2. Run the commands in global configuration mode. After negotiation, look for
   Po1(SU) and Po2(SU), each with two (P) members. Check both ends.
3. Allow the spanning tree to converge. Use `show spanning-tree` to verify
   that the bundle forwards as one bridge port. Membership alone does not
   establish end-to-end connectivity.
4. Ping between the PCs. Use the simulation event list to identify the
   physical link carrying an echo request. Disconnect that link and ping
   again. One member should now be (D), the other (P), and the bundle should
   remain in use. Removing both cables takes this path down.
5. Reconnect the cables. Change both sides to passive mode and wait for
   convergence. No initiator remains. Compare the suspended members with the
   earlier physical disconnection.

## What is modeled

- Static **on/on** uses partner and cabling checks without negotiation frames.
- **LACP** uses active/active or active/passive. **PAgP** uses desirable/desirable
  or desirable/auto. These teaching modes exchange discovery and response
  frames over each virtual link. A handshake must succeed in both directions.
  The model uses a two-second polling period and checks a three-period
  timeout at each poll. Timers run in simulated time.
- This teaching profile uses up to eight forwarding members. A ninth
  compatible LACP member can remain in hot standby (H). Up to eight standby
  members can take the place of a failed forwarding member. Both ends rank
  the same wires using the lower `lacp system-priority`, the teaching
  chassis MAC, `lacp port-priority` on the selected switch, then physical
  port number. A generated chassis MAC may produce a different tie-break
  from a real switch. The profile follows the [Catalyst 2960 EtherChannel
  guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960/software/release/15-2_3_e/consolidated_guide/b_1523e_2960p_2960c_cg/m_1522e_layer2_etherchanl_2960_2960s_cg.html).
- Port-channel status, membership and traffic compatibility are separate
  observations. A trunk can have two forwarding members while its peers
  allow different VLANs. Inspect the affected VLAN and test that path.
  An empty logical interface may simply be unused. In particular, no
  members does not imply mixed protocols.
- Members must reach one partner switch and one partner group. The model
  checks configured modes, local consistency, speed and full duplex. It
  suspends incompatible members conservatively. Mixed speeds or partners can
  suspend the entire group. A saved group without a known mode stays suspended.
- A switched bundle participates in STP and MAC learning as one port. A
  multilayer switch can instead use `no switchport` and assign an IP address
  to the logical interface. Its connected route lasts while the bundle is up.
- A deterministic hash of the ordered source and destination IP addresses
  selects the outgoing member. Other frames use source and destination MACs.
  Each frame leaves the group once. Removing a member may remap conversations.
- The default cabling exercises retain the original crossover rules. The
  device setting `cfg.autoMdix` and copper switch interface commands
  `mdix auto` and `no mdix auto` can override them. Either enabled end can
  adapt the simulated copper pair.
- For an imported chassis, saved Gigabit Ethernet port types can establish
  that a simulated SFP slot represents a copper port. The importer keeps
  the cable unchanged. The report includes unambiguous source port names
  and peer interfaces to look up in the original project. Hosts with a
  single wired interface use its saved unicast MAC in the virtual lab,
  preserving sticky port security. Neither the MAC nor the source file
  belongs in the public simulation report.

## Limits and regression tests

The discovery frames, partner checks, timers and flow hash are abstractions.
This model does not implement the complete IEEE or Cisco protocols, hardware
hash algorithms, cross-stack aggregation, hardware throughput, or precise
loss and failover timing. Port numbers and physical speeds can also change
when a project is mapped to the simulated switch model. The summary and
fault exercises describe this simulation only.

Run `npm test -- tests/channel.test.ts tests/cheatsheet.test.ts` from the
repository root. The tests use synthetic devices and addresses.

For the real platform's terminology and constraints, see the
[Cisco IOS XE EtherChannel configuration guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/lyr2-fwd/etherchannel/etherchannel-configuration-guide/etherchannels.html).
