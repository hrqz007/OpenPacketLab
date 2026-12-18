# Changelog

All notable changes to OpenPacketLab are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Teaching fork
- Preserve supported Packet Tracer interfaces and explicit DHCP evidence. Identify unmodeled wireless and firewall boundaries.
- Simulate equal-cost routing, HSRP elections and link aggregation. Add an isolated teaching runner and per-attempt service observations.
- See [teaching scope and limits](docs/teaching-engine.md) for reproduction steps and limitations.

## [0.1.7] - 2026-12-15

### Added
- A phone layout, used on phones, on tablets held upright and on phones held sideways. The tools sit in a bar along the bottom (Add, Select, Connect, Ping, Note, Area, Delete, Details). The device library and the inspector open as bottom sheets that you can swipe down to close. The File menu opens as an action sheet and includes Diagram Mode. The top bar keeps just the lab name, undo and redo, and Realtime/Simulation.
- Touch gestures on the canvas: drag with one finger to pan and pinch to zoom. Long-press a device, cable, note or area for a menu (Open, Details, Connect a cable, Ping from here, Turn on/off, Duplicate, Delete). Long-press empty canvas to draw a selection box. Double-tap a note or area to edit it. The same menu opens with a right-click on desktop.
- On touch screens, a banner says what to tap next (for example "Now tap the second device") and has Cancel or Done in place of Esc. A zoom-to-fit button joins the zoom controls.
- A key row above the terminal on touch screens: Tab, ?, ↑, ↓, Ctrl+C, Ctrl+Z and Enter, which phone keyboards don't have.

### Changed
- On phones, device windows fill the screen, and dialogs (Settings, Export Image, sample labs and others) rise from the bottom edge. The Design Report and the command cheatsheet go full screen. The lab guide docks along the bottom of the canvas, and sample labs zoom to fit the small screen.
- The simulation panel stacks the event list and packet details on narrow screens.
- Bigger buttons, fields, switches, checkboxes, menu rows and hit areas for cables, area edges and the resize grip on touch screens. Desktop with a mouse looks the same as before.
- Taps no longer leave hover highlights behind, and pull-to-refresh, tap flashes and the zoom when a field gets focus are turned off.

### Fixed
- The app stays clear of the notch or Dynamic Island, the home indicator, rounded corners and, in landscape, the side insets. On Android the app reports the system bar, camera cutout and keyboard sizes to the page, so older WebViews are covered too, and the terminal sits above the on-screen keyboard. On iOS the web view no longer adds its own insets on top.
- Drags no longer get stuck when the system cancels a touch.

## [0.1.6] - 2026-12-14

### Added
- File > Export Image (⇧⌘E / Ctrl+Shift+E): save the lab as a PNG at 1x, 2x, 3x or 4x, or as an SVG that stays sharp at any zoom and opens in draw.io, Visio, Figma and Inkscape. Choose the clean diagram style or the editor's look, a transparent background, and whether to include interface labels, IP addresses and subnets, notes, and a title and cable legend. With devices selected, it can export only those. PNGs carry their DPI, so a 2x image prints at the size seen on screen.
- Diagram mode (D, or the Diagram button): the canvas becomes a clean network diagram on white paper, with flat icons, device models, interface names with their addresses, the subnet on each routed link, and the SVIs, subinterfaces and loopbacks under each device. Animations and link lights are hidden, and editing still works. Its bar toggles labels and notes, lines every device up on the grid, and opens Export Image.
- Align All Devices to the Grid in the command palette.
- Design Report (File > Design Report…): the documents a network architect keeps with a diagram, built from the lab. An IP addressing plan with subnet usage and gateways, interface addresses, a VLAN table, a device inventory and a numbered cable schedule, plus design checks for overlapping subnets, duplicate addresses, gateways outside the subnet, missing VLANs and nearly full switches. Devices inside a named area (site, zone, rack) are listed under it. Export it all as Markdown, or any table as CSV.
- Areas (the Area tool, A): draw named sites, buildings, rooms, racks, security zones, VLANs and clouds around devices, the way architecture diagrams group them. Dragging an area by its label or edge moves everything inside it, a corner grip resizes it, and double-clicking renames it or changes its type. Areas show in diagram mode and exported images, and the Design Report lists them, nests them, and warns when a link leaves a security zone without a router or firewall in between.
- Export Lab and Export All Labs ask for a passphrase and encrypt the file by default, with an Export unencrypted button. Encrypted exports open with File > Open or Import like an encrypted backup.
- A passphrase strength meter on backup and export passphrases. Weak ones need a second press to use.
- Backup settings say how saved passwords and keys are protected on this device.

### Changed
- Encrypted backups and exports use a new file format (3): XChaCha20-Poly1305, a 256 MiB Argon2id key tuned to take about a second on each device, a separate key for every file, and a key ID in the header so a wrong passphrase is caught before decrypting. Backups made by earlier versions still open, and are written in the new format from then on. The format is documented in [docs/backup-format.md](docs/backup-format.md).
- New backup destinations encrypt by default. The Encrypt switch turns it off.
- Saved backup credentials (passwords, private keys, tokens) are encrypted. On desktop the key is held in the system keychain (macOS Keychain, Windows Credential Manager, the Linux Secret Service); in the browser it's a key the browser can't export. Credentials saved by earlier versions are encrypted the next time any of them is saved. Android keeps them in the app's private storage as before.
- Logs redact passphrases, bearer tokens, salts and nonces too.

### Fixed
- Devices follow the pointer again while you drag them on the canvas, instead of their icons staying put until you let go.
- Android: 0.1.4 crashed at launch before any window appeared. It opens again, and CI now installs the APK on an emulator and fails if the app crashes.
- Simulation: web pages opened in a PC's Web Browser are now part of the recorded run. Restart, step back and rewind replay the request instead of losing it (before, a browser request made the run non-rewindable and Restart started an empty run, so Play only said "No more events"). Restarting after a network change also sends web requests and ping/tracert/nslookup commands again, and a page that was still loading when you switched to simulation mode is requested again. The browser keeps its page when you close and reopen the window.

## [0.1.4] - 2026-12-01

### Fixed
- Simulation: pings that were still waiting when you switched to simulation mode, or when you pressed Restart after changing the network, were lost, so Play only said "No more events". They are now sent again at the start of the new run.
- The simulation bar wraps onto a second line in narrow windows instead of cutting off the Protocols button.
- Android: the app uses the real OpenPacketLab icon instead of a placeholder, and background backups, sync and update checks can wake the app.

## [0.1.3] - 2026-12-01

### Added
- Simulation mode can go back in time: step back (Shift+Space), restart from the beginning, drag the timeline slider to any step, or double-click an event (or use Rewind here / Jump here) to go to the moment it was sent. Pings, terminal commands and fast-forwards you made are recorded and replay exactly, so the same frames come back each time. After a rewind, later events stay listed (dimmed) and stepping forward replays them; doing something new from an earlier point starts a new branch. Changing the network itself (GUI edits, power, cabling) turns rewinding off until you press Restart, which begins a new run from the current setup.

### Changed
- Entering simulation mode, and the Clear button (formerly Reset), rebuild the network from its configuration and let it settle (spanning tree, routing, DHCP) before the run starts, with ARP caches and MAC tables empty. The simulation clock may jump forward by up to two minutes when you switch modes.

## [0.1.2] - 2026-11-30

### Added
- Command cheatsheet: 170+ Cisco IOS router and switch, Windows, Linux and macOS networking commands, each with an explanation, example, sample output, a diagram and Network+/CCNA tags. Search, filter by platform, device and exam, and see which commands work in OpenPacketLab's CLI. Open it from the toolbar, the File menu, the command palette or the Commands button in a device's CLI.
- Learn: 43 lessons for Network+ (N10-009) and CCNA (200-301) in nine modules, from the OSI model and subnetting to OSPF, wireless, security and troubleshooting (including interface errors such as giants, runts, CRCs and late collisions). Each lesson has diagrams, exam tips, key terms, a quiz, links to sample labs and progress tracking. Open it from the Learn button in the toolbar, the File menu, the welcome screen or the command palette.
- Check for, download and install updates from the welcome screen.
- 50 new sample labs covering the CompTIA Network+ (N10-009) objectives and core CCNA topics: 27 concept labs (OSI encapsulation, collision and broadcast domains, ARP, traffic types, VLSM, APIPA, three-tier campus, trunks and native VLAN, SVIs, root bridge election, PortFast/BPDU Guard, jumbo frames, CDP/LLDP, static and default routes, route selection, RIP, EIGRP, static NAT, serial WAN, DHCP server and relay, syslog, SSH, port security, standard and extended ACLs, screened subnet) and 23 troubleshooting labs that are broken on purpose (duplex mismatch, speed mismatch, giants, CRC errors and runts, wrong cable, admin down, err-disabled, wrong VLAN, native VLAN mismatch, trunk allowed list, broadcast storm, wrong gateway, wrong mask, duplicate IP, DNS, DHCP exhaustion, rogue DHCP, missing relay, ACL implicit deny, missing route, routing loop, OSPF neighbor, NAT inside/outside).
- Lab guide panel: goal, concept explanation, task checklist, hints and a hidden solution, saved inside the lab file.
- Sample lab gallery with categories and search.
- Physical layer: interface counters (input errors, CRC, runts, giants, collisions, late collisions) in `show interfaces`, `show interfaces counters errors` and `netstat -e`; speed and duplex auto-negotiation with duplex and speed mismatches; MTU and jumbo frames (`system mtu jumbo`, `mtu`, `ping -f -l`, `ping ... df-bit`); cable faults (EMI, attenuation, bad termination, crosstalk) with a cable tester and a "Replace cable" button in the inspector; adapter speed, duplex and MTU on end devices.
- Duplicate IP detection (Windows "(Duplicate)" and `%IP-4-DUPADDR`), CDP duplex and native VLAN mismatch warnings, syslog messages sent to `logging host`, `clear counters`.

### Fixed
- Routers answer ARP for static NAT and NAT pool addresses on outside interfaces.
- OSPF advertises interfaces that come up without a link change (SVIs).
- Spanning tree BPDUs are no longer discarded during a broadcast storm, so enabling STP ends it.
- Web and Telnet connections retry the SYN every second, so paths through several routers connect on the first try.

## [0.1.1] - 2026-11-30

## [0.1.0] - 2026-11-30

### Added
- Discrete-event network simulator with Ethernet, ARP, IPv4, ICMP, UDP and TCP.
- Switching: MAC learning, VLANs, 802.1Q trunks, spanning tree, port security, SVIs and Layer 3 switching.
- Routing: static, RIPv2, OSPF and EIGRP; subinterfaces, loopbacks and serial links; NAT and ACLs.
- Services: DHCP (server, client, relay), DNS, HTTP and syslog.
- IOS-style command line with help, completion, configuration files, Telnet and SSH.
- PC command prompt, IP configuration, web browser and terminal apps.
- Apple-style interface with light and dark mode, simulation mode, command palette, backups and sample labs.
- Desktop app for macOS, Windows and Linux (Tauri 2) with `.opl` file association.
- Docker image and Portainer stack.
- Release workflow, package manifests and the `opl` dev tool.
- Backup destinations with independent schedules: folders and drives, SMB/NFS shares, S3 and compatible storage, Google Drive, OneDrive, Dropbox, WebDAV, SFTP, FTP/FTPS, HTTP endpoints and rclone. Retention per lab, skip when unchanged, catch-up of missed runs and a run history.
- New app icon.
- Apps for Android and iPhone/iPad (Tauri 2 mobile), and the web app installs as an offline PWA.
- Optional sync between devices through a self-hosted OpenPacketLab server: works offline with a queue of changes, keeps the newer change when two devices clash and lists the other so you can choose it, and shows linked devices you can remove.
- The OpenPacketLab server (Rust): serves the web app and sync, optional single sign-on through a reverse proxy, sign-in rate limits, `/healthz`, `/readyz`, Prometheus metrics, a REST API with OpenAPI, and an admin CLI.
- In-app updates on every platform, with daily checks, stable and beta channels, notify or download-then-ask, package-manager commands, a backup before updating and reinstalling the previous version.
- Release verification: signed `SHA256SUMS`, cosign signatures, SBOMs, the APK certificate fingerprint, `scripts/verify.sh` and a check of your copy in the About screen.
- One-line installers for Linux, macOS and Windows that verify downloads, install per user and take `--uninstall`.
- Backups can be compressed and encrypted (`.oplbackup`, AES-256-GCM with Argon2id), are test-restored before sending and read back after, and support monthly and cron schedules, presets, GFS retention, notifications on repeated failures and a check of the latest backup.
- Report a problem opens a GitHub issue with diagnostics you can read first.
- Docs for installing, updating, backups, self-hosting, privacy, verifying and building; security policy, code of conduct and issue templates.
- Import Cisco Packet Tracer `.pkt` and `.pka` files (devices, layout, cabling, IOS configs and host IP settings) with an import report.
- Export a lab or all labs (`.oplbundle`) and import them back; drag and drop files onto the canvas.

### Changed
- The Docker image now runs the OpenPacketLab server instead of nginx: about 8 MB, no shell, non-root, with a healthcheck and a `/data` volume. Existing `docker run` commands and `docker-compose.yml` still work.
- Release files have the same names in every release, so download links always point at the newest version.
- Android package for the native plugin is now `io.github.lin8x.openpacketlab.oplnative`.
- DHCP clients keep retrying in the background after falling back to an APIPA address.
