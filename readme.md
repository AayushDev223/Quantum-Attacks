# ⚡ Quantum Attacks — Console Edition

**A single-file, full-screen terminal stress console + deep Wi-Fi/LAN recon kit.**
One Python file (`QuantumAttacks.py`) contains network auto-detect, a deep Wi-Fi survey, a deep LAN device discovery engine (names, vendors, device kinds, services, exposures, IPv6), an ARP/NDP hijack + multi-vector flood engine, and an arrow-key terminal UI.

[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20·%20Linux%20·%20macOS%20·%20Termux-4c9aff)](#-supported-devices)
[![License](https://img.shields.io/badge/license-MIT-3ddc84)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.1.2-ff2d2d)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest)
[![Release](https://img.shields.io/badge/release-download-2ea44f?logo=github)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest)
[![Scapy](https://img.shields.io/badge/scapy-2.x-ff69b4)](https://scapy.net/)

> **Authorised testing only.** Use it on networks and devices you own or have
> written permission to test. See [Intended use](#-intended-use).

---

## 📸 Screenshots

| Home Page | Wifi Scanner |
|---|---|
| ![Home Page](assets/screenshots/Home%20Page.png) | ![Wifi Scanner](assets/screenshots/Wifi%20Scanner.png) |

| Live Attack |
|---|
| ![Live Attack](assets/screenshots/Live%20Attack.png) |

> Real console captures from the Windows build (v2.1).

---

## ✨ Features

### 🔍 Deep Wi-Fi & LAN reconnaissance
- Connected network auto-detect: SSID, gateway IPv4, gateway IPv6 (link-local + global), subnet, gateway name, public IP **+ geo/ISP** (`City, Country · ISP`)
- VPN / tunnel detection (Cloudflare WARP, WireGuard…) shown in the header
- Full Wi-Fi survey: every SSID around you with BSSID, band, channel, radio type, auth/encryption, signal, hidden networks
- Deep LAN scan:
  - ARP sweep + ARP-cache merge → every host on the segment
  - reverse DNS / NetBIOS names, SSDP/UPnP friendly name + model
  - MAC vendor lookup + randomised-MAC detection
  - **device-kind guess** (router/gateway, phone, smart TV, printer, camera, IoT, Windows PC, Apple device…)
  - TCP port scan over 33 common service ports
  - **service fingerprints** — HTTP/TLS Server banner, SSH/FTP/Redis banners (`22 ssh(OpenSSH_9.6)`, `443 https(nginx)`)
  - **exposure findings** — Telnet, open SMB, RDP, SNMP, MQTT, Redis, PostgreSQL, raw printer ports, TR-069 admin, ttyd web shell
  - IPv6 addresses per device (from the neighbour table)
- Paste a **link** or an **IP/hostname** as the website target — URL is parsed, DNS-resolved, port auto-detected
- **Other (any IP)** target class - flood any address (game server, VPS, server, router, camera, any device): Mode -> Protocol -> IP -> launch; probes 48 service + game ports (Minecraft 25565, Source 27015, FiveM 30120, ARK 7777, Bedrock 19132, WireGuard 51820 etc.) and floods all of them

### 💥 Stress engine
- **Wi-Fi:** dual-family (ARP + IPv6 NDP) neighbour hijack, forced disconnects, DHCP pool starvation,
  broadcast storm, per-device poison, gateway floods (UDP/53, TCP/443, raw spoofed SYN, raw spoofed UDP),
  restore-on-stop
- **Website:** HTTP/1.1 pipelined request flood, slowloris, RUDY, TLS-hello flood, TLS-request flood,
  TLS-slow handshake drip, raw spoofed SYN flood, **raw spoofed UDP flood** (random src IP / dport / payload)
- **Scale profiles:** Low · Medium · High · Insane — up to 16 HTTP workers × 120 conns, 140 slowloris, 140 RUDY, 32 TLS-req, 14 TLS-hello, 8 raw-SYN × 60, 5 raw-UDP × 60
- Auto-stop after duration, restore frames on stop, emergency stop (`ESC`), zero leftover threads
- Binds flood sockets to the physical Wi-Fi adapter so a running VPN/tunnel can't eat the attack

### 🎛 Console UI
- Full-screen TrueColor terminal, arrow-key navigation, step-by-step wizard
- Live stage log, PPS meter, peak + sparkline, victim list with names, reverse-name hosts
- Offline `--demo` and `--help`, no arguments needed

---

## 🖥 Supported devices

| OS / device | Full console | Install |
|---|---|---|
| **Windows 10 / 11** (x64, ARM64) | ✅ | [Npcap](https://npcap.com) + `pip install -r requirements.txt` + **Run as administrator** |
| **Kali Linux** / Debian / Ubuntu | ✅ | `sudo apt install python3-pip python3-scapy libpcap0.8 network-manager iw wireless-tools` · **run as root** |
| **Arch / Manjaro** | ✅ | `sudo pacman -S python python-pip python-scapy libpcap networkmanager iw wireless_tools` · **root** |
| **Fedora** | ✅ | `sudo dnf install python3 python3-pip python3-scapy libpcap NetworkManager iw wireless-tools` · **root** |
| **macOS** | ✅ (Wi-Fi scan via `airport`) | `python3 -m pip install scapy` · **`sudo python3 QuantumAttacks.py`** |
| **Android — Termux** | ⚠️ limited (needs root + `tsu`) | `pkg install python root-repo tsu termux-api libpcap` then `pip install scapy` · `sudo` via `tsu` |
| **WSL2** | ❌ (no raw Wi-Fi adapter access) | Use the Windows-side install instead |
| **iOS** | ❌ | Not a supported target |

> On Linux/macOS the tool reads Wi-Fi via **nmcli → iwlist/iw** and **airport**; LAN discovery uses `ip neigh` / `arp -an` / `ndp -an`; raw frames use scapy + libpcap. Root is required for ARP/NDP poison and raw floods.

### Requirements
- **Python 3.9+** (tested 3.11.9) with `scapy >= 2.5, < 3` — see `requirements.txt`
- Raw-packet driver: **Npcap** (Windows), **libpcap** (Linux/macOS — usually preinstalled)
- **Administrator / root** for poison, raw SYN, raw UDP, Wi-Fi scan
- WLAN service running + **Location** enabled on Windows 11 (needed for Wi-Fi scan results)
- Terminal ≥ 100 × 34, UTF-8 capable font (Cascadia Mono / JetBrains Mono / DejaVu Sans Mono)
- No internet required after installation (geo lookup is optional)

---

## ⬇️ Download

Latest release: **[Releases →](https://github.com/AayushDev223/Quantum-Attacks/releases/latest)** — every section below ends with its own download button.

### 🪟 Windows 10 / 11
- Install [Npcap](https://npcap.com) — tick **"WinPcap API-compatible Mode"** during setup
- Unzip, then right-click `Quantum Attacks.bat` → **Run as administrator**
  (or `py -3 -m pip install -r requirements.txt` then `python QuantumAttacks.py` in an elevated terminal)

[![Download - Windows](https://img.shields.io/badge/%E2%AC%87%20Download%20-%20Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest/download/Quantum-Attacks-Windows.zip)

### 🐧 Linux
- Debian / Ubuntu: `sudo apt install python3-pip libpcap0.8 network-manager iw wireless-tools`
- Arch: `sudo pacman -S --needed python python-pip python-scapy libpcap networkmanager iw wireless_tools`
- Fedora: `sudo dnf install python3 python3-pip python3-scapy libpcap NetworkManager iw wireless-tools`
- Extract, then: `sudo python3 QuantumAttacks.py`

[![Download - Linux](https://img.shields.io/badge/%E2%AC%87%20Download%20-%20Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest/download/Quantum-Attacks-Linux.tar.gz)

### 🍎 macOS
- Extract, then:

```bash
python3 -m pip install -r requirements.txt
sudo python3 QuantumAttacks.py
```

[![Download - macOS](https://img.shields.io/badge/%E2%AC%87%20Download%20-%20macOS-000000?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest/download/Quantum-Attacks-macOS.tar.gz)

### 📱 Android — Termux
- `pkg install python root-repo tsu termux-api libpcap` then `pip install scapy`
- Extract, then: `tsu` → `python QuantumAttacks.py`

[![Download - Termux](https://img.shields.io/badge/%E2%AC%87%20Download%20-%20Termux-3ddc84?style=for-the-badge&logo=android&logoColor=white)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest/download/Quantum-Attacks-Termux.tar.gz)

### 🐍 Single file — any OS
The whole tool is one file — grab `QuantumAttacks.py`, install scapy (`pip install scapy`), run it with admin/root.

[![Download - QuantumAttacks.py](https://img.shields.io/badge/%E2%AC%87%20Download%20-%20QuantumAttacks.py-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://github.com/AayushDev223/Quantum-Attacks/releases/latest/download/QuantumAttacks.py)

### Smoke test
```bash
python QuantumAttacks.py --help     # banner + key list, exit 0
python QuantumAttacks.py --demo     # offline preview of every screen, exit 0
python QuantumAttacks.py            # full console
```

---

## 🧠 How to use

### Fields
| Field | Values |
|---|---|
| TARGET | Wi-Fi / Website / Other (any IP) |
| MODE | DDoS / DoS |
| PROTOCOL | IPv4 / IPv6 |
| INTENSITY | Low / Medium / High / Insane |
| DURATION | Unlimited / 30 sec / 60 sec / 2 min / 5 min (auto-stop + restore) |
| PORT (Website) | Auto 80/443 · 80 · 443 · 8080 · 8443 |
| ADDRESS (Website) | IP Address / Link (URL is parsed, DNS-resolved) |
| ADDRESS (Other) | any IP or hostname - server, game server, VPS, router, any device |
| OTHER FLOW | TARGET Other (any IP) -> MODE DDoS / DoS -> PROTOCOL IPv4 / IPv6 -> IP ADDRESS -> launch |
| SCAN | `ENTER` on a Wi-Fi network → profile + live devices · on a host → dossier |

### Keys
| Key | Action |
|---|---|
| `↑` `↓` | move between options / fields |
| `←` `→` | cycle the focused value |
| `ENTER` | open dropdown / confirm / edit / scan / start |
| `R` | re-detect network · rescan devices in profile |
| `BACKSPACE` | stop a running attack (restores neighbour tables) |
| `ESC` | emergency stop · back/cancel · exit when idle |
| `?` | help overlay |

---

## 🧪 Proof it works

Real captures from the developer machine are in [`docs/PROOFS.md`](docs/PROOFS.md):

- **Recon:** `detect_network()` → SSID, gateway 192.0.2.1, IPv6 global, public IP + geo `Sample City, Exampleland · Example ISP`; `deep_scan_local()` → 4 hosts with kinds/services/exposures
- **Website DDoS (medium, 6 s):** `requests: 10001`, `peak 6654 pps`, vectors logged, auto-stop clean
- **Wi-Fi DDoS (insane, 10 s):** 101 workers, `11603 frames` captured, `1056 ARP`, **1652 frames meant for LAN victims redirected to our MAC**, 8115 frames aimed at the gateway, 0 threads left after stop
- **Other (any IP) DDoS (low, 6 s, 1.1.1.1):** probe found 5 open ports (53/80/443/8080/8443); all vectors incl. raw spoofed SYN + raw spoofed UDP across every port; `packets: 1336`, `requests: 3942`, `peak 2707 pps`, clean auto-stop. DoS mode same target: `packets: 1296`, `requests: 304`, `peak 1384 pps`

Raw logs: [`assets/proofs/`](assets/proofs/)

---

## 🗂 Repo layout

```
quantum-attacks/
├─ QuantumAttacks.py        # the whole tool (single file)
├─ Quantum Attacks.bat      # Windows one-click launcher
├─ requirements.txt         # scapy
├─ readme.md                # this file
├─ LICENSE                  # MIT
├─ CHANGELOG.md
├─ assets/
│  ├─ screenshots/          # console screenshots (Home Page, Wifi Scanner, Live Attack)
│  └─ proofs/               # raw captured proof logs (addresses shown are example ranges)
├─ docs/
│  └─ PROOFS.md
└─ .gitignore / .gitattributes
```

Runtime files written next to the script: `qa_engine.log`, `qa_status.json` (git-ignored).

---

## 🛠 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `gateway unreachable` | No ARP reply from the Wi-Fi gateway; VPN/tunnel owns default route; not root/admin | The tool reads the Wi-Fi adapter's own gateway; run as admin/root, disconnect VPN, confirm Wi-Fi connected |
| Attacks run, counters climb, target shows **no impact** | VPN / tunnel adapter (Cloudflare WARP, WireGuard…) owns the default route | Disconnect it (`warp-cli disconnect`) — the console header warns when a tunnel is detected |
| Website target "does nothing" | Target behind Cloudflare/Akamai/CloudFront (`104.21.x`, `172.67.x`, `172.66.x`, `188.114.x`…) | CDNs absorb floods — test a non-CDN host, a local device or your own VPS |
| `ModuleNotFoundError: scapy` | Wrong interpreter / not installed | `python3 -m pip install -r requirements.txt` |
| `PermissionError` / `WinError 5` | Not elevated | Run as administrator / `sudo` |
| No Wi-Fi networks listed (Win) | WLAN service stopped or Location off | `net start wlansvc`; Settings → Privacy → Location → ON |
| No Wi-Fi networks listed (Linux) | NetworkManager/nmcli not running, no iwlist | Install `network-manager` or `iw wireless-tools`; run as root |
| `nmcli` missing on laptop | Minimal distro | `sudo apt install network-manager` or use `iwlist` (included) |
| Arrows/keys dead | IDE output pane or redirected stdin | Run inside a real terminal (Windows Terminal, GNOME Terminal, Termux, iTerm) |
| Garbled glyphs | Terminal not UTF-8 | `chcp 65001` (Win) or `export LANG=C.UTF-8`; use a mono font |
| `Target == this device is refused` | Address resolves to local machine | Pick another target — it refuses to flood itself |
| `.bat` flashes and closes | Python not on PATH — the bat pauses on error | Read the paused message, or run `python QuantumAttacks.py` |

---

## 📜 Intended use

This is a **local stress console** for testing networks and devices you own or are
explicitly authorised to test. It sends real packets — ARP/NDP poisoning, DHCP/storm,
TCP/UDP floods, spoofed SYNs. The authors take no responsibility for misuse.

## 📄 License

MIT © 2026 Aayush — see [LICENSE](LICENSE).

## ⭐ Credits

Built with [Scapy](https://scapy.net/). Banner art “MADE BY AAYUSH”.
