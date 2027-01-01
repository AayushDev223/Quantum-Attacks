# Quantum Attacks — Console Edition

A single-file, full-screen terminal stress console for your own LAN and the sites you own or are authorised to test. One Python file (`QuantumAttacks.py`) contains recon (network auto-detect, deep Wi-Fi scan, deep LAN/device scan), the attack engine (Wi-Fi ARP/NDP poison, DHCP/storm, multi-vector web flood), and the arrow-key terminal UI.

| | |
|---|---|
| **Platform** | Windows 10 / 11 (x64, ARM64) |
| **Runtime** | Python 3.9+ · scapy 2.x · Npcap · Administrator |
| **Entry point** | `Quantum Attacks.bat` or `python QuantumAttacks.py` |
| **Mode** | Keyboard-driven full-screen console (no window chrome, no mouse) |

> Banner shows **v2.0**, `--help` header shows **v1.2** — cosmetic mismatch in the same build.

---

## 1. Repository layout

| File | What it is |
|---|---|
| `QuantumAttacks.py` | The whole tool — recon + engine + console UI (single file) |
| `Quantum Attacks.bat` | One-click launcher (`python QuantumAttacks.py`, pauses on error) |
| `requirements.txt` | pip dependencies (`scapy`) |
| `readme.md` | This document |
| `LICENSE` | MIT License |
| `.gitignore` | excludes runtime output, caches, editor junk |

Created at runtime next to the script (git-ignored): `qa_engine.log` (append-only engine log), `qa_status.json` (state snapshot), `__pycache__/`.

---

## 2. Supported devices

| Device / OS | Live console | `--help` / `--demo` | Notes |
|---|---|---|---|
| Windows 11 x64 | ✅ full | ✅ | Primary target |
| Windows 11 ARM64 | ✅ full | ✅ | Use native ARM64 Python + ARM64 Npcap installer |
| Windows 10 x64 (1809+) | ✅ full | ✅ | Windows Terminal recommended; VT mode is enabled by the script |
| Windows 10/11 x86 (32-bit) | ⚠️ untested | ✅ | 64-bit Python + Npcap recommended |
| Windows Server 2016+ | ⚠️ expected, untested | ✅ | Needs Desktop Experience / console |
| WSL2 (Ubuntu etc.) | ❌ | ✅ (after `pip install scapy`) | Live console needs Windows APIs — not available in WSL |
| Linux desktop | ❌ | ✅ (after `pip install scapy`) | Needs `wlanapi`, `netsh`, `msvcrt` — Windows-only |
| macOS | ❌ | ✅ (after `pip install scapy`) | Same reason |
| Android (Termux) | ❌ | ✅ (after `pip install scapy`) | Same reason |

**Why only Windows?** The live console uses `msvcrt` for non-blocking keyboard input, `wlanapi.dll` + `netsh` for Wi-Fi scanning, `kernel32` console modes for ANSI/VT and raw input, and Npcap for raw Ethernet frames. None of those exist on other platforms.

---

## 3. Requirements

### 3.1 System

| Item | Requirement |
|---|---|
| OS | Windows 10 version 1809 or newer, or Windows 11 (x64 or ARM64) |
| CPU | 64-bit, 2+ cores |
| RAM | 2 GB free |
| Disk | ~50 MB + logs |
| Network | Wi-Fi adapter connected to the LAN being tested (Wi-Fi mode); any route to the target (Website mode) |
| Terminal | Console window at least **100 × 34** characters (works down to 60 cols; lists truncate), UTF-8 capable font (Cascadia Mono / Consolas) |
| Privileges | **Administrator** — Npcap raw-packet access and WLAN scan |

### 3.2 Software

| Component | Version | Install from | Notes |
|---|---|---|---|
| Python | 3.9+ (tested on 3.11.9) | python.org or `winget` | ARM64 devices: native ARM64 installer |
| pip | bundled with Python | — | `py -3 -m pip --version` |
| **scapy** | ≥ 2.5, < 3 (tested 2.8.0) | pip (`requirements.txt`) | Pure Python, no sub-dependencies |
| **Npcap** | latest 1.7x | https://npcap.com/#download | Packet driver for raw frames. Tick **"Install Npcap in WinPcap API-compatible Mode"**, keep **"Restrict Npcap driver's access to Administrators only"** checked |
| Windows features | WLAN AutoConfig (`wlansvc`) running; Location services ON (Windows 11 needs it for Wi-Fi scan results) | built in | See troubleshooting |

**Not required:** internet after installation, a GPU, .NET, Visual Studio, admin-level registry changes.

---

## 4. Install (Windows)

### 4.1 Get the code

```powershell
git clone https://github.com/aayushog223-jpg/quantum-attacks.git
cd quantum-attacks
```

No Git? Download the ZIP from the repo page and extract it.

### 4.2 One-shot block (elevated PowerShell)

```powershell
# run PowerShell as Administrator, from the repo folder
cd "C:\path\to\quantum-attacks"

# 1) Python (skip if already installed)
winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements

# 2) Python dependencies
py -3 -m pip install -r requirements.txt

# 3) Npcap - install manually from https://npcap.com/#download (GUI, tick WinPcap API-compatible Mode)
#    or silent:  .\npcap-1.xx.exe /S /winpcap_mode=yes

# 4) verify
python -c "from scapy.all import conf; print(conf.use_pcap, conf.iface)"
# expected:  True \Device\NPF_{...}
```

### 4.3 Step by step

1. **Install Python** — `winget install -e --id Python.Python.3.12` or the installer from python.org. Tick **"Add python.exe to PATH"**. Verify: `python --version`.
2. **Install pip dependency** — from the repo folder: `py -3 -m pip install -r requirements.txt`. Verify: `python -c "import scapy; print(scapy.__version__)"`.
3. **Install Npcap** — download and run the installer from npcap.com.
   - Tick **Install Npcap in WinPcap API-compatible Mode**.
   - Leave **Restrict Npcap driver's access to Administrators only** checked.
   - No reboot normally required.
4. **Verify Npcap is seen by scapy** — `python -c "from scapy.all import conf; print(conf.use_pcap)"` → `True`.
5. **Run elevated** — right-click `Quantum Attacks.bat` → **Run as administrator**, or start an elevated terminal in the folder and run `python QuantumAttacks.py`.

### 4.4 Where to keep the folder

- The tool writes `qa_engine.log` and `qa_status.json` next to the script, so the folder must be **writable**. Do not put it under `C:\Program Files` or inside the cloned repo if the repo is read-only for you — any user folder works (e.g. `C:\Tools\quantum-attacks`).
- If you make a desktop shortcut, point it at `Quantum Attacks.bat` in that folder.

### 4.5 Offline install (target machine has no internet)

1. On a networked machine: `py -3 -m pip download scapy -d wheels` → gives `scapy-*.whl`.
2. Also download: the Python installer, the Npcap installer.
3. Copy the repo files + `wheels\` + both installers to the target.
4. On the target: install Python (Add to PATH) → `py -3 -m pip install --no-index --find-links wheels scapy` → install Npcap → run as admin.

### 4.6 ARM64 notes

- Install the **ARM64** Python build and the **ARM64** Npcap installer from npcap.com. scapy itself is pure Python and platform-independent.
- Everything else is identical to x64.

---

## 5. Run

| How | Command |
|---|---|
| Batch launcher | `Quantum Attacks.bat` (elevated) |
| Direct | `python QuantumAttacks.py` |
| Key list | `python QuantumAttacks.py --help` |
| Offline preview (no network needed) | `python QuantumAttacks.py --demo` |

- Run in **Windows Terminal** (or a classic console window), not from an IDE output pane — the UI reads raw keyboard input with `msvcrt` and needs a real console.
- If the bat window closes instantly, an error occurred and it paused for you to read it — usually Python not on PATH.

### Smoke test (2 minutes)

1. `python QuantumAttacks.py --help` → prints the banner + key list, exits 0.
2. `python QuantumAttacks.py --demo` → prints SETUP, Wi-Fi profile, host profile, OPS screens, exits 0.
3. `python QuantumAttacks.py` → full-screen console appears; header shows connected SSID, gateway IPv4, gateway IPv6, gateway name.
4. Press `R` → network re-detected.
5. `ESC` when idle → exit.

---

## 6. Quick usage

### Main fields

| Field | Values |
|---|---|
| TARGET | Wi-Fi / Website |
| MODE | DDoS / DoS |
| PROTOCOL | IPv4 / IPv6 |
| INTENSITY | Low / Medium / High / Insane |
| DURATION | Unlimited / 30 sec / 60 sec / 2 min / 5 min (auto-stop + restore) |
| PORT (Website) | Auto 80/443 · 80 · 443 · 8080 · 8443 |
| ADDRESS (Website) | IP Address / Link (URL is parsed, DNS-resolved, port taken from URL if it matches) |
| SCAN | `ENTER` on a Wi-Fi network → profile + live devices on the segment; on a Website host → device dossier |

### Keys

| Key | Action |
|---|---|
| `↑` `↓` | move between fields / dropdown options |
| `←` `→` | cycle the focused dropdown directly |
| `ENTER` | open dropdown / confirm / edit address / run scan / open profile / start |
| `R` | re-detect network · in profile: rescan devices |
| `BACKSPACE` | stop a running attack (corrective ARP/NDP/RA frames, restores neighbour tables) |
| `ESC` | emergency stop while attacking · back/cancel · exit when idle |
| `?` | help overlay |

The tool never changes OS network settings — it only sends packets and opens sockets. Stopping an attack restores the neighbour tables it poisoned.

---

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `'python' is not recognized` | Python not on PATH, or only the Store alias installed | Reinstall Python with **Add python.exe to PATH**; or use `py -3`; turn off the Microsoft Store app execution alias |
| `ModuleNotFoundError: No module named 'scapy'` | Dependencies not installed / wrong interpreter | `py -3 -m pip install -r requirements.txt`; check `py -3 --version` |
| `PermissionError` / `WinError 5` on start or when an attack starts | Not elevated | Right-click → **Run as administrator** |
| scapy says **No libpcap provider available** / `conf.use_pcap` is `False` | Npcap missing or installed without WinPcap compatibility | Reinstall Npcap, tick **Install Npcap in WinPcap API-compatible Mode**; check `C:\Windows\System32\Npcap\wpcap.dll` exists; reboot if asked |
| No Wi-Fi networks listed / `WlanOpenHandle` error | Wi-Fi disconnected, WLAN service stopped, or Location off | Connect Wi-Fi; `net start wlansvc` as admin; Settings → Privacy & security → **Location** → ON (Windows 11 needs it for Wi-Fi scans) |
| Only a blinking cursor, keys do nothing / arrows don't work | Running inside an IDE output pane, redirected input, or a non-console host | Run in **Windows Terminal** or a real `cmd`/PowerShell console window |
| Garbled characters / `?` boxes | Console not UTF-8 / font lacks glyphs | Use Windows Terminal, run `chcp 65001`, font Cascadia Mono or Consolas |
| Layout cut off / fields hidden | Window too small | Maximise; needs at least about 100 × 34 |
| `Target == this device is refused` | Address resolves to the local machine | Pick another target (it refuses to flood itself) |
| `gateway unreachable` when starting a Wi-Fi attack | No ARP reply from the Wi-Fi gateway — a VPN/tunnel adapter (Cloudflare WARP, WireGuard) owns the default route, Npcap/admin missing, or no wireless adapter connected | The tool reads the Wi-Fi adapter's own gateway directly; if it still fails: run as administrator, disconnect the VPN, confirm Wi-Fi is connected |
| Attacks run, counters climb, but the target/network shows **no impact** | A VPN / tunnel adapter (Cloudflare WARP, WireGuard, ProtonVPN …) owns the default route — every packet exits through the tunnel and dies at its edge | Disconnect the VPN before attacking: Cloudflare WARP → `warp-cli disconnect` (or tray icon → Disconnect); the console header shows a yellow `vpn` warning whenever a tunnel is detected |
| Raw SYN flood fails / no packets count | Npcap missing or not admin | Fix Npcap/admin; the socket-based vectors still work |
| `.bat` flashes and closes | Python missing/error; the bat pauses on error to show the message | Read the paused message; run `python QuantumAttacks.py` from a terminal |
| SmartScreen / "Windows protected your PC" on the bat | File came from another machine | Properties → **Unblock**; or run `python QuantumAttacks.py` directly |
| `qa_engine.log` not updating | Folder not writable | Move the folder to a user-writable location (e.g. `C:\Tools\quantum-attacks`) |
| Shortcut dead | Target folder moved | Recreate the shortcut pointing at `Quantum Attacks.bat` in the new folder |

---

## 8. Uninstall

1. Delete the cloned folder (and any desktop shortcut you made).
2. Optional — remove the pip package: `py -3 -m pip uninstall scapy`.
3. Optional — remove Npcap: Settings → Apps → **Npcap** → Uninstall.

---

## 9. License

MIT — see [LICENSE](LICENSE).

## 10. Intended use

This is a local stress console — use it only on networks and devices you own or have written permission to test. It sends real packets (ARP/NDP poisoning, DHCP, TCP/UDP floods, spoofed SYNs) on the network you point it at.
