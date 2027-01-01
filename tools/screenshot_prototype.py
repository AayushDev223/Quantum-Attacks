#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Quantum Attacks - SCREENSHOT PROTOTYPE (UI only, example data).

    python tools/screenshot_prototype.py

This build exists to capture the README screenshots. It shows the same
terminal UI, screens and key bindings as QuantumAttacks.py, but every
value on screen is fixed example data:

    Wi-Fi SSID     Example_WiFi          (made up)
    IPv4          192.0.2.x / 198.51.100.x / 203.0.113.x   (RFC 5737)
    IPv6          2001:db8:... / fe80::...                 (RFC 3849)
    MAC           02:xx:xx:xx:xx:xx      (locally administered, made up)
    public IP     203.0.113.77   "Sample City, Exampleland - Example ISP"

It does NOT touch the network: no Wi-Fi probe, no ARP sweep, no DNS, no
sockets, no packets and no attack engine. The "engine" below is a small
timestamp-driven simulation that only feeds numbers to the UI. Nothing
real is detected, resolved or sent.
"""
import importlib.util
import ipaddress
import math
import pathlib
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "QuantumAttacks", str(HERE / "QuantumAttacks.py"))
Q = importlib.util.module_from_spec(_spec)
sys.modules["QuantumAttacks"] = Q
_spec.loader.exec_module(Q)

# ------------------------------------------------------------------ example data

FAKE_SSID = "Example_WiFi"
FAKE_GW = "192.0.2.1"                 # RFC 5737 TEST-NET-1
FAKE_GW_V6_LL = "fe80::21a:2bff:fe3c:4d5e"
FAKE_GW_V6 = "2001:db8:acad:1::1"      # RFC 3849 documentation range
FAKE_SUBNET = "192.0.2.0/24"
FAKE_PUBLIC_IP = "203.0.113.77"        # RFC 5737 TEST-NET-3
FAKE_GEO = "Sample City, Exampleland \u00b7 Example ISP"
FAKE_HOST_NAME = "edge-router"


def fake_detect_network():
    """Fixed example network - no probing, no DNS, no public-IP lookup."""
    return {
        "ok": True,
        "ssid": FAKE_SSID,
        "gateway": FAKE_GW,
        "gateway_v6": FAKE_GW_V6_LL,
        "gateway_v6_global": FAKE_GW_V6,
        "subnet": FAKE_SUBNET,
        "name": FAKE_HOST_NAME,
        "public_ip": FAKE_PUBLIC_IP,
        "geo": FAKE_GEO,
        "wifi": {
            "state": "connected", "ssid": FAKE_SSID,
            "band": "5 GHz", "channel": "36",
            "auth": "WPA2-Personal", "cipher": "CCMP",
            "radio": "802.11ac", "signal": "82%",
            "rx": "866", "tx": "866",
        },
    }


FAKE_WIFI = [
    {"name": FAKE_SSID, "hidden": False, "signal": 82, "auth": "WPA2",
     "encryption": "CCMP",
     "bssids": [
         {"bssid": "02:1a:2b:3c:4d:5e", "signal": 82, "band": "5 GHz",
          "channel": 36, "radio": "802.11ac"},
         {"bssid": "02:1a:2b:3c:4d:5f", "signal": 64, "band": "2.4 GHz",
          "channel": 6, "radio": "802.11n"},
     ]},
    {"name": "Example_Guest", "hidden": False, "signal": 71, "auth": "WPA2",
     "encryption": "CCMP",
     "bssids": [
         {"bssid": "02:2b:3c:4d:5e:6f", "signal": 71, "band": "5 GHz",
          "channel": 44, "radio": "802.11ac"},
     ]},
    {"name": "Cafe_Free_WiFi", "hidden": False, "signal": 58, "auth": "Open",
     "encryption": "None",
     "bssids": [
         {"bssid": "02:3c:4d:5e:6f:70", "signal": 58, "band": "2.4 GHz",
          "channel": 1, "radio": "802.11n"},
     ]},
    {"name": "Office_5G", "hidden": False, "signal": 45, "auth": "WPA3",
     "encryption": "GCMP",
     "bssids": [
         {"bssid": "02:4d:5e:6f:70:81", "signal": 45, "band": "5 GHz",
          "channel": 149, "radio": "802.11ax"},
     ]},
    {"name": "(Hidden Network)", "hidden": True, "signal": 31, "auth": "WPA2",
     "encryption": "CCMP",
     "bssids": [
         {"bssid": "02:5e:6f:70:81:92", "signal": 31, "band": "2.4 GHz",
          "channel": 11, "radio": "802.11n"},
     ]},
]


def fake_scan_wifi_deep(passes=2, gap=0.9):
    """Fixed example Wi-Fi list - no radio probe."""
    time.sleep(0.9)
    return [dict(it) for it in FAKE_WIFI]


FAKE_HOSTS = [
    {"ip": "192.0.2.1", "mac": "02:1a:2b:3c:4d:5e", "vendor": "Example Router Co",
     "name": "edge-router", "model": "EX-1000", "ipv6": [FAKE_GW_V6_LL],
     "ports": [53, 80, 443], "label": "Gateway", "kind": "router / gateway",
     "services": ["53 dns", "80 http", "443 https"], "server": "ExampleOS/1.0"},
    {"ip": "192.0.2.10", "mac": "02:aa:bb:cc:dd:01", "vendor": "Example PC Corp",
     "name": "workstation", "model": "", "ipv6": [],
     "ports": [135, 139, 445, 5357], "label": "LAN Host", "kind": "windows pc",
     "services": ["445 smb", "5357 wsdiscovery"]},
    {"ip": "192.0.2.23", "mac": "02:aa:bb:cc:dd:02", "vendor": "Example TV Corp",
     "name": "", "model": "Smart TV", "ipv6": ["fe80::a:bbff:fecc:dd02"],
     "ports": [80, 8000, 9100], "label": "LAN Host", "kind": "smart tv"},
    {"ip": "192.0.2.31", "mac": "02:aa:bb:cc:dd:03", "vendor": "Example Pi Foundation",
     "name": "pi-hole", "model": "", "ipv6": [],
     "ports": [22, 53, 80], "label": "LAN Host", "kind": "dns / web node",
     "services": ["22 ssh", "53 dns", "80 http"], "server": "ExampleHTTP/1.0"},
]


def fake_deep_scan_local():
    """Fixed example LAN - no ARP sweep, no port scan."""
    time.sleep(0.8)
    return {"hosts": FAKE_HOSTS, "gateway": FAKE_GW, "prefix": FAKE_SUBNET,
            "my_v6": None}


_FAKE_DNS = {
    "example.com": ("198.51.100.20", "ipv4"),
    "www.example.com": ("198.51.100.20", "ipv4"),
    "example.net": ("198.51.100.30", "ipv4"),
    "game.example.net": ("198.51.100.30", "ipv4"),
    "example.org": ("203.0.113.50", "ipv4"),
}


def fake_resolve_host(text):
    """Fake DNS - literal IPs pass through, hostnames map to example ranges."""
    t = (text or "").strip().lower()
    if not t:
        return None
    try:
        ip = ipaddress.ip_address(t)
        return {"ip": str(ip), "family": "ipv4" if ip.version == 4 else "ipv6",
                "name": t}
    except Exception:
        pass
    if t in _FAKE_DNS:
        ip, fam = _FAKE_DNS[t]
        return {"ip": ip, "family": fam, "name": t}
    if "." in t and " " not in t and all(ch.isalnum() or ch in "-." for ch in t):
        n = sum(ord(c) for c in t) % 200 + 1
        return {"ip": "198.51.100.%d" % n, "family": "ipv4", "name": t}
    return None


def fake_gw_target(family):
    """Fake gateway target - no route lookup, no MAC, no neighbour probe."""
    return FAKE_GW_V6 if family == "ipv6" else FAKE_GW


# ------------------------------------------------------------------ fake engine

_STAGE_AT = (0.9, 2.6, 4.5)
_PPS = {"low": 420, "medium": 900, "high": 1700, "insane": 2800}
_CONNS = {"low": 24, "medium": 48, "high": 80, "insane": 120}
_VICTIMS = [{"ip": "192.0.2.10", "name": "workstation"},
            {"ip": "192.0.2.23", "name": "smart-tv"},
            {"ip": "192.0.2.31", "name": "pi-hole"}]
_LOGS = {
    "wifi": [
        (0.0, "connected devices - sweeping segment"),
        (0.6, "segment sweep: 5 hosts found"),
        (2.4, "disconnect all - poisoning neighbour tables"),
        (2.5, "address resolution hijacked"),
        (4.6, "jam wifi - saturating airtime"),
        (4.8, "channel saturated"),
        (6.2, "DDoS active - flood engaged"),
        (6.4, "pressure sustained"),
    ],
    "website": [
        (0.0, "connected - resolving target"),
        (0.5, "reachable ports: 80,443"),
        (1.2, "service ports enumerated"),
        (2.6, "opening connections"),
        (4.4, "DDoS active - multi-vector flood"),
        (4.5, "ports http:80 tls:443"),
        (5.6, "pressure sustained"),
    ],
    "other": [
        (0.0, "connected - resolving target"),
        (0.5, "reachable ports: 53,80,443,8080,8443"),
        (1.2, "service ports enumerated"),
        (2.6, "opening connections"),
        (4.4, "DDoS active - multi-vector flood"),
        (4.5, "ports http:53,80,8080 tls:443,8443"),
        (4.6, "vectors: http x3/72conns \u00b7 pipeline 2 \u00b7 slowloris 16 \u00b7 "
              "rudy 16 \u00b7 tls-req x4 \u00b7 tls-hello x3/72 \u00b7 tls-slow 16 "
              "\u00b7 syn x2 \u00b7 raw-udp x1"),
        (5.8, "pressure sustained"),
    ],
}


class FakeEngine:
    """Timestamp-driven simulation - feeds the ops screen, sends nothing."""

    def __init__(self):
        self.lock = threading.RLock()
        self._reset()

    def _reset(self):
        self.running = False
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
        self.t0 = 0.0
        self.log_lines = []
        self.stats = {"packets": 0, "requests": 0, "devices": 0, "victims": 0,
                      "conns": 0, "pps": 0, "peak": 0}
        self._log_i = 0
        self._peak = 0

    def _stamp(self, at):
        return time.strftime("%H:%M:%S", time.localtime(self.t0 + at))

    def _advance_logs(self, el):
        script = _LOGS.get(self.kind, _LOGS["other"])
        if self.attack == "dos":
            script = [(at, txt.replace("DDoS active", "DoS active"))
                      for at, txt in script]
        while self._log_i < len(script) and el >= script[self._log_i][0]:
            at, txt = script[self._log_i]
            self.log_lines.append("%s  %s" % (self._stamp(at), txt))
            self._log_i += 1

    def _advance_stats(self, el):
        base = _PPS.get(self.intensity, 900)
        ramp = 0.55 + 0.45 * min(1.0, el / 3.0)
        wob = 0.86 + 0.14 * math.sin(el * 2.3) + 0.05 * math.sin(el * 7.1)
        pps = max(0, int(base * ramp * wob))
        self._peak = max(self._peak, pps)
        pk = int(base * max(0.0, el - 0.4) * 0.92 * ramp)
        rq = int(pk * (2.9 if self.attack == "ddos" else 0.55))
        conns = int(_CONNS.get(self.intensity, 48) * min(1.0, el / 3.0))
        wifi = self.kind == "wifi"
        self.stats = {
            "packets": pk, "requests": rq,
            "devices": 4 if wifi else 0,
            "victims": len(_VICTIMS) if wifi else 0,
            "conns": conns, "pps": pps, "peak": self._peak,
        }

    def _view(self):
        return {
            "running": self.running, "kind": self.kind, "attack": self.attack,
            "family": self.family, "target": self.target, "host": self.host,
            "ssid": self.ssid, "intensity": self.intensity,
            "duration": self.duration, "port": self.port,
            "stage": self.stage, "stage_label": self.stage_label,
            "elapsed": 0, "remaining": 0, "reason": self.stop_reason,
            "stats": dict(self.stats),
            "victims_detail": [dict(v) for v in _VICTIMS] if self.kind == "wifi" else [],
            "log": list(self.log_lines[-16:]),
        }

    # ------------------------------------------------------------------ api
    def start(self, kind, attack, family, target, ssid=None,
              intensity="medium", duration=0, port=0, host=None):
        with self.lock:
            if self.running:
                return {"ok": False, "error": "attack already running"}
            self._reset()
            self.running = True
            self.kind = kind
            self.attack = attack
            self.family = family
            self.target = target
            self.ssid = ssid
            self.intensity = intensity
            self.duration = int(duration or 0)
            self.port = int(port or 0)
            self.host = host
            self.t0 = time.time()
            self.stage = 1
            self._advance_logs(0.0)
            self._advance_stats(0.0)
            return {"ok": True}

    def stop(self, emergency=False):
        with self.lock:
            if not self.running:
                return
            self.running = False
            self.stop_reason = "emergency" if emergency else ""
            self.log_lines.append(
                "%s  %s" % (self._stamp(max(0.0, time.time() - self.t0)),
                            "emergency stop - connections closed" if emergency
                            else "connections closed"))

    def status(self):
        with self.lock:
            st = self._view()
            if not self.running:
                return st
            el = max(0.0, time.time() - self.t0)
            self._advance_logs(el)
            self._advance_stats(el)
            self.stage = 1 + sum(1 for t in _STAGE_AT if el >= t)
            st = self._view()
            st["elapsed"] = round(el, 1)
            if self.duration:
                st["remaining"] = max(0, int(round(self.duration - el)))
                if el >= self.duration:
                    self.running = False
                    self.stop_reason = "duration"
                    self.log_lines.append("%s  duration reached - auto stop" % self._stamp(el))
                    st = self._view()
            return st


# ------------------------------------------------------------------ patch + run

Q.detect_network = fake_detect_network
Q.scan_wifi_deep = fake_scan_wifi_deep
Q.deep_scan_local = fake_deep_scan_local
Q.resolve_host = fake_resolve_host
Q._gw_target = fake_gw_target
Q.ENG = FakeEngine()


def main():
    """Same loop as QuantumAttacks.main() - the UI stays the real one."""
    Q.enable_vt()
    app = Q.App()
    app.begin_detect()

    sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
    sys.stdout.flush()
    try:
        while True:
            app.tick()
            Q.draw(app)
            key = Q.wait_key(90 if (app.running or app.scan_state == "scanning"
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
            sys.stdout.write("\x1b[?25h\x1b[?1049l\x1b[0m")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
