# Changelog

## 2.0 — cross-platform deep recon + amplified engine
- **Cross-platform**: Linux (nmcli / iw / iwlist / ip neigh), macOS (airport / ndp / arp -an), Termux; POSIX raw-mode input + key decoding
- **Deep recon**: device-kind classification, service fingerprinting (HTTP / TLS / TCP banners, Redis ping, new 33-port list), exposure findings (Telnet, SMB, RDP, SNMP, MQTT, Redis, PostgreSQL, TR-069, ttyd…), public IP + geo/ISP line, per-host IPv6 addresses
- **Engine**: scale ×2.5–3, raw spoofed UDP/ICMP flood, raw SYN + raw UDP to the Wi-Fi gateway, IPv6 included, faster stage transitions
- **UI**: VPN/tunnel warning in the header, geo line, host dossier shows kind / services / attention
- **Repo**: screenshots (SVG, generated from real renderers), proof captures, docs/PROOFS.md, requirements, LICENSE, .gitignore, .gitattributes, CHANGELOG

## 1.3 — tunnel-safe networking
- gateway resolved from the Wi-Fi adapter (not the default/VPN route)
- gateway MAC retries + OS ARP cache + ping fallback
- flood sockets bound to the Wi-Fi source IP, raw SYN routed through the Wi-Fi hop
- IPv4 + IPv6 poisoning together

## 1.2 — option descriptions removed from the step chooser; first git commit

## 1.0 — single-file console edition (Windows)
