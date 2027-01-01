# Changelog

## 2.1.1 — example-data screenshot prototype
- New `tools/screenshot_prototype.py`: UI-only prototype of the console — same screens and keys, fixed example data (`Example_WiFi`, `192.0.2.x`, `198.51.100.x`, `203.0.113.x`, `2001:db8::`, MAC `02:xx:...`); no detection, no scanning, no DNS, no sockets, no attack engine
- README screenshots are now real PNG console captures of the prototype (01-08)
- Proof docs and captures scrubbed to example values (RFC 5737 / RFC 3849); SVG generator removed

## 2.1 - Other (any IP) target class
- New target class **Other (Any IP)**: flood any IPv4/IPv6 address (game server, VPS, server, router, device)
- Wizard order for Other: Mode (DDoS/DoS) -> Protocol (IPv4/IPv6) -> IP Address -> intensity -> duration -> confirm
- Other probes a 48-port service + game-server set (Minecraft 25565, Source 27015, FiveM 30120, ARK 7777, Bedrock 19132, WireGuard 51820, ...) and floods every port
- Raw spoofed SYN + raw spoofed UDP workers take a port list param and run in Other mode for both DDoS and DoS
- UI: Other kind in the picker, ANY IP banner, all-ports ops line, STAGES_OTHER, help text, --demo section, 2 new SVG screenshots (07-other-address, 08-other-confirm)
- Proof: assets/proofs/proof-other-ddos.txt (DDoS low 6 s + DoS low 5 s on 1.1.1.1)
- README screenshots are now real PNG console captures from `tools/screenshot_prototype.py` (UI-only build, fixed example data: Example_WiFi, 192.0.2.x / 198.51.100.x / 203.0.113.x, 2001:db8::)
- Proof logs and docs scrubbed to example addresses (RFC 5737 / RFC 3849); SVG placeholder screenshots removed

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
