"""Render the real Quantum Attacks console to SVG terminal screenshots.

Uses the live render_*() functions from QuantumAttacks.py with the same demo
state as `--demo`, converts the TrueColor ANSI output to SVG text spans.
Run:  python tools/make_screenshots.py
"""
import os
import re
import sys
import html
import pathlib

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import QuantumAttacks as Q  # noqa: E402

OUT = HERE / "assets" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)

ANSI = re.compile(r"\x1b\[([0-9;]*)m")
FG_DEFAULT = "#e8e8e6"
BG_DEFAULT = "#0a0a0b"

FONT = "'Cascadia Mono','JetBrains Mono','Fira Code',Consolas,'DejaVu Sans Mono',monospace"
CELL_W = 8.6      # advance width for font-size 14
FONT_SZ = 14
LINE_H = 20
PAD = 20
BAR_H = 30


def parse_line(s):
    """ANSI-styled string -> list of (text, fg, bg, bold)."""
    out = []
    fg = FG_DEFAULT
    bg = None
    bold = False
    pos = 0
    for m in ANSI.finditer(s):
        if m.start() > pos:
            out.append((s[pos:m.start()], fg, bg, bold))
        codes = m.group(1).split(";") if m.group(1) else ["0"]
        if codes[0] == "38" and codes[1] == "2":
            fg = "rgb(%s,%s,%s)" % tuple(codes[2:5])
        elif codes[0] == "48" and codes[1] == "2":
            bg = "rgb(%s,%s,%s)" % tuple(codes[2:5])
        elif codes[0] == "1":
            bold = True
        elif codes[0] == "0":
            fg, bg, bold = FG_DEFAULT, None, False
        pos = m.end()
    if pos < len(s):
        out.append((s[pos:], fg, bg, bold))
    return out


def to_svg(lines, title, cols=100):
    width = int(PAD * 2 + cols * CELL_W)
    height = int(BAR_H + PAD * 2 + len(lines) * LINE_H)
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
        'viewBox="0 0 %d %d">' % (width, height, width, height),
        '<rect width="100%" height="100%" rx="10" fill="#121214"/>',
        '<rect width="100%%" height="%d" rx="10" fill="#1b1b1f"/>' % BAR_H,
        '<rect y="%d" width="100%%" height="10" fill="#1b1b1f"/>' % (BAR_H - 10),
        '<circle cx="18" cy="15" r="5" fill="#ff5f57"/>',
        '<circle cx="36" cy="15" r="5" fill="#febc2e"/>',
        '<circle cx="54" cy="15" r="5" fill="#28c840"/>',
        '<text x="%d" y="19" fill="#9b9ba3" font-family="%s" font-size="11" '
        'text-anchor="middle">%s</text>' % (width // 2, FONT, html.escape(title)),
    ]
    for i, raw in enumerate(lines):
        y = BAR_H + PAD + (i + 1) * LINE_H - 6
        segs = parse_line(raw)
        x = PAD
        placed = []
        rects = []
        for text, fg, bg, bold in segs:
            text = text.expandtabs(8)
            if not text:
                continue
            placed.append((x, text, fg, bg, bold))
            if bg:
                rects.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s"/>'
                             % (x, y - FONT_SZ, len(text) * CELL_W, LINE_H - 1, bg))
            x += len(text) * CELL_W
        parts.extend(rects)
        spans = []
        for sx, text, fg, bg, bold in placed:
            if bg:
                fg = "#0a0a0b"
            bold_attr = ' font-weight="700"' if bold else ""
            spans.append(
                '<tspan x="%.1f" y="%d" fill="%s"%s>%s</tspan>'
                % (sx, y, fg, bold_attr, html.escape(text))
            )
        parts.append("".join(spans))
    parts.append("</svg>")
    return "\n".join(parts)


def save(name, lines, title, cols=None):
    maxc = max((Q.vlen(l) for l in lines), default=80)
    cols = cols or max(80, min(maxc + 2, 118))
    svg = to_svg(lines, title, cols)
    p = OUT / name
    p.write_text(svg, encoding="utf-8")
    print("wrote", p.name, "(%d lines)" % len(lines))


def demo_app():
    app = Q.App()
    app.net_state = "ready"
    app.net = Q._demo_net()
    app.net["public_ip"] = "203.0.113.42"
    app.net["geo"] = "Mumbai, Maharashtra, India · Reliance Jio"
    app.ip = "10.0.0.1"
    app.ip_auto = True
    app.kind = "wifi"
    app.dev_state = "ready"
    app.devices = Q._demo_devices()
    app.gw_ip = "10.0.0.1"
    app.dev_prefix = "10.0.0.0/24"
    app.detail_item = {"name": "Home_Network", "signal": 78, "auth": "WPA2-Personal",
                       "encryption": "CCMP", "hidden": False,
                       "bssids": [{"bssid": "02:11:22:33:44:55", "signal": 78,
                                   "band": "5 GHz", "channel": 36, "radio": "802.11ac"}]}
    app.sel = "Home_Network"
    app.scan_state = "picked"
    return app


WIDTH = 100


def main():
    app = demo_app()
    save("01-setup.svg", Q.render_setup(app, WIDTH), "Quantum Attacks — setup (Wi-Fi target)")

    app.detail = True
    save("02-wifi-profile.svg", Q.render_detail(app, WIDTH), "Quantum Attacks — Wi-Fi network profile")
    app.detail = False

    app._set_value("kind", "website")
    app.detail_item = Q._demo_devices()[3]
    app.ip = "10.0.0.31"
    app.detail = True
    save("03-host-dossier.svg", Q.render_detail(app, WIDTH), "Quantum Attacks — host dossier")
    app.detail = False

    app.detail_item = None
    app.addr_type = "link"
    app.link_text = "https://example.com/login"
    app.link_host = "example.com"
    app.link_ip = "93.184.216.34"
    app.ip = "93.184.216.34"
    app.ip_text = ""
    app.family = "ipv4"
    save("04-website-setup.svg", Q.render_setup(app, WIDTH), "Quantum Attacks — website target (link)")
    app.addr_type = "ip"
    app.link_text = app.link_host = app.link_ip = ""

    # "Other (any IP)" - address first, then confirm
    app._set_value("kind", "other")
    app.family = "ipv4"
    app.ip = app.ip_text = app.ip_host = ""
    app.focus = "address"
    save("07-other-address.svg", Q.render_setup(app, WIDTH), "Quantum Attacks - Other (any IP) target entry")
    app.ip = app.ip_text = "203.0.113.50"
    app.ip_host = "game.example.net"
    app.attack = "ddos"
    app.intensity = "high"
    app.duration = "60"
    app.focus = "start"
    save("08-other-confirm.svg", Q.render_setup(app, WIDTH), "Quantum Attacks - Other (any IP) confirm")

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
    save("05-attack-ops.svg", Q.render_ops(app, WIDTH), "Quantum Attacks — live operations")

    app2 = demo_app()
    app2.help = True
    save("06-help.svg", Q.render_help(WIDTH), "Quantum Attacks — help")


if __name__ == "__main__":
    main()
