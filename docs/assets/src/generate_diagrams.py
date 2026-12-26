#!/usr/bin/env python3
"""Generate all 10 V-WISE technical SVG diagrams with one unified visual style.

Design system:
- Canvas width: 1600 px on every diagram
- Solid background card readable in GitHub light and dark modes
- Font stack: Inter, Segoe UI, system-ui, sans-serif (and monospace for IPs/MACs)
- Minimum font size: >= 16 px everywhere (asserted at generation time)
- Consistent zone/layer colors across every diagram
- Solid = data, Dashed = authentication, Dotted = telemetry, Red = blocked/hostile only
- Legend included on every technical diagram (diagrams 2-10)
"""

from __future__ import annotations

import base64
import html
import pathlib
import re
import subprocess
import sys

ASSETS_DIR = pathlib.Path(__file__).resolve().parents[1]
LOGOS_DIR = ASSETS_DIR / "logos"
WIDTH = 1600
FONT_SANS = "Inter, 'Segoe UI', system-ui, -apple-system, sans-serif"
FONT_MONO = "'JetBrains Mono', Consolas, 'Courier New', monospace"

# Consistent palette across every diagram
C = {
    "bg_dark": "#0B1220",
    "bg_light": "#F8FAFC",
    "card_border": "#CBD5E1",
    "ink": "#0F172A",
    "muted": "#475569",
    "white": "#FFFFFF",
    # Layer / Zone fills and strokes
    "gcp_fill": "#E0F2FE",
    "gcp_stroke": "#0284C7",
    "pve_fill": "#EDE9FE",
    "pve_stroke": "#6D28D9",
    "net_fill": "#E2E8F0",
    "net_stroke": "#334155",
    "fw_fill": "#FEF3C7",
    "fw_stroke": "#B45309",
    "auth_fill": "#DCFCE7",
    "auth_stroke": "#15803D",
    "wifi_fill": "#CFFAFE",
    "wifi_stroke": "#0E7490",
    "wids_fill": "#FCE7F3",
    "wids_stroke": "#BE185D",
    "corp_fill": "#DBEAFE",
    "corp_stroke": "#1D4ED8",
    "guest_fill": "#FEF9C3",
    "guest_stroke": "#A16207",
    "quar_fill": "#F1F5F9",
    "quar_stroke": "#64748B",
    "bad_fill": "#FEE2E2",
    "bad_stroke": "#DC2626",
    # Line semantic colors
    "line_data": "#1E293B",
    "line_auth": "#15803D",
    "line_tel": "#0284C7",
    "line_bad": "#DC2626",
}


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def svg_header(height: int, title: str, bg: str = C["bg_light"], border: str = C["card_border"]) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-label="{esc(title)}">',
        "<defs>",
        f'  <marker id="arr-data" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="{C["line_data"]}"/></marker>',
        f'  <marker id="arr-auth" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="{C["line_auth"]}"/></marker>',
        f'  <marker id="arr-tel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="{C["line_tel"]}"/></marker>',
        f'  <marker id="arr-bad" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="{C["line_bad"]}"/></marker>',
        "  <linearGradient id=\"hero-grad\" x1=\"0%\" y1=\"0%\" x2=\"100%\" y2=\"100%\">",
        '    <stop offset="0%" stop-color="#0B1220"/>',
        '    <stop offset="60%" stop-color="#111C35"/>',
        '    <stop offset="100%" stop-color="#0F2942"/>',
        "  </linearGradient>",
        "</defs>",
        f'<rect x="2" y="2" width="{WIDTH - 4}" height="{height - 4}" rx="18" fill="{bg}" stroke="{border}" stroke-width="3"/>',
    ]


def add_title(out: list[str], title: str, subtitle: str) -> None:
    out.append(
        f'<text x="56" y="64" font-family="{FONT_SANS}" font-size="34" font-weight="700" fill="{C["ink"]}">{esc(title)}</text>'
    )
    out.append(
        f'<text x="56" y="98" font-family="{FONT_SANS}" font-size="18" fill="{C["muted"]}">{esc(subtitle)}</text>'
    )
    out.append(f'<line x1="56" y1="118" x2="{WIDTH - 56}" y2="118" stroke="{C["card_border"]}" stroke-width="2"/>')


def add_box(
    out: list[str],
    x: float,
    y: float,
    w: float,
    h: float,
    fill: str,
    stroke: str,
    title: str,
    lines: list[str] | None = None,
    *,
    title_size: int = 20,
    line_size: int = 16,
    mono_lines: bool = False,
    dashed: bool = False,
) -> None:
    dash = ' stroke-dasharray="10 6"' if dashed else ""
    out.append(
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2.5"{dash}/>'
    )
    cx = x + w / 2
    if not lines:
        out.append(
            f'<text x="{cx}" y="{y + h / 2 + 7}" text-anchor="middle" font-family="{FONT_SANS}" font-size="{title_size}" font-weight="700" fill="{C["ink"]}">{esc(title)}</text>'
        )
        return
    total_h = title_size + 10 + len(lines) * (line_size + 8)
    start_y = y + (h - total_h) / 2 + title_size
    out.append(
        f'<text x="{cx}" y="{start_y:.1f}" text-anchor="middle" font-family="{FONT_SANS}" font-size="{title_size}" font-weight="700" fill="{C["ink"]}">{esc(title)}</text>'
    )
    ff = FONT_MONO if mono_lines else FONT_SANS
    for idx, line in enumerate(lines):
        ly = start_y + 10 + (idx + 1) * (line_size + 8)
        out.append(
            f'<text x="{cx}" y="{ly:.1f}" text-anchor="middle" font-family="{ff}" font-size="{line_size}" fill="{C["ink"]}">{esc(line)}</text>'
        )


def add_line(
    out: list[str],
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    kind: str = "data",
    *,
    label: str = "",
    lx: float | None = None,
    ly: float | None = None,
    both_arrows: bool = False,
) -> None:
    styles = {
        "data": (C["line_data"], "", "arr-data"),
        "auth": (C["line_auth"], ' stroke-dasharray="10 6"', "arr-auth"),
        "tel": (C["line_tel"], ' stroke-dasharray="3 6"', "arr-tel"),
        "bad": (C["line_bad"], ' stroke-dasharray="8 5"', "arr-bad"),
    }
    color, dash, marker = styles[kind]
    start = f' marker-start="url(#{marker})"' if both_arrows else ""
    out.append(
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="2.5"{dash} marker-end="url(#{marker})"{start}/>'
    )
    if label:
        tx = lx if lx is not None else (x1 + x2) / 2
        ty = ly if ly is not None else (y1 + y2) / 2 - 10
        tw = max(72, len(label) * 9.5 + 18)
        out.append(f'<rect x="{tx - tw / 2:.1f}" y="{ty - 16:.1f}" width="{tw:.1f}" height="24" rx="6" fill="{C["white"]}" fill-opacity="0.94" stroke="{color}" stroke-width="1"/>')
        out.append(
            f'<text x="{tx:.1f}" y="{ty + 2:.1f}" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{color}">{esc(label)}</text>'
        )


def add_legend(out: list[str], y: int, include_bad: bool = True) -> None:
    out.append(f'<rect x="56" y="{y}" width="{WIDTH - 112}" height="52" rx="10" fill="{C["white"]}" stroke="{C["card_border"]}" stroke-width="2"/>')
    items = [
        ("Data (solid)", C["line_data"], ""),
        ("Authentication (dashed)", C["line_auth"], ' stroke-dasharray="10 6"'),
        ("Telemetry (dotted)", C["line_tel"], ' stroke-dasharray="3 6"'),
    ]
    if include_bad:
        items.append(("Blocked / Hostile (red)", C["line_bad"], ' stroke-dasharray="8 5"'))
    out.append(
        f'<text x="80" y="{y + 32}" font-family="{FONT_SANS}" font-size="16" font-weight="700" fill="{C["muted"]}">LEGEND:</text>'
    )
    cx = 190
    for text, color, dash in items:
        out.append(f'<line x1="{cx}" y1="{y + 26}" x2="{cx + 58}" y2="{y + 26}" stroke="{color}" stroke-width="3"{dash}/>')
        out.append(
            f'<text x="{cx + 70}" y="{y + 32}" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{color}">{esc(text)}</text>'
        )
        cx += 330


def embed_logo(
    filename: str,
    x: float,
    y: float,
    w: float,
    h: float,
    *,
    badge: bool = False,
    pad: float = 5,
    rx: float = 8,
    stroke: str | None = None,
) -> str:
    """Embed a local vendor SVG or PNG logo as a self-contained data-URI <image> element."""
    path = LOGOS_DIR / filename
    raw = path.read_bytes()
    if filename.endswith(".svg"):
        mime = "image/svg+xml"
    elif filename.endswith(".png"):
        mime = "image/png"
    else:
        raise ValueError(f"Unsupported logo type: {filename}")
    b64 = base64.b64encode(raw).decode("ascii")
    parts: list[str] = []
    if badge:
        sc = f' stroke="{stroke}" stroke-width="1.5"' if stroke else ""
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx:.1f}" fill="#FFFFFF"{sc}/>')
        ix, iy, iw, ih = x + pad, y + pad, w - 2 * pad, h - 2 * pad
    else:
        ix, iy, iw, ih = x, y, w, h
    parts.append(
        f'<image x="{ix:.1f}" y="{iy:.1f}" width="{iw:.1f}" height="{ih:.1f}" '
        f'href="data:{mime};base64,{b64}" preserveAspectRatio="xMidYMid meet"/>'
    )
    return "\n".join(parts)


def assert_min_font_size(svg_text: str, name: str) -> None:
    for m in re.finditer(r'font-size="([0-9.]+)"', svg_text):
        sz = float(m.group(1))
        if sz < 16:
            raise AssertionError(f"{name}: font-size {sz} < 16 px")


def save_svg(name: str, lines: list[str]) -> pathlib.Path:
    lines.append("</svg>")
    content = "\n".join(lines) + "\n"
    assert_min_font_size(content, name)
    path = ASSETS_DIR / name
    path.write_text(content, encoding="utf-8", newline="\n")
    return path


def make_hero() -> pathlib.Path:
    h = 460
    out = svg_header(h, "V-WISE Project Banner", bg="url(#hero-grad)", border="#1E3A5F")
    # Subtle geometric signal arcs (right side)
    for r, op in ((90, 0.35), (150, 0.25), (210, 0.18), (270, 0.12)):
        out.append(
            f'<circle cx="1360" cy="230" r="{r}" fill="none" stroke="#38BDF8" stroke-width="3" opacity="{op}"/>'
        )
    out.append('<circle cx="1360" cy="230" r="18" fill="#38BDF8"/>')
    out.append('<circle cx="1290" cy="145" r="9" fill="#22C55E"/>')
    out.append('<circle cx="1445" cy="165" r="9" fill="#F59E0B"/>')
    out.append('<circle cx="1430" cy="310" r="9" fill="#F43F5E"/>')
    out.append('<line x1="1360" y1="230" x2="1290" y2="145" stroke="#22C55E" stroke-width="2" stroke-dasharray="6 5"/>')
    out.append('<line x1="1360" y1="230" x2="1445" y2="165" stroke="#F59E0B" stroke-width="2" stroke-dasharray="4 5"/>')
    out.append('<line x1="1360" y1="230" x2="1430" y2="310" stroke="#F43F5E" stroke-width="2" stroke-dasharray="6 4"/>')

    # Badge
    out.append('<rect x="80" y="68" width="410" height="38" rx="19" fill="#0F2942" stroke="#38BDF8" stroke-width="2"/>')
    out.append(
        f'<text x="285" y="93" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="700" fill="#7DD3FC">ISOLATED DEFENSIVE LAB · NO REAL RADIOS</text>'
    )
    out.append(
        f'<text x="80" y="198" font-family="{FONT_SANS}" font-size="92" font-weight="800" fill="#F8FAFC" letter-spacing="2">V-WISE</text>'
    )
    out.append(
        f'<text x="80" y="254" font-family="{FONT_SANS}" font-size="28" font-weight="500" fill="#CBD5E1">Virtualized Wireless Infrastructure Security Environment</text>'
    )
    out.append(
        f'<text x="80" y="294" font-family="{FONT_SANS}" font-size="19" fill="#94A3B8">Reproducible enterprise WLAN security lab inside one nested-KVM GCP VM</text>'
    )
    pills = [
        ("google-cloud.svg", "GCP", "#0284C7", 28),
        ("proxmox.svg", "Proxmox VE 9", "#6D28D9", 28),
        ("pfsense.svg", "pfSense CE", "#B45309", 28),
        ("freeradius.svg", "FreeRADIUS 3.2", "#15803D", 28),
        ("mininet-wifi.png", "Mininet-WiFi", "#0E7490", 52),
        ("python.svg", "Python WIDS", "#BE185D", 28),
        ("grafana.svg", "Grafana", "#F46800", 28),
    ]
    px = 80
    for icon, label, stroke, icon_w in pills:
        pw = icon_w + 18 + len(label) * 10.2 + 24
        out.append(f'<rect x="{px:.1f}" y="346" width="{pw:.1f}" height="46" rx="10" fill="#111C35" stroke="{stroke}" stroke-width="2"/>')
        out.append(embed_logo(icon, px + 8, 353, icon_w + 6, 32, badge=True, pad=3, rx=6))
        tx = px + 8 + icon_w + 6 + 12
        out.append(
            f'<text x="{tx:.1f}" y="375" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="#E2E8F0">{esc(label)}</text>'
        )
        px += pw + 12
    return save_svg("hero.svg", out)


def make_architecture() -> pathlib.Path:
    h = 920
    out = svg_header(h, "V-WISE Seven-Layer Architecture")
    add_title(out, "V-WISE Seven-Layer Architecture", "Complete stack inside a single GCP n2-standard-4 host with nested virtualization")
    layers = [
        ("L7", "Monitoring, WIDS & Evidence", "9-module Python WIDS · FastAPI TLS (:8443) · SQLite · Grafana (:3000) · VLAN 60", C["wids_fill"], C["wids_stroke"], [("python.svg", 46), ("fastapi.svg", 46), ("sqlite.svg", 46), ("grafana.svg", 46)]),
        ("L6", "Enforcement & Segmentation", "pfSense CE 2.8.1 (VM 101) · Default Deny · Inter-VLAN Routing · NAT · DHCP · Syslog", C["fw_fill"], C["fw_stroke"], [("pfsense.svg", 46)]),
        ("L5", "AAA & Two-Tier PKI", "FreeRADIUS 3.2 (VM 102) · 802.1X EAP-TLS · Offline Root + Issuing CA · CRL · VLAN 20", C["auth_fill"], C["auth_stroke"], [("freeradius.svg", 46), ("openssl.svg", 46)]),
        ("L4", "Virtual Wireless Core", "Mininet-WiFi (VM 103) · mac80211_hwsim · wmediumd · hostapd · hwsim0 TLS Sensor", C["wifi_fill"], C["wifi_stroke"], [("mininet-wifi.png", 108), ("ubuntu.svg", 46)]),
        ("L3", "Virtual Switching & VLAN Fabric", "vmbr0 Transit (172.31.254.0/30, MTU 1460) · vmbr1 VLAN-Aware (10-60) · No ens4 Bridge", C["net_fill"], C["net_stroke"], [("debian.svg", 46)]),
        ("L2", "Hypervisor Layer", "Proxmox VE 9.x on Debian 13 (Trixie) · LVM-thin Storage (No ZFS, No Ceph) · 4 VMs", C["pve_fill"], C["pve_stroke"], [("proxmox.svg", 46), ("debian.svg", 46)]),
        ("L1", "Cloud Infrastructure Host", "GCP n2-standard-4 (4 vCPU, 16 GB, 120 GB pd-balanced) · Nested KVM · Cloud NAT", C["gcp_fill"], C["gcp_stroke"], [("google-cloud.svg", 46)]),
    ]
    y = 148
    for code, title, desc, fill, stroke, icons in layers:
        out.append(f'<rect x="76" y="{y}" width="1364" height="82" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>')
        out.append(f'<rect x="92" y="{y + 16}" width="76" height="50" rx="8" fill="{stroke}"/>')
        out.append(f'<text x="130" y="{y + 49}" text-anchor="middle" font-family="{FONT_SANS}" font-size="22" font-weight="800" fill="#FFFFFF">{code}</text>')
        out.append(f'<text x="192" y="{y + 38}" font-family="{FONT_SANS}" font-size="22" font-weight="700" fill="{C["ink"]}">{esc(title)}</text>')
        out.append(f'<text x="192" y="{y + 66}" font-family="{FONT_SANS}" font-size="16" fill="{C["ink"]}">{esc(desc)}</text>')
        rx = 1424
        for icon_file, iw in reversed(icons):
            rx -= iw
            out.append(embed_logo(icon_file, rx, y + 18, iw, 46, badge=True, pad=5, rx=8, stroke=stroke))
            rx -= 10
        y += 98
    # Semantic side telemetry flow in its own clean gutter to the right of all layer bars
    out.append(f'<path d="M 1440 484 L 1510 484 L 1510 189 L 1442 189" fill="none" stroke="{C["line_tel"]}" stroke-width="3" stroke-dasharray="3 6" marker-end="url(#arr-tel)"/>')
    out.append(f'<rect x="1456" y="324" width="108" height="26" rx="6" fill="{C["white"]}" stroke="{C["line_tel"]}" stroke-width="1.2"/>')
    out.append(f'<text x="1510" y="343" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_tel"]}">Telemetry</text>')
    add_legend(out, 840, include_bad=False)
    return save_svg("architecture.svg", out)


def make_gcp_nesting() -> pathlib.Path:
    h = 780
    out = svg_header(h, "GCP Nested Virtualization and VM Resource Allocation")
    add_title(out, "GCP Host, Proxmox VE 9, and VM Allocations", "Nested KVM layout on n2-standard-4 (4 vCPU, 16 GB RAM, 120 GB pd-balanced)")
    # Outer GCP container
    out.append(f'<rect x="56" y="142" width="1488" height="546" rx="16" fill="{C["gcp_fill"]}" stroke="{C["gcp_stroke"]}" stroke-width="3"/>')
    out.append(embed_logo("google-cloud.svg", 82, 152, 42, 42, badge=True, pad=4, rx=8, stroke=C["gcp_stroke"]))
    out.append(f'<text x="136" y="180" font-family="{FONT_SANS}" font-size="21" font-weight="700" fill="{C["gcp_stroke"]}">GCP n2-standard-4 (4 vCPU · 16 GB RAM · 120 GB pd-balanced · Nested KVM · canIpForward · No Public IP)</text>')
    # IAP + Cloud NAT chips at top right (tall enough for clean vertical padding)
    add_box(out, 1106, 194, 204, 68, C["white"], C["gcp_stroke"], "IAP SSH Only", ["35.235.240.0/20"], title_size=17, line_size=16)
    add_box(out, 1326, 194, 190, 68, C["white"], C["gcp_stroke"], "Cloud NAT", ["L3 egress only"], title_size=17, line_size=16)
    # Inner Proxmox container
    out.append(f'<rect x="84" y="278" width="1432" height="390" rx="14" fill="{C["pve_fill"]}" stroke="{C["pve_stroke"]}" stroke-width="2.5"/>')
    out.append(embed_logo("proxmox.svg", 108, 287, 38, 38, badge=True, pad=4, rx=7, stroke=C["pve_stroke"]))
    out.append(f'<text x="156" y="313" font-family="{FONT_SANS}" font-size="20" font-weight="700" fill="{C["pve_stroke"]}">Proxmox VE 9.x on Debian 13 (Trixie) · LVM-thin Storage (No ZFS, No Ceph) · ens4 Terminated at L3</text>')

    # Host reserve bar
    add_box(
        out,
        112,
        336,
        1376,
        74,
        C["white"],
        C["pve_stroke"],
        "Host Reserve (Proxmox VE 9 + Linux Bridges + nftables + SSH Jump)",
        ["RAM: 2.5 GB reserved (host + overhead)   ·   Disk: 16 GB   ·   CPU: Shared   ·   Jump IP: 10.20.10.2"],
        title_size=19,
        line_size=16,
    )

    # 4 VM cards with vendor badges
    vms = [
        ("VM 101 · VM-PFSENSE-GW", ["pfSense CE 2.8.1", "1 vCPU · 2.0 GB RAM", "16 GB Disk · UFS", "vmbr0 + vmbr1 trunk"], C["fw_fill"], C["fw_stroke"], [("pfsense.svg", 42)]),
        ("VM 102 · VM-RADIUS-PKI", ["Ubuntu 22.04 + FR 3.2", "1 vCPU · 1.5 GB RAM", "16 GB Disk · LVM-thin", "VLAN 20 (10.20.20.10)"], C["auth_fill"], C["auth_stroke"], [("freeradius.svg", 42), ("openssl.svg", 42)]),
        ("VM 103 · VM-WIFI-CORE", ["Mininet-WiFi + hwsim", "2 vCPU · 5.5 GB RAM", "32 GB Disk · LVM-thin", "Trunk VLAN 10,30,40,50"], C["wifi_fill"], C["wifi_stroke"], [("mininet-wifi.png", 98), ("ubuntu.svg", 42)]),
        ("VM 104 · VM-WIDS-MON", ["WIDS + API + Grafana", "2 vCPU · 4.0 GB RAM", "28 GB Disk · LVM-thin", "VLAN 60 (10.20.60.10)"], C["wids_fill"], C["wids_stroke"], [("python.svg", 42), ("grafana.svg", 42)]),
    ]
    vx = 112
    vw = 324
    gap = 26
    for title, lines, fill, stroke, icons in vms:
        out.append(f'<rect x="{vx}" y="434" width="{vw}" height="198" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>')
        total_iw = sum(iw for _, iw in icons) + (len(icons) - 1) * 10
        ix = vx + (vw - total_iw) / 2
        for icon_file, iw in icons:
            out.append(embed_logo(icon_file, ix, 446, iw, 40, badge=True, pad=4, rx=7, stroke=stroke))
            ix += iw + 10
        out.append(f'<text x="{vx + vw / 2}" y="514" text-anchor="middle" font-family="{FONT_SANS}" font-size="19" font-weight="700" fill="{C["ink"]}">{esc(title)}</text>')
        for idx, line in enumerate(lines):
            out.append(
                f'<text x="{vx + vw / 2}" y="{544 + idx * 24}" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" fill="{C["ink"]}">{esc(line)}</text>'
            )
        vx += vw + gap

    # Summary strip positioned cleanly inside Proxmox container below VM boxes
    out.append(
        f'<text x="800" y="655" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["ink"]}">'
        "Committed VM RAM: 2.0 + 1.5 + 5.5 + 4.0 = 13.0 GB (+ 2.5 GB host reserve = 15.5 GB / 16.0 GB)   ·   VM Disk: 92 GB + 16 GB host = 108 GB / 120 GB"
        "</text>"
    )
    add_legend(out, 706, include_bad=False)
    return save_svg("gcp-nesting.svg", out)


def make_network() -> pathlib.Path:
    h = 840
    out = svg_header(h, "V-WISE Bridges, VLANs, Subnets, and Gateways")
    add_title(out, "Virtual Network Fabric: Bridges, VLANs, and Subnets", "L3 termination on ens4 with MASQUERADE; VLAN-aware vmbr1 isolates tags 10-60")

    # Top row: Cloud NAT -> ens4 -> vmbr0 -> pfSense
    add_box(out, 56, 152, 230, 88, C["gcp_fill"], C["gcp_stroke"], "Cloud NAT / Internet", ["Outbound only", "No public IP"], title_size=18, line_size=16)
    add_box(out, 360, 152, 260, 88, C["net_fill"], C["net_stroke"], "L1 Host (ens4)", ["L3 MASQUERADE", "MTU 1460 · No Bridge"], title_size=18, line_size=16)
    add_box(out, 696, 152, 280, 88, C["net_fill"], C["net_stroke"], "vmbr0 Transit (/30)", ["172.31.254.0/30", "Host .1 · WAN .2"], title_size=18, line_size=16, mono_lines=True)
    add_box(out, 1060, 152, 484, 88, C["fw_fill"], C["fw_stroke"], "VM-PFSENSE-GW (VM 101)", ["vtnet0 WAN .2  |  vtnet1 VLAN trunk", "VirtIO offloads disabled"], title_size=19, line_size=16)

    add_line(out, 286, 196, 358, 196, "data")
    add_line(out, 620, 196, 694, 196, "data", label="NAT", lx=657, ly=176)
    add_line(out, 976, 196, 1058, 196, "data")

    # Central vmbr1 bar
    out.append(f'<line x1="1302" y1="240" x2="1302" y2="306" stroke="{C["line_data"]}" stroke-width="4"/>')
    add_box(out, 56, 306, 1488, 66, C["net_fill"], C["net_stroke"], "vmbr1 — VLAN-Aware Linux Bridge (bridge-vids 10-60 · Guests attach here ONLY · Never bridge ens4)", title_size=19)

    vlans = [
        ("VLAN 10 · MGMT", ["10.20.10.0/24", "GW: 10.20.10.1", "Jump: .2", "AP NAS: .10"], C["pve_fill"], C["pve_stroke"]),
        ("VLAN 20 · AUTH", ["10.20.20.0/24", "GW: 10.20.20.1", "FreeRADIUS: .10", "UDP 1812/1813"], C["auth_fill"], C["auth_stroke"]),
        ("VLAN 30 · CORP", ["10.20.30.0/24", "GW: 10.20.30.1", "DHCP .100-.200", "AP-CORP-01"], C["corp_fill"], C["corp_stroke"]),
        ("VLAN 40 · GUEST", ["10.20.40.0/24", "GW: 10.20.40.1", "DHCP .100-.200", "AP-GUEST-01"], C["guest_fill"], C["guest_stroke"]),
        ("VLAN 50 · QUAR", ["10.20.50.0/24", "GW: 10.20.50.1", "DHCP .100-.150", "Deny All"], C["quar_fill"], C["quar_stroke"]),
        ("VLAN 60 · SEC", ["10.20.60.0/24", "GW: 10.20.60.1", "WIDS/API: .10", ":8443 · :3000"], C["wids_fill"], C["wids_stroke"]),
    ]
    bx = 56
    bw = 232
    gap = 19
    for title, lines, fill, stroke in vlans:
        cx = bx + bw / 2
        out.append(f'<line x1="{cx:.1f}" y1="372" x2="{cx:.1f}" y2="432" stroke="{stroke}" stroke-width="3"/>')
        add_box(out, bx, 434, bw, 200, fill, stroke, title, lines, title_size=18, line_size=16, mono_lines=True)
        bx += bw + gap

    # Cross-VLAN key flows below cards (routed in clean gutters below boxes)
    out.append(f'<path d="M 172 634 L 172 662 L 423 662 L 423 636" fill="none" stroke="{C["line_auth"]}" stroke-width="2.5" stroke-dasharray="10 6" marker-end="url(#arr-auth)"/>')
    out.append(f'<rect x="200" y="670" width="196" height="24" rx="6" fill="{C["white"]}" stroke="{C["line_auth"]}" stroke-width="1"/>')
    out.append(f'<text x="298" y="688" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_auth"]}">RADIUS 1812/1813</text>')
    out.append(f'<path d="M 455 634 L 455 706 L 1428 706 L 1428 636" fill="none" stroke="{C["line_tel"]}" stroke-width="2.5" stroke-dasharray="3 6" marker-end="url(#arr-tel)"/>')
    out.append(f'<rect x="780" y="694" width="290" height="24" rx="6" fill="{C["white"]}" stroke="{C["line_tel"]}" stroke-width="1"/>')
    out.append(f'<text x="925" y="712" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_tel"]}">Telemetry :8443 / Syslog :514</text>')
    out.append(
        f'<text x="800" y="748" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["bad_stroke"]}">'
        "Note: Rejected 802.1X stations receive no port and no IP. VLAN 50 applies only to Access-Accept carrying Tunnel-Private-Group-Id=50."
        "</text>"
    )
    add_legend(out, 766, include_bad=False)
    return save_svg("network.svg", out)


def make_firewall_zones() -> pathlib.Path:
    h = 880
    out = svg_header(h, "pfSense Firewall Zones and Rule Order")
    add_title(out, "Firewall Trust Zones and Allowed / Blocked Flows", "First-match-wins evaluation on the incoming interface (pfSense CE 2.8.1)")

    # Left column: source zones
    add_box(out, 56, 146, 320, 96, C["corp_fill"], C["corp_stroke"], "VLAN 30 · CORP", ["10.20.30.0/24", "1. Deny internal ABOVE allow"], title_size=19, line_size=16)
    add_box(out, 56, 266, 320, 96, C["guest_fill"], C["guest_stroke"], "VLAN 40 · GUEST", ["10.20.40.0/24", "1. Allow DNS ABOVE RFC1918"], title_size=19, line_size=16)
    add_box(out, 56, 386, 320, 96, C["quar_fill"], C["quar_stroke"], "VLAN 50 · QUAR", ["10.20.50.0/24", "Drop all (logged)"], title_size=19, line_size=16)
    add_box(out, 56, 506, 320, 96, C["pve_fill"], C["pve_stroke"], "VLAN 10 · MGMT", ["10.20.10.10 (AP NAS)", "10.20.10.2 (Jump host)"], title_size=19, line_size=16)
    add_box(out, 56, 626, 320, 96, C["auth_fill"], C["auth_stroke"], "VLAN 20 · AUTH", ["10.20.20.10", "FreeRADIUS 3.2"], title_size=19, line_size=16)

    # Center: pfSense engine
    add_box(out, 610, 210, 340, 440, C["fw_fill"], C["fw_stroke"], "pfSense CE 2.8.1", [
        "Incoming-interface",
        "first-match-wins",
        "",
        "Explicit logged",
        "default deny last",
        "on every VLAN",
        "",
        "WAN (vtnet0):",
        "zero inbound pass",
    ], title_size=22, line_size=17)

    # Right column: destinations
    add_box(out, 1180, 152, 360, 110, C["gcp_fill"], C["gcp_stroke"], "Internet (via Cloud NAT)", ["TCP 80, 443 egress", "UDP 123 NTP (infra)"], title_size=19, line_size=16)
    add_box(out, 1180, 296, 360, 110, C["fw_fill"], C["fw_stroke"], "Gateway Services (.1)", ["UDP/TCP 53 DNS (allowed)", "TCP 22/80/443 (CORP blocked)"], title_size=19, line_size=16)
    add_box(out, 1180, 440, 360, 110, C["auth_fill"], C["auth_stroke"], "FreeRADIUS (10.20.20.10)", ["UDP 1812 auth, 1813 acct", "From 10.20.10.10 only"], title_size=19, line_size=16)
    add_box(out, 1180, 584, 360, 110, C["wids_fill"], C["wids_stroke"], "WIDS / SEC (10.20.60.10)", ["TCP 8443 TLS, 514 Syslog", "From VLAN 10 & 20 only"], title_size=19, line_size=16)

    # Left -> Center arrows
    add_line(out, 376, 194, 608, 270, "data", label="Web/DNS", lx=488, ly=208)
    add_line(out, 376, 314, 608, 330, "data", label="DNS+Web", lx=488, ly=300)
    add_line(out, 376, 434, 608, 434, "bad", label="BLOCK ALL", lx=492, ly=416)
    add_line(out, 376, 554, 608, 510, "auth", label="RADIUS", lx=488, ly=514)
    add_line(out, 376, 674, 608, 590, "tel", label="Syslog/API", lx=494, ly=614)

    # Center -> Right arrows
    add_line(out, 950, 280, 1178, 207, "data", label="80/443", lx=1066, ly=218)
    add_line(out, 950, 350, 1178, 351, "data", label="DNS 53", lx=1066, ly=332)
    add_line(out, 950, 470, 1178, 495, "auth", label="1812/1813", lx=1066, ly=464)
    add_line(out, 950, 550, 1178, 638, "tel", label="8443/514", lx=1066, ly=576)

    # Red callout in its own clean band below all boxes
    out.append(
        f'<text x="800" y="772" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="700" fill="{C["bad_stroke"]}">'
        "BLOCKED (red, logged): CORP -&gt; internal VLANs &amp; gateway admin  ·  GUEST -&gt; RFC1918  ·  QUAR -&gt; any  ·  WAN inbound -&gt; any"
        "</text>"
    )
    add_legend(out, 804, include_bad=True)
    return save_svg("firewall-zones.svg", out)


def make_wifi_topology() -> pathlib.Path:
    h = 880
    out = svg_header(h, "Virtual Wireless Core Topology")
    add_title(out, "Virtual Wireless Topology (VM-WIFI-CORE)", "Mininet-WiFi with mac80211_hwsim, wmediumd, hostapd, wpa_supplicant, and hwsim0 sensor")

    # Outer VM-WIFI-CORE box
    out.append(f'<rect x="56" y="142" width="1110" height="640" rx="16" fill="{C["wifi_fill"]}" stroke="{C["wifi_stroke"]}" stroke-width="2.5"/>')
    out.append(f'<text x="84" y="178" font-family="{FONT_SANS}" font-size="20" font-weight="700" fill="{C["wifi_stroke"]}">VM-WIFI-CORE (VM 103 · 2 vCPU · 5.5 GB RAM · Trunk VLAN 10,30,40,50 · wmediumd)</text>')

    # AP boxes (lowered slightly to leave a clean RADIUS routing corridor above them)
    add_box(out, 96, 250, 310, 146, C["corp_fill"], C["corp_stroke"], "AP-CORP-01", [
        "VWISE-CORPORATE",
        "02:00:00:00:10:01",
        "Ch 36 · WPA3-Ent 128-bit",
        "PMF req · VLAN 30 · NAS .10",
    ], title_size=20, line_size=16)

    add_box(out, 456, 250, 310, 146, C["guest_fill"], C["guest_stroke"], "AP-GUEST-01", [
        "VWISE-GUEST",
        "02:00:00:00:10:02",
        "Ch 11 · WPA3-SAE",
        "ap_isolate=1 · VLAN 40",
    ], title_size=20, line_size=16)

    add_box(out, 816, 250, 310, 146, C["bad_fill"], C["bad_stroke"], "AP-ROGUE-01 (Lab Only)", [
        "Evil Twin / VWISE-FREE-WIFI",
        "02:00:00:00:99:01",
        "Virtual radio only",
        "Triggers W-07 Critical alert",
    ], title_size=19, line_size=16, dashed=True)

    # Station boxes (spaced further down to give clean arrow corridor)
    add_box(out, 96, 510, 310, 118, C["auth_fill"], C["auth_stroke"], "STA-EMP-01", [
        "Valid clientAuth cert",
        "EAP-TLS -> 10.20.30.x",
    ], title_size=19, line_size=16)

    add_box(out, 456, 510, 310, 118, C["guest_fill"], C["guest_stroke"], "STA-GUEST-01", [
        "WPA3-SAE passphrase",
        "10.20.40.x (isolated)",
    ], title_size=19, line_size=16)

    add_box(out, 816, 510, 310, 118, C["bad_fill"], C["bad_stroke"], "STA-UNAUTH-01", [
        "Missing / invalid /",
        "expired / revoked cert",
    ], title_size=19, line_size=16)

    # Sensor bar inside VM-WIFI-CORE
    add_box(out, 96, 672, 1030, 82, C["white"], C["gcp_stroke"], "hwsim0 Passive Frame Sensor (hwsim_sensor.py)", [
        "Exists only inside VM-WIFI-CORE · Passive sniff (never transmits) · Local PCAP ring buffer · gzip batches over TLS",
    ], title_size=19, line_size=16)

    # RADIUS arrow routed cleanly ABOVE AP-GUEST-01 and AP-ROGUE-01
    out.append(f'<path d="M 251 250 L 251 214 L 1390 214 L 1390 248" fill="none" stroke="{C["line_auth"]}" stroke-width="2.5" stroke-dasharray="10 6" marker-end="url(#arr-auth)"/>')
    out.append(f'<rect x="690" y="198" width="248" height="24" rx="6" fill="{C["white"]}" stroke="{C["line_auth"]}" stroke-width="1"/>')
    out.append(f'<text x="814" y="216" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_auth"]}">RADIUS (VLAN 10 -&gt; 20)</text>')

    # Connections inside VM-WIFI-CORE (clean non-overlapping labels)
    add_line(out, 251, 510, 251, 398, "auth", label="802.1X EAP-TLS", lx=251, ly=456)
    add_line(out, 611, 510, 611, 398, "data", label="WPA3-SAE", lx=611, ly=482)
    add_line(out, 880, 510, 390, 398, "bad", label="Reject / No IP", lx=792, ly=438)
    # Beacons routed along the right margin outside STA-UNAUTH-01
    out.append(f'<path d="M 1126 324 L 1146 324 L 1146 710 L 1128 710" fill="none" stroke="{C["line_tel"]}" stroke-width="2.5" stroke-dasharray="3 6" marker-end="url(#arr-tel)"/>')
    out.append(f'<rect x="1038" y="446" width="96" height="24" rx="6" fill="{C["white"]}" stroke="{C["line_tel"]}" stroke-width="1"/>')
    out.append(f'<text x="1086" y="464" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_tel"]}">Beacons</text>')

    add_line(out, 251, 628, 251, 670, "tel")
    add_line(out, 611, 628, 611, 670, "tel")
    add_line(out, 971, 628, 971, 670, "tel")

    # Right column external targets
    add_box(out, 1236, 250, 308, 134, C["auth_fill"], C["auth_stroke"], "FreeRADIUS 3.2", [
        "VM-RADIUS-PKI (VLAN 20)",
        "10.20.20.10:1812/1813",
        "EAP-TLS + CRL check",
    ], title_size=19, line_size=16)

    add_box(out, 1236, 646, 308, 128, C["wids_fill"], C["wids_stroke"], "WIDS Evidence API", [
        "VM-WIDS-MON (VLAN 60)",
        "https://10.20.60.10:8443",
        "Bearer Auth · CA-pinned TLS",
    ], title_size=19, line_size=16)

    add_line(out, 1126, 712, 1234, 712, "tel", label="TLS", lx=1198, ly=690)

    add_legend(out, 804, include_bad=True)
    return save_svg("wifi-topology.svg", out)


def make_eap_tls_flow() -> pathlib.Path:
    h = 880
    out = svg_header(h, "802.1X EAP-TLS Authentication Sequence and Failure Paths")
    add_title(out, "EAP-TLS Authentication Sequence and Failure Paths", "Mutual X.509 certificate verification with CRL checks and fail-closed enforcement")

    actors = [
        (220, "Supplicant", "STA-EMP-01 / UNAUTH", C["corp_fill"], C["corp_stroke"]),
        (600, "Authenticator", "AP-CORP-01 (hostapd)", C["wifi_fill"], C["wifi_stroke"]),
        (1000, "AAA Server", "FreeRADIUS 3.2 (.20.10)", C["auth_fill"], C["auth_stroke"]),
        (1380, "PKI / CRL", "Issuing CA + CRL", C["pve_fill"], C["pve_stroke"]),
    ]
    for cx, title, sub, fill, stroke in actors:
        add_box(out, cx - 140, 146, 280, 74, fill, stroke, title, [sub], title_size=19, line_size=16)
        out.append(f'<line x1="{cx}" y1="220" x2="{cx}" y2="770" stroke="{C["card_border"]}" stroke-width="2.5" stroke-dasharray="8 6"/>')

    # Happy path box (extra vertical room so labels never touch header text)
    out.append(f'<rect x="64" y="242" width="1472" height="252" rx="10" fill="{C["auth_fill"]}" fill-opacity="0.35" stroke="{C["auth_stroke"]}" stroke-width="2"/>')
    out.append(f'<text x="84" y="272" font-family="{FONT_SANS}" font-size="17" font-weight="700" fill="{C["auth_stroke"]}">HAPPY PATH — Valid clientAuth Certificate (W-01)</text>')
    add_line(out, 220, 316, 600, 316, "auth", label="1. EAPOL-Start / Identity", lx=410, ly=300)
    add_line(out, 600, 348, 1000, 348, "auth", label="2. RADIUS Access-Request", lx=800, ly=332)
    add_line(out, 1000, 384, 220, 384, "auth", label="3. Server Cert (SAN: radius.vwise.local)", lx=610, ly=368)
    add_line(out, 220, 418, 1000, 418, "auth", label="4. Client Cert + Finished (TLS 1.2+)", lx=610, ly=402)
    add_line(out, 1000, 444, 1380, 444, "auth", label="5. Chain + CRL OK", lx=1190, ly=428)
    add_line(out, 1000, 476, 600, 476, "auth", label="6. Access-Accept -> DHCP 10.20.30.x", lx=800, ly=460)

    # Failure Path 1
    out.append(f'<rect x="64" y="510" width="1472" height="84" rx="10" fill="{C["bad_fill"]}" fill-opacity="0.45" stroke="{C["bad_stroke"]}" stroke-width="2"/>')
    out.append(f'<text x="84" y="536" font-family="{FONT_SANS}" font-size="17" font-weight="700" fill="{C["bad_stroke"]}">FAILURE A — Expired / Self-Signed / Revoked Client Cert (W-02, W-03)</text>')
    add_line(out, 1380, 574, 1000, 574, "bad", label="CRL / verify FAIL", lx=1190, ly=558)
    add_line(out, 1000, 574, 600, 574, "bad", label="Access-Reject -> No Port, No IP", lx=800, ly=558)

    # Failure Path 2
    out.append(f'<rect x="64" y="608" width="1472" height="84" rx="10" fill="{C["bad_fill"]}" fill-opacity="0.45" stroke="{C["bad_stroke"]}" stroke-width="2"/>')
    out.append(f'<text x="84" y="634" font-family="{FONT_SANS}" font-size="17" font-weight="700" fill="{C["bad_stroke"]}">FAILURE B — Untrusted Server Certificate or SAN Mismatch (W-11)</text>')
    add_line(out, 1000, 672, 220, 672, "bad", label="Supplicant aborts BEFORE sending client certificate", lx=610, ly=656)

    # Failure Path 3
    out.append(f'<rect x="64" y="706" width="1472" height="80" rx="10" fill="{C["quar_fill"]}" stroke="{C["bad_stroke"]}" stroke-width="2" stroke-dasharray="8 5"/>')
    out.append(f'<text x="84" y="732" font-family="{FONT_SANS}" font-size="17" font-weight="700" fill="{C["bad_stroke"]}">FAILURE C — FreeRADIUS Unavailable (W-09)</text>')
    add_line(out, 600, 768, 1000, 768, "bad", label="Timeout -> Fail Closed (no access) + WIDS Alert", lx=800, ly=752)

    add_legend(out, 804, include_bad=True)
    return save_svg("eap-tls-flow.svg", out)


def make_pki_chain() -> pathlib.Path:
    h = 800
    out = svg_header(h, "V-WISE Two-Tier OpenSSL PKI Chain and CRL")
    add_title(out, "Two-Tier OpenSSL PKI Hierarchy and Test Fixtures", "Offline Root CA, online Issuing CA, serverAuth/clientAuth leaves, CRL, and negative certs")

    add_box(out, 550, 146, 500, 96, C["pve_fill"], C["pve_stroke"], "V-WISE Root CA (Offline)", [
        "ECDSA P-384 / SHA-384 · 10 years · pathlen:1",
        "AES-256 encrypted key stored offline",
    ], title_size=21, line_size=16)

    add_line(out, 800, 242, 800, 294, "auth", label="Signs", lx=856, ly=268)

    add_box(out, 520, 296, 560, 96, C["auth_fill"], C["auth_stroke"], "V-WISE Issuing CA", [
        "ECDSA P-384 / SHA-384 · 5 years · pathlen:0",
        "Issues serverAuth, clientAuth, and CRL",
    ], title_size=21, line_size=16)

    # Leaf certs
    add_box(out, 96, 466, 360, 118, C["auth_fill"], C["auth_stroke"], "FreeRADIUS Server Cert", [
        "CN: radius.vwise.local",
        "SAN: DNS:radius.vwise.local",
        "EKU: serverAuth · 2 years",
    ], title_size=19, line_size=16)

    add_box(out, 512, 466, 310, 118, C["corp_fill"], C["corp_stroke"], "Valid Client Cert", [
        "CN: STA-EMP-01",
        "EKU: clientAuth · 1 year",
        "Accepted in W-01",
    ], title_size=19, line_size=16)

    add_box(out, 878, 466, 310, 118, C["wids_fill"], C["wids_stroke"], "WIDS API TLS Cert", [
        "CN: wids.vwise.local",
        "SAN: DNS + IP:10.20.60.10",
        "EKU: serverAuth · :8443",
    ], title_size=19, line_size=16)

    add_box(out, 1244, 466, 290, 118, C["fw_fill"], C["fw_stroke"], "Issuing CA CRL", [
        "check_crl = yes",
        "check_all_crl = yes",
        "openssl rehash crl/",
    ], title_size=19, line_size=16)

    add_line(out, 660, 392, 276, 464, "auth")
    add_line(out, 760, 392, 667, 464, "auth")
    add_line(out, 850, 392, 1033, 464, "auth")
    add_line(out, 960, 392, 1389, 464, "tel", label="Publishes", lx=1198, ly=414)

    # Negative test certs row
    out.append(f'<text x="96" y="618" font-family="{FONT_SANS}" font-size="18" font-weight="700" fill="{C["bad_stroke"]}">NEGATIVE TEST CERTIFICATES (pki/make-test-certs.sh):</text>')
    neg = [
        ("STA-EXPIRED-01", "Past validity window (W-02)"),
        ("STA-SELF-01", "Self-signed untrusted (W-02)"),
        ("STA-WRONGCA-01", "Signed by Rogue CA (W-02/11)"),
        ("STA-REVOKED-01", "Listed in Issuing CRL (W-03)"),
    ]
    nx = 96
    for t, s in neg:
        add_box(out, nx, 636, 336, 66, C["bad_fill"], C["bad_stroke"], t, [s], title_size=18, line_size=16, dashed=True)
        nx += 362

    add_legend(out, 728, include_bad=True)
    return save_svg("pki-chain.svg", out)


def make_wids_pipeline() -> pathlib.Path:
    h = 840
    out = svg_header(h, "Nine-Module Python WIDS and Evidence Pipeline")
    add_title(out, "WIDS Telemetry Pipeline, Evidence API, and Grafana", "Nine Python modules on VM-WIDS-MON (10.20.60.10) with SHA-256 hash-chained evidence")

    # Left sources column
    add_box(out, 56, 174, 290, 96, C["wifi_fill"], C["wifi_stroke"], "hwsim0 Sensor", ["VM-WIFI-CORE (.10.10)", "gzip PCAP / TLS :8443"], title_size=19, line_size=16)
    add_box(out, 56, 344, 290, 96, C["auth_fill"], C["auth_stroke"], "FreeRADIUS Linelog", ["VM-RADIUS-PKI (.20.10)", "JSON auth events :514"], title_size=19, line_size=16)
    add_box(out, 56, 514, 290, 96, C["fw_fill"], C["fw_stroke"], "pfSense Syslog", ["VM-PFSENSE-GW (.10.1)", "RFC 5424 drops :514"], title_size=19, line_size=16)

    # Center container: 9 WIDS modules
    out.append(f'<rect x="410" y="142" width="760" height="546" rx="16" fill="{C["wids_fill"]}" stroke="{C["wids_stroke"]}" stroke-width="2.5"/>')
    out.append(f'<text x="438" y="176" font-family="{FONT_SANS}" font-size="20" font-weight="700" fill="{C["wids_stroke"]}">VM-WIDS-MON — vwise_wids (9 Python Modules)</text>')

    mods = [
        (438, 204, "M1 · Interface Monitor", "Scapy / hwsim0 parser"),
        (802, 204, "M4 · Event Collector", "RADIUS + pfSense logs"),
        (438, 304, "M2 · AP Inventory", "Signed baseline YAML"),
        (802, 304, "M5 · Auth Correlator", "MAC + reject + drop <=10s"),
        (438, 404, "M3 · BSSID Validator", "Channel / PMF / OUI drift"),
        (802, 404, "M6 · Rogue / Evil Twin", "Critical alert <=5s"),
        (438, 504, "M7 · Policy Engine", "Dedup, severity, alerts"),
        (802, 504, "M9 · Metrics Exporter", "Read-only SQL views"),
        (438, 594, "M8 · FastAPI Evidence API", "TLS :8443 · Bearer auth writes · SHA-256 bundles"),
    ]
    for mx, my, mt, ms in mods:
        mw = 704 if mt.startswith("M8") else 340
        mh = 74
        add_box(out, mx, my, mw, mh, C["white"], C["wids_stroke"], mt, [ms], title_size=18, line_size=16)

    # Right outputs column (leaves right margin for mode=ro loop)
    add_box(out, 1230, 210, 256, 114, C["net_fill"], C["net_stroke"], "SQLite Store", ["/var/lib/vwise/wids.db", "Hash-chained events"], title_size=19, line_size=16)
    add_box(out, 1230, 384, 256, 114, C["corp_fill"], C["corp_stroke"], "Evidence Bundles", ["SHA-256 manifest +", "PCAP extracts"], title_size=19, line_size=16)
    add_box(out, 1230, 558, 256, 114, C["gcp_fill"], C["gcp_stroke"], "Grafana OSS (:3000)", ["frser-sqlite-datasource", "mode=ro · 5 dashboards"], title_size=19, line_size=16)

    # Connectors
    add_line(out, 346, 222, 436, 241, "tel")
    add_line(out, 346, 392, 408, 392, "tel")
    add_line(out, 346, 562, 408, 562, "tel")
    add_line(out, 1170, 267, 1228, 267, "data")
    add_line(out, 1170, 441, 1228, 441, "data")
    add_line(out, 1170, 615, 1228, 615, "data")
    out.append(f'<path d="M 1486 267 L 1534 267 L 1534 615 L 1488 615" fill="none" stroke="{C["line_tel"]}" stroke-width="2.5" stroke-dasharray="3 6" marker-end="url(#arr-tel)"/>')
    out.append(f'<rect x="1490" y="428" width="90" height="26" rx="6" fill="{C["white"]}" stroke="{C["line_tel"]}" stroke-width="1"/>')
    out.append(f'<text x="1535" y="447" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["line_tel"]}">mode=ro</text>')

    add_legend(out, 746, include_bad=False)
    return save_svg("wids-pipeline.svg", out)


def make_validation() -> pathlib.Path:
    h = 900
    out = svg_header(h, "V-WISE Validation Scenarios W-01 to W-12 (Expected Pass Conditions)")
    add_title(out, "Validation Scenarios W-01 to W-12", "Expected pass conditions grouped by security domain — no live PASS or FAIL results claimed")

    groups = [
        ("AUTHENTICATION & PKI", 142, C["auth_fill"], C["auth_stroke"], [
            ("W-01 · Valid EAP-TLS", "Access-Accept + 10.20.30.x lease"),
            ("W-02 · Invalid / Expired Cert", "Access-Reject + no IP address"),
            ("W-03 · Revoked Cert", "CRL reject reason + WIDS alert"),
            ("W-11 · Untrusted Server Cert", "Supplicant aborts before client cert"),
        ]),
        ("ACCESS CONTROL & SEGMENTATION", 342, C["fw_fill"], C["fw_stroke"], [
            ("W-04 · Unauthorized Station", "No IP address + no reachability"),
            ("W-05 · Guest Isolation", "Internal dropped/logged; HTTPS works"),
            ("W-06 · Corporate Policy", "Allowed flows work; admin dropped"),
            ("W-09 · RADIUS Unavailable", "Fail closed + availability alert"),
        ]),
        ("DETECTION, CORRELATION & EVIDENCE", 542, C["wids_fill"], C["wids_stroke"], [
            ("W-07 · Rogue AP / Evil Twin", "Critical alert <=5s + BSSID/ch/PCAP"),
            ("W-08 · AP Identity Anomaly", "Channel, BSSID, or PMF drift alert"),
            ("W-10 · Event Correlation", "MAC + reject + drop under 1 incident <=10s"),
            ("W-12 · Evidence Integrity", "Bundle SHA-256 verify + Grafana counts"),
        ]),
    ]

    for gtitle, gy, fill, stroke, cards in groups:
        out.append(f'<text x="56" y="{gy + 26}" font-family="{FONT_SANS}" font-size="19" font-weight="800" fill="{stroke}">{esc(gtitle)}</text>')
        cx = 56
        cw = 354
        gap = 24
        for title, cond in cards:
            add_box(out, cx, gy + 42, cw, 118, fill, stroke, title, ["Expected pass condition:", cond], title_size=19, line_size=16)
            cx += cw + gap

    out.append(
        f'<text x="800" y="772" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" font-weight="600" fill="{C["muted"]}">'
        "Run on a built lab with: make validate  (executes validation/run_all.sh and saves SHA-256 hashed artifacts under evidence/)."
        "</text>"
    )
    add_legend(out, 816, include_bad=False)
    return save_svg("validation.svg", out)


def make_tech_stack() -> pathlib.Path:
    h = 760
    out = svg_header(h, "V-WISE Technology Stack and Vendor Logos")
    add_title(out, "V-WISE Technology Stack", "Official open-source and cloud components powering layers L1 through L7 (trademarks belong to their owners)")

    items = [
        ("google-cloud.svg", "Google Cloud (GCP)", "L1 · Nested-KVM n2-standard-4 host", C["gcp_fill"], C["gcp_stroke"], 56),
        ("proxmox.svg", "Proxmox VE 9", "L2 · Hypervisor on LVM-thin storage", C["pve_fill"], C["pve_stroke"], 56),
        ("debian.svg", "Debian 13 (Trixie)", "L2/L3 · Base OS for Proxmox & bridges", C["net_fill"], C["net_stroke"], 56),
        ("ubuntu.svg", "Ubuntu 22.04 LTS", "L4/L5/L7 · Guest OS for VMs 102-104", C["fw_fill"], C["fw_stroke"], 56),
        ("pfsense.svg", "pfSense CE 2.8.1", "L6 · Firewall, NAT, DHCP, syslog", C["fw_fill"], C["fw_stroke"], 56),
        ("freeradius.svg", "FreeRADIUS 3.2", "L5 · 802.1X EAP-TLS AAA server", C["auth_fill"], C["auth_stroke"], 58),
        ("openssl.svg", "OpenSSL 3.x", "L5 · Two-tier PKI, certs, and CRLs", C["auth_fill"], C["auth_stroke"], 88),
        ("mininet-wifi.png", "Mininet-WiFi", "L4 · mac80211_hwsim + wmediumd", C["wifi_fill"], C["wifi_stroke"], 148),
        ("python.svg", "Python 3.10+", "L7 · Nine-module WIDS & hwsim sensor", C["wids_fill"], C["wids_stroke"], 56),
        ("fastapi.svg", "FastAPI", "L7 · TLS :8443 Evidence API", C["wids_fill"], C["wids_stroke"], 56),
        ("sqlite.svg", "SQLite 3", "L7 · Hash-chained event store", C["net_fill"], C["net_stroke"], 56),
        ("grafana.svg", "Grafana OSS", "L7 · Read-only dashboards (:3000)", C["fw_fill"], C["fw_stroke"], 56),
    ]

    cols = 4
    cw = 352
    ch = 166
    gx = 26
    gy = 24
    start_x = 56
    start_y = 148
    for idx, (icon, name, role, fill, stroke, iw) in enumerate(items):
        r = idx // cols
        c = idx % cols
        x = start_x + c * (cw + gx)
        y = start_y + r * (ch + gy)
        out.append(f'<rect x="{x}" y="{y}" width="{cw}" height="{ch}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>')
        bx = x + (cw - (iw + 20)) / 2
        out.append(embed_logo(icon, bx, y + 18, iw + 20, 68, badge=True, pad=7, rx=10, stroke=stroke))
        out.append(
            f'<text x="{x + cw / 2}" y="{y + 116}" text-anchor="middle" font-family="{FONT_SANS}" font-size="20" font-weight="700" fill="{C["ink"]}">{esc(name)}</text>'
        )
        out.append(
            f'<text x="{x + cw / 2}" y="{y + 144}" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" fill="{C["muted"]}">{esc(role)}</text>'
        )

    out.append(
        f'<text x="800" y="726" text-anchor="middle" font-family="{FONT_SANS}" font-size="16" fill="{C["muted"]}">'
        "Third-party logos remain the property of their respective owners — see docs/assets/CREDITS.md for sources and licenses."
        "</text>"
    )
    return save_svg("tech-stack.svg", out)


def export_pngs(svg_paths: list[pathlib.Path]) -> None:
    rsvg = r"C:\msys64\ucrt64\bin\rsvg-convert.exe"
    if not pathlib.Path(rsvg).exists():
        rsvg = "rsvg-convert"
    for svg in svg_paths:
        png = svg.with_suffix(".png")
        subprocess.run([rsvg, "-w", "3200", "-o", str(png), str(svg)], check=True)
        print(f"Exported {svg.name} -> {png.name} ({png.stat().st_size} bytes)")


def main() -> int:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    builders = [
        make_hero,
        make_architecture,
        make_gcp_nesting,
        make_network,
        make_firewall_zones,
        make_wifi_topology,
        make_eap_tls_flow,
        make_pki_chain,
        make_wids_pipeline,
        make_validation,
        make_tech_stack,
    ]
    svgs = [b() for b in builders]
    print(f"Generated {len(svgs)} SVGs in {ASSETS_DIR}")
    if "--no-png" not in sys.argv:
        export_pngs(svgs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
