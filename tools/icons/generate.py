#!/usr/bin/env python3
"""Generate every Wireman icon from one vector design.

Dev-only (needs `rsvg-convert` from librsvg, and macOS `iconutil` for the .icns).
Outputs are committed under assets/icons/, so builds never run this.

    python3 -I tools/icons/generate.py
"""
import math, os, struct, subprocess, sys, tempfile, zlib, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "assets", "icons")

ACCENT = ("#6E8BFF", "#3B4BDB")
MUTED = ("#9AA3B5", "#6B7385")
GREEN = "#2BD67B"

# Design grid: 1024 canvas, macOS body 824 px at (100,100).
W_PATH = "M272 470 L387 750 L512 520 L637 750 L752 470"
WAVE_C = (512, 470)


def arc(r, deg=46):
    cx, cy = WAVE_C
    a0, a1 = math.radians(-90 - deg), math.radians(-90 + deg)
    return (f"M{cx + r * math.cos(a0):.1f} {cy + r * math.sin(a0):.1f} "
            f"A{r} {r} 0 0 1 {cx + r * math.cos(a1):.1f} {cy + r * math.sin(a1):.1f}")


def svg(body, content):
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">'
            + body + content + "</svg>")


def defs(colors, shadow=True):
    d = ('<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">'
         f'<stop offset="0" stop-color="{colors[0]}"/><stop offset="1" stop-color="{colors[1]}"/></linearGradient>'
         '<linearGradient id="sheen" x1="0" y1="0" x2="0" y2="1">'
         '<stop offset="0" stop-color="#fff" stop-opacity="0.22"/><stop offset="0.5" stop-color="#fff" stop-opacity="0"/></linearGradient>')
    if shadow:
        d += ('<filter id="sh" x="-20%" y="-20%" width="140%" height="140%">'
              '<feDropShadow dx="0" dy="10" stdDeviation="14" flood-color="#0B1460" flood-opacity="0.35"/></filter>')
    return d + "</defs>"


def mark(waves=2, w_stroke=84, wave_stroke=46, color="#fff", shadow=True, r1=150, deg=46):
    s = ""
    if waves >= 1:
        s += f'<path d="{arc(r1, deg)}" fill="none" stroke="{color}" stroke-opacity="0.85" stroke-width="{wave_stroke}" stroke-linecap="round"/>'
    if waves >= 2:
        s += f'<path d="{arc(250)}" fill="none" stroke="{color}" stroke-opacity="0.45" stroke-width="{wave_stroke}" stroke-linecap="round"/>'
    f = ' filter="url(#sh)"' if shadow else ""
    s += (f'<path{f} d="{W_PATH}" fill="none" stroke="{color}" stroke-width="{w_stroke}" '
          'stroke-linecap="round" stroke-linejoin="round"/>')
    return s


def body(x, size, r, sheen=True):
    b = f'<rect x="{x}" y="{x}" width="{size}" height="{size}" rx="{r}" fill="url(#bg)"/>'
    if sheen:
        b += f'<rect x="{x}" y="{x}" width="{size}" height="{size}" rx="{r}" fill="url(#sheen)"/>'
    return b


FULL = 'transform="translate(-124.27 -124.27) scale(1.2427)"'  # maps the 824 body to the full 1024 canvas


def macos_icon():
    return svg(defs(ACCENT) + body(100, 824, 186), mark())


def app_icon():
    """Full-bleed, for Windows, Linux and the window icon."""
    return svg(defs(ACCENT) + body(0, 1024, 230), f"<g {FULL}>" + mark() + "</g>")


def small_icon(colors=ACCENT, waves=1, badge=False):
    """16-48 px and tray: thicker strokes, fewer details."""
    s = defs(colors, shadow=False) + body(0, 1024, 230, sheen=False)
    s += f"<g {FULL}>" + mark(waves=waves, w_stroke=112, wave_stroke=70, shadow=False) + "</g>"
    if badge:
        s += f'<circle cx="820" cy="820" r="205" fill="#fff"/><circle cx="820" cy="820" r="150" fill="{GREEN}"/>'
    return svg("", s)


def template_icon(connected):
    """macOS menu bar template image: black on transparent; the system recolours it."""
    m = mark(waves=1 if connected else 0, w_stroke=110, wave_stroke=70, color="#000", shadow=False, r1=215, deg=36)
    return svg("", f'<g transform="translate(-205 -170) scale(1.4)">{m}</g>')


def render(svg_text, px, path):
    with tempfile.NamedTemporaryFile("w", suffix=".svg", delete=False) as f:
        f.write(svg_text)
    subprocess.run(["rsvg-convert", "-w", str(px), "-h", str(px), f.name, "-o", path], check=True)
    os.unlink(f.name)


def png_rgba(path):
    """Decode an 8-bit RGBA, non-interlaced PNG (what rsvg-convert writes) to raw bytes."""
    data = open(path, "rb").read()
    pos, w, h, idat = 8, 0, 0, b""
    while pos < len(data):
        n, t = struct.unpack(">I4s", data[pos:pos + 8])
        chunk = data[pos + 8:pos + 8 + n]
        if t == b"IHDR":
            w, h, depth, ctype = struct.unpack(">IIBB", chunk[:10])
            assert depth == 8 and ctype == 6, "expected 8-bit RGBA"
        elif t == b"IDAT":
            idat += chunk
        pos += 12 + n
    raw, stride, out, prev = zlib.decompress(idat), w * 4, bytearray(), bytearray(w * 4)
    for y in range(h):
        ft, line = raw[y * (stride + 1)], bytearray(raw[y * (stride + 1) + 1:(y + 1) * (stride + 1)])
        for i in range(stride):
            a = line[i - 4] if i >= 4 else 0
            b = prev[i]
            c = prev[i - 4] if i >= 4 else 0
            if ft == 1: line[i] = (line[i] + a) & 255
            elif ft == 2: line[i] = (line[i] + b) & 255
            elif ft == 3: line[i] = (line[i] + (a + b) // 2) & 255
            elif ft == 4:
                p = a + b - c; pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        out += line; prev = line
    return bytes(out)


def write_ico(pngs, path):
    """ICO container with PNG-compressed entries (supported since Windows Vista)."""
    blobs = [(s, open(p, "rb").read()) for s, p in pngs]
    head = struct.pack("<HHH", 0, 1, len(blobs))
    off, entries, body_ = 6 + 16 * len(blobs), b"", b""
    for s, b in blobs:
        entries += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(b), off + len(body_))
        body_ += b
    open(path, "wb").write(head + entries + body_)


def main():
    if not shutil.which("rsvg-convert"):
        sys.exit("needs rsvg-convert (brew install librsvg / apt install librsvg2-bin)")
    os.makedirs(OUT, exist_ok=True)
    for name, text in [("icon-macos.svg", macos_icon()), ("icon.svg", app_icon()), ("icon-small.svg", small_icon())]:
        open(os.path.join(OUT, name), "w").write(text)

    def best(px):
        if px <= 16:
            return small_icon(waves=0)
        return small_icon() if px <= 32 else app_icon()

    # PNG set + Linux hicolor tree
    png_dir = os.path.join(OUT, "png"); os.makedirs(png_dir, exist_ok=True)
    for px in (16, 24, 32, 48, 64, 128, 256, 512, 1024):
        p = os.path.join(png_dir, f"wireman-{px}.png")
        render(best(px), px, p)
        if px <= 512:
            d = os.path.join(OUT, "hicolor", f"{px}x{px}", "apps"); os.makedirs(d, exist_ok=True)
            shutil.copy(p, os.path.join(d, "wireman.png"))
    d = os.path.join(OUT, "hicolor", "scalable", "apps"); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "wireman.svg"), "w").write(app_icon())

    # Windows .ico
    write_ico([(px, os.path.join(png_dir, f"wireman-{px}.png")) for px in (16, 24, 32, 48, 64, 128, 256)],
              os.path.join(OUT, "wireman.ico"))

    # macOS .icns
    if shutil.which("iconutil"):
        with tempfile.TemporaryDirectory() as t:
            iset = os.path.join(t, "Wireman.iconset"); os.makedirs(iset)
            for pt in (16, 32, 128, 256, 512):
                for scale in (1, 2):
                    render(macos_icon(), pt * scale, os.path.join(iset, f"icon_{pt}x{pt}{'@2x' if scale == 2 else ''}.png"))
            subprocess.run(["iconutil", "-c", "icns", iset, "-o", os.path.join(OUT, "Wireman.icns")], check=True)
    else:
        print("iconutil not found: Wireman.icns not regenerated")

    # Raw RGBA blobs embedded in the app (no image decoder at runtime)
    rgba_dir = os.path.join(OUT, "rgba"); os.makedirs(rgba_dir, exist_ok=True)
    blobs = {
        "window-128": (app_icon(), 128),
        "tray-idle-44": (small_icon(MUTED, waves=0), 44),
        "tray-connected-44": (small_icon(ACCENT, waves=1, badge=True), 44),
        "tray-template-idle-44": (template_icon(False), 44),
        "tray-template-connected-44": (template_icon(True), 44),
    }
    with tempfile.TemporaryDirectory() as t:
        for name, (text, px) in blobs.items():
            p = os.path.join(t, name + ".png")
            render(text, px, p)
            shutil.copy(p, os.path.join(png_dir, name + ".png"))
            open(os.path.join(rgba_dir, name + ".rgba"), "wb").write(png_rgba(p))
    print("icons written to", OUT)


if __name__ == "__main__":
    main()
