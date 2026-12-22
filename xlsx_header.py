"""Draws the report header (banner + title panel) as one PNG, matching the PDF design.

Used by make_xlsx() in reports.py. Excel cannot draw curves or a map background in cells,
so the header is rendered as an image and placed at the top of the Summary sheet.
"""
import os
from io import BytesIO

from PIL import Image, ImageDraw, ImageFont

# Design units are millimetres, exactly like the PDF (page content width = 180 mm).
W_MM = 180.0
BANNER_H_MM = 36.0
GAP_MM = 2.0
PANEL_H_MM = 25.0
TOTAL_H_MM = BANNER_H_MM + GAP_MM + PANEL_H_MM

NAVY = (10, 31, 68)
NAVY_DARK = (6, 18, 51)
BLUE = (47, 123, 255)
GOLD = (201, 162, 39)
PALE = (233, 238, 251)

_FONT_DIRS = [
    r"C:\Windows\Fonts",
    "/usr/share/fonts/truetype/liberation",
    "/usr/share/fonts/truetype/dejavu",
    "/Library/Fonts",
]


def _font(bold, size_px):
    names = (["arialbd.ttf", "LiberationSans-Bold.ttf", "DejaVuSans-Bold.ttf"] if bold
             else ["arial.ttf", "LiberationSans-Regular.ttf", "DejaVuSans.ttf"])
    for d in _FONT_DIRS:
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, max(1, int(round(size_px))))
    return ImageFont.load_default()


def header_png(org_lines, title, sub, logo_path, bg_path, display_width_px):
    """Returns (BytesIO PNG, display_width_px, display_height_px)."""
    SS = 3                                   # draw 3x bigger, then shrink for smooth edges
    out_w = int(display_width_px * 2)        # final PNG is 2x the display size (sharp on zoom)
    out_h = int(round(out_w * TOTAL_H_MM / W_MM))
    W = out_w * SS
    H = int(round(W * TOTAL_H_MM / W_MM))
    mm = W / W_MM                            # pixels per millimetre
    pt = W / (W_MM * 72 / 25.4)              # pixels per point

    img = Image.new("RGBA", (W, H), (255, 255, 255, 255))

    # ---------------- Banner ----------------
    bw, bh = W, int(round(BANNER_H_MM * mm))
    banner = Image.new("RGBA", (bw, bh), NAVY_DARK + (255,))
    if bg_path and os.path.exists(bg_path):
        try:
            bg = Image.open(bg_path).convert("RGBA")
            k = max(bw / bg.width, bh / bg.height)
            bg = bg.resize((int(bg.width * k) + 1, int(bg.height * k) + 1), Image.LANCZOS)
            left = (bg.width - bw) // 2          # centered horizontally, top aligned (like the PDF)
            banner.paste(bg.crop((left, 0, left + bw, bh)), (0, 0))
            banner = Image.alpha_composite(
                banner, Image.new("RGBA", (bw, bh), NAVY_DARK + (int(255 * 0.72),)))
        except Exception:
            pass
    d = ImageDraw.Draw(banner)

    # gold and blue swoosh (cubic bezier, same control points as the PDF)
    def bezier(p0, p1, p2, p3, n=200):
        pts = []
        for i in range(n + 1):
            t = i / n
            a, b, c, e = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t ** 2, t ** 3
            pts.append((a * p0[0] + b * p1[0] + c * p2[0] + e * p3[0],
                        a * p0[1] + b * p1[1] + c * p2[1] + e * p3[1]))
        return pts

    for col, width_pt, dx_mm in ((BLUE, 1.2, -2.0), (GOLD, 2.4, 0.0)):
        dx = dx_mm * mm
        p0 = (bw * 0.50 + dx, bh + 2 * mm)                 # PDF y is up, PIL y is down
        p1 = (bw * 0.70 + dx, bh - 2 * mm)
        p2 = (bw * 0.80 + dx, bh - bh * 0.45)
        p3 = (bw * 0.87 + dx, -2 * mm)
        d.line(bezier(p0, p1, p2, p3), fill=col, width=max(1, int(width_pt * pt)), joint="curve")

    # gold frame and gold bar
    d.rectangle([1.2 * mm, 1.2 * mm, bw - 1.2 * mm, bh - 1.2 * mm],
                outline=GOLD, width=max(1, int(1.0 * pt)))
    d.rectangle([7 * mm, bh * 0.22, 7 * mm + 1.6 * mm, bh * 0.78], fill=GOLD)

    # text (baselines measured from the top, as in the PDF)
    y = 13 * mm
    for i, line in enumerate(org_lines):
        if i == 0:
            d.text((13 * mm, y), line, font=_font(True, 22 * pt), fill="white", anchor="ls")
            y += 7.5 * mm
        else:
            d.text((13 * mm, y), line, font=_font(False, 10.5 * pt), fill="white", anchor="ls")
            y += 5.2 * mm

    # logo (right side, vertically centered, max 38 mm wide)
    if logo_path and os.path.exists(logo_path):
        try:
            logo = Image.open(logo_path).convert("RGBA")
            k = min(38 * mm / logo.width, (bh - 8 * mm) / logo.height)
            logo = logo.resize((max(1, int(logo.width * k)), max(1, int(logo.height * k))),
                               Image.LANCZOS)
            banner.alpha_composite(logo, (int(bw - logo.width - 8 * mm), int((bh - logo.height) / 2)))
        except Exception:
            pass

    img.paste(banner, (0, 0))

    # ---------------- Title panel ----------------
    py = int(round((BANNER_H_MM + GAP_MM) * mm))
    ph = int(round(PANEL_H_MM * mm))
    d = ImageDraw.Draw(img)
    d.rectangle([0, py, W - 1, py + ph - 1], fill=PALE, outline=NAVY, width=max(1, int(1.0 * pt)))
    d.polygon([(0, py), (14 * mm, py), (0, py + 9 * mm)], fill=NAVY)                 # corner, left
    d.polygon([(W - 1, py), (W - 1 - 14 * mm, py), (W - 1, py + 9 * mm)], fill=NAVY)  # corner, right

    f_title = _font(True, 20 * pt)
    cx, ty = W / 2, py + ph * 0.50
    d.text((cx, ty), title, font=f_title, fill=NAVY_DARK, anchor="ms")
    tw = d.textlength(title, font=f_title)
    ly = ty - 2.5 * mm
    lw = max(1, int(1.4 * pt))
    d.line([(16 * mm, ly), (cx - tw / 2 - 5 * mm, ly)], fill=GOLD, width=lw)
    d.line([(cx + tw / 2 + 5 * mm, ly), (W - 16 * mm, ly)], fill=GOLD, width=lw)
    d.text((cx, py + ph * 0.83), sub, font=_font(False, 10 * pt), fill=NAVY_DARK, anchor="ms")

    img = img.convert("RGB").resize((out_w, out_h), Image.LANCZOS)
    buf = BytesIO()
    img.save(buf, "PNG")
    buf.seek(0)
    return buf, int(display_width_px), int(round(display_width_px * TOTAL_H_MM / W_MM))


# Row heights (in points) for rows 1-6 of the Summary sheet, so the image fits exactly
def row_heights_pt(display_height_px):
    total = display_height_px * 0.75
    banner = total * BANNER_H_MM / TOTAL_H_MM
    gap = total * GAP_MM / TOTAL_H_MM
    panel = total * PANEL_H_MM / TOTAL_H_MM
    return [banner / 3, banner / 3, banner / 3, gap, panel / 2, panel / 2]