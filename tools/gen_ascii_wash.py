import math
from PIL import Image, ImageDraw, ImageFont

SCALE = 2
W, H = 816 * SCALE, 1156 * SCALE
cols, rows = 70, 99
cellW, cellH = 816.0 / cols, 1156.0 / rows
chars = " . : - = + x X 0 S 8 # %".split(" ")
palette = ["#d6e8fb", "#a9cdf5", "#6fa8ec", "#3b7fe0", "#1d4ed8"]

def hex2rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))

pal_rgb = [hex2rgb(p) for p in palette]

img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
draw = ImageDraw.Draw(img)
font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", int(12 * SCALE))

for r in range(rows):
    ny = (r + 0.5) / rows
    for c in range(cols):
        nx = (c + 0.5) / cols
        diag = nx * 0.62 + ny * 0.9
        corner = math.sqrt((1.0 - nx) ** 2 * 0.8 + (1.0 - ny) ** 2 * 1.25)
        falloff = 0.0 if diag < 1.05 else min(1.0, (diag - 1.05) / 0.55)
        corner_boost = max(0.0, 1.0 - corner / 1.1)
        intensity = max(falloff * 0.55, corner_boost)
        wave = 0.5 + 0.5 * math.sin(c * 0.24 + r * 0.17) * math.cos(c * 0.09 - r * 0.21)
        intensity *= 0.62 + 0.38 * wave
        if intensity < 0.05:
            continue
        noise = ((r * 73 + c * 37 + r * c * 11) % 10) / 10.0
        char_float = min(1.0, max(0.0, intensity * 0.85 + noise * 0.18))
        char_idx = int(char_float * (len(chars) - 1))
        if char_idx <= 0:
            continue
        ch = chars[char_idx]
        color_idx = min(len(palette) - 1, int(intensity * len(palette)))
        opacity = min(0.85, max(0.08, intensity * 0.9))
        rgb = pal_rgb[color_idx]
        x = c * cellW * SCALE + cellW * SCALE / 2
        y = r * cellH * SCALE + 10 * SCALE
        draw.text((x, y), ch, font=font, fill=(rgb[0], rgb[1], rgb[2], int(opacity * 255)), anchor="mm")

img.save("/tmp/ascii_wash.webp", "WEBP", lossless=True, quality=100, method=6)
print("saved", img.size)
