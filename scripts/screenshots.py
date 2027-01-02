"""Writes a PNG of every screen into assets/. Run from the project: uv run --with pillow scripts/screenshots.py"""
import json
import pathlib
import re
import subprocess
import unicodedata

from PIL import Image, ImageDraw, ImageFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
FONTS = pathlib.Path('/usr/share/fonts/truetype/dejavu')
SIZE, PAD = 26, 28
BG, FG = (30, 31, 41), (216, 218, 228)

mono = ImageFont.truetype(str(FONTS / 'DejaVuSansMono.ttf'), SIZE)
bold = ImageFont.truetype(str(FONTS / 'DejaVuSansMono-Bold.ttf'), SIZE)
spare = ImageFont.truetype(str(FONTS / 'DejaVuSans.ttf'), SIZE)
CW = round(mono.getlength('M'))
LH = sum(mono.getmetrics())


def rgb(n):
    """A colour of the 256-colour terminal palette."""
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200), (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n < 232:
        n -= 16
        return tuple(0 if v == 0 else 55 + v * 40 for v in (n // 36, n // 6 % 6, n % 6))
    return (8 + (n - 232) * 10,) * 3


def cells(line):
    """Yields each character of an ANSI line with its colours."""
    fg, bg, heavy, reverse = None, None, False, False
    for code, ch in re.findall(r'\x1b\[([\d;]*)m|(.)', line):
        if ch:
            front, back = fg or FG, bg or BG
            yield ch, (back if reverse else front), (front if reverse else back), heavy
            continue
        parts = [int(p or 0) for p in code.split(';')]
        while parts:
            p = parts.pop(0)
            if p == 0:
                fg, bg, heavy, reverse = None, None, False, False
            elif p == 1:
                heavy = True
            elif p == 7:
                reverse = True
            elif p in (38, 48):
                colour = tuple(parts.pop(0) for _ in range(3)) if parts.pop(0) == 2 else rgb(parts.pop(0))
                fg, bg = (colour, bg) if p == 38 else (fg, colour)


def missing(font, ch):
    return font.getmask(ch).getbbox() == font.getmask('\U0010fffd').getbbox() and bytes(font.getmask(ch)) == bytes(font.getmask('\U0010fffd'))


# Block characters are drawn as shapes, so they meet without gaps. Fractions of a cell: left, top, right, bottom.
BLOCKS = {'█': (0, 0, 1, 1), '▀': (0, 0, 1, .5), '▄': (0, .5, 1, 1), '▌': (0, 0, .5, 1), '▐': (.5, 0, 1, 1)}


def draw(lines, cols, path):
    image = Image.new('RGB', (cols * CW + 2 * PAD, len(lines) * LH + 2 * PAD), BG)
    pen = ImageDraw.Draw(image)
    for row, line in enumerate(lines):
        y = PAD + row * LH
        col = 0
        for ch, fg, bg, heavy in cells(line):
            x = PAD + col * CW
            wide = 2 if unicodedata.east_asian_width(ch) in 'WF' else 1  # a terminal gives ⚡ two cells
            col += wide
            if bg != BG:
                pen.rectangle([x, y, x + wide * CW - 1, y + LH - 1], fill=bg)
            if ch in BLOCKS:
                l, t, r, b = BLOCKS[ch]
                pen.rectangle([x + round(l * CW), y + round(t * LH), x + round(r * CW) - 1, y + round(b * LH) - 1], fill=fg)
            elif ch != ' ':
                font = bold if heavy else mono
                if missing(font, ch):
                    font = spare
                    pen.text((x + (wide * CW - min(font.getlength(ch), wide * CW)) / 2, y), ch, font=font, fill=fg)
                else:
                    pen.text((x, y), ch, font=font, fill=fg)
    image.save(path, optimize=True)


data = json.loads(subprocess.run(['node', str(ROOT / 'scripts' / 'screens.mjs')], check=True, capture_output=True, text=True).stdout)
out = ROOT / 'assets'
out.mkdir(exist_ok=True)
for name, lines in data['screens'].items():
    draw(lines, data['cols'], out / f'{name}.png')
    print(f'assets/{name}.png')
(out / 'README.md').write_text('# Screens\n\nDrawn by the app from made-up sample data. To remake them: `uv run --with pillow scripts/screenshots.py`\n\n'
                               + ''.join(f'## {n[3:].replace("-", " ").capitalize()}\n\n![{n}]({n}.png)\n\n' for n in data['screens']))
