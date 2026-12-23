"""Draw the logo, the mark and the favicon as SVG, with the letters as outlines.

Needs fontTools and brotli. Run: python logo.py OUTPUT_DIR
"""

import sys
from pathlib import Path

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

FONTS = Path(__file__).resolve().parents[3] / "assets" / "fonts"
TITLE = "<title>soc-ai</title>"
SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} 32" role="img"'


def number(v):
    return f"{v:.2f}".rstrip("0").rstrip(".")


def path(font, text, size, x, y):
    glyphs = font.getGlyphSet()
    cmap = font.getBestCmap()
    s = size / font["head"].unitsPerEm
    out = []
    for ch in text:
        g = cmap[ord(ch)]
        pen = SVGPathPen(glyphs, ntos=number)
        glyphs[g].draw(TransformPen(pen, (s, 0, 0, -s, x, y)))
        out.append(pen.getCommands())
        x += font["hmtx"][g][0] * s
    return " ".join(o for o in out if o), x


mono = TTFont(str(FONTS / "ibm-plex-mono-latin-600-normal.woff2"))
RINGS = (
    '<circle cx="16" cy="16" r="6.85" stroke="#fff" stroke-width="1.62"/>'
    '<circle cx="16" cy="16" r="3.1" stroke="#fff" stroke-opacity=".55" stroke-width="1.25"/>'
    '<circle cx="16" cy="16" r="1.06" fill="#fff"/>'
)
TARGET = (
    f'<g fill="none">{RINGS}</g>'
    '<circle cx="20.96" cy="11.29" r="2.87" fill="#0b1f44"/>'
    '<circle cx="20.96" cy="11.29" r="1.93" fill="#f5a623"/>'
)


def tile(i=""):
    return (
        f'<defs><linearGradient id="g{i}" x1="0" y1="0" x2="32" y2="32"'
        ' gradientUnits="userSpaceOnUse"><stop stop-color="#4b8bf5"/>'
        '<stop offset="1" stop-color="#2c5fd0"/></linearGradient></defs>'
        f'<rect width="32" height="32" rx="8.3" fill="url(#g{i})"/>'
        '<rect x=".35" y=".35" width="31.3" height="31.3" rx="7.95" fill="none"'
        ' stroke="#fff" stroke-opacity=".16" stroke-width=".7"/>'
    )


MARK = tile() + TARGET
out_dir = Path(sys.argv[1])
out_dir.mkdir(parents=True, exist_ok=True)
square = SVG.format(width=32)
(out_dir / "mark.svg").write_text(f"{square}>{TITLE}{MARK}</svg>\n")
(out_dir / "mark-mono.svg").write_text(
    f'{square} fill="none">{TITLE}'
    '<circle cx="15" cy="17" r="11.2" stroke="currentColor" stroke-width="2.6"/>'
    '<circle cx="15" cy="17" r="5.2" stroke="currentColor" stroke-opacity=".6" stroke-width="2"/>'
    '<circle cx="15" cy="17" r="1.8" fill="currentColor"/>'
    '<circle cx="23.6" cy="8.4" r="4" fill="currentColor"/></svg>\n'
)


def lock(fg, dash, name):
    a, x = path(mono, "soc", 25, 42, 24.4)
    b, x = path(mono, "-", 25, x, 24.4)
    c, x = path(mono, "ai", 25, x, 24.4)
    head = SVG.format(width=f"{x + 1:.0f}")
    letters = f'<path fill="{fg}" d="{a} {c}"/><path fill="{dash}" d="{b}"/>'
    (out_dir / name).write_text(f"{head}>{TITLE}{MARK}{letters}</svg>\n")


lock("#e6e9ef", "#4b8bf5", "logo-on-dark.svg")
lock("#0f1724", "#2c5fd0", "logo-on-light.svg")
# Under 32 pixels the target is larger.
big = f'<g transform="translate(16 16) scale(1.42) translate(-16.6 -15.4)">{TARGET}</g>'
(out_dir / "favicon.svg").write_text(f"{square}>{TITLE}{tile('f')}{big}</svg>\n")
