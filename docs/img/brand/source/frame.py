"""Crop a console screenshot, round its corners and add the thin border.

Needs Pillow. Run: python frame.py INPUT OUTPUT WIDTH RADIUS

product.png is 2400 wide with a radius of 26. Each feature picture is 1200
wide with a radius of 20. The width and the radius are in output pixels.
"""

import sys

from PIL import Image, ImageDraw

LINE = (42, 58, 85)


def frame(src: str, out: str, width: int, radius: int) -> None:
    img = Image.open(src).convert("RGB")
    img = img.resize((width, round(img.height * width / img.width)), Image.LANCZOS)
    w, h = img.size
    mask = Image.new("L", (w * 2, h * 2), 0)
    box = [0, 0, w * 2 - 1, h * 2 - 1]
    ImageDraw.Draw(mask).rounded_rectangle(box, radius * 2, fill=255)
    edge = Image.new("L", (w * 2, h * 2), 0)
    ImageDraw.Draw(edge).rounded_rectangle(box, radius * 2, outline=255, width=5)
    img.paste(Image.new("RGB", (w, h), LINE), (0, 0), edge.resize((w, h), Image.LANCZOS))
    img.putalpha(mask.resize((w, h), Image.LANCZOS))
    img.save(out, optimize=True)


if __name__ == "__main__":
    frame(sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
