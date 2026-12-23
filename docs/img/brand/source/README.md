# Sources of the brand pictures

The docs site leaves this folder out.

| File | Draws | Canvas in CSS pixels |
| --- | --- | --- |
| `banner.html` | `banner-dark.png`, `banner-light.png` | 1280 by 400 |
| `how-it-works.html` | `how-it-works-dark.png`, `how-it-works-light.png` | 1280 by 610 |
| `social.html` | `../social-preview.png` | 1280 by 640 |
| `tokens.css` | The colors and the fonts of the three files | |
| `logo.py` | The five SVG files | |
| `frame.py` | The rounded corners and the border of a console picture | |

Each picture has a device scale of 2. Add `#dark` or `#light` to the address of an HTML file to set
the theme. `render.mjs` draws all five pictures.

## Console pictures

The pictures come from the demo, in the dark theme. Close the first-visit card and the page tour
first, if one of them is open. Each box is x, y,
width and height in CSS pixels, from the top left of the window.

| Picture | Page | Window | Box |
| --- | --- | --- | --- |
| `product.png` | `/app/campaigns/1` | 1440 by 965 | 0, 36, 1440, 919 |
| `feature-triage.png` | `/app/investigation/01DEMOMN84EQQ566EMY50AFMFS` | 860 by 990 | 78, 212, 750, 469 |
| `feature-learn.png` | `/app/entity/jump01`, at the end of the page | 860 by 990 | 78, 338, 750, 469 |
| `feature-hunt.png` | `/app/hunts/01DEMOQ6WY2VH216A77XQYWJVB` | 860 by 990 | 66, 128, 784, 490 |
| `feature-campaigns.png` | `/app/campaigns/1` | 860 by 1140 | 78, 651, 750, 469 |

The box of `feature-learn.png` starts 14 pixels above the panel "Behavior profile". The box of
`product.png` starts under the demo notice, and its scroll bar is
painted over after the capture, in the color of the page beside it.

- Take all five pictures in one start of the demo. The demo sets its times at the start.
- Collapse the sidebar for `product.png`.
- Keep the scroll bar visible. Its width is 10 pixels.
- Start Chromium with the flag `--font-render-hinting=none`.
- Round the corners with `frame.py`.
- Compress each picture as the last step:
  `pngquant --force --strip --skip-if-larger --quality=90-100 --ext .png PICTURE`.
- Keep each picture under 524,288 bytes. A commit hook refuses a larger file.
