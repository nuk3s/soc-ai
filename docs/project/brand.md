---
description: The name, the wording, the logo and the colors of soc-ai.
---

# Brand

Use this page when you write about soc-ai, make a slide or change the docs site.

## Name

Write **soc-ai**, in lower case, with a hyphen. Keep lower case at the start of a sentence. Do not write SOC-AI, SOC AI, soc_ai or soc·ai. `soc_ai` is the name of the Python package only.

## Words

| Use | Text |
| --- | --- |
| Descriptor | AI triage and threat hunting for Security Onion |
| Tagline | Works the alerts that fire. Hunts for the attacks that raise none. |
| One paragraph | soc-ai investigates the alerts on your Security Onion grid. With one setting on, it learns what is normal for each machine and hunts when something departs from that. It joins the investigations of one attack into a campaign. The model runs where you choose, and its tools can only read. |

Some claims need care:

| Write | Reason |
| --- | --- |
| "learns what is normal on your network" | soc-ai builds statistics on its own host. It does not train the language model on your data. One optional setting, `estate_model_enabled`, fits a small statistical model each day. |
| "the model has read-only tools" | soc-ai itself can write to an alert or a case in three cases without a click. The [safety model](../SAFETY_MODEL.md) describes them. |
| "the model runs where you choose" | The installer asks for the address of a gateway that you run. That gateway can send the model calls to a provider outside your network. Do not write that the model always runs on your hardware. |
| "for Security Onion" | soc-ai is independent. Do not write a name that suggests an official product. |

Do not use the Security Onion logo. Keep the notice about affiliation on each public page that names Security Onion.

## Logo

![The soc-ai logo on a dark background](../img/brand/logo-on-dark.svg#only-dark){ width="260" }
![The soc-ai logo on a light background](../img/brand/logo-on-light.svg#only-light){ width="260" }

| File in `docs/img/brand/` | Use |
| --- | --- |
| `logo-on-dark.svg` | The logo on a dark background |
| `logo-on-light.svg` | The logo on a light background |
| `mark.svg` | The mark alone, at 32 pixels or more |
| `favicon.svg` | The mark alone, under 32 pixels. The target is larger |
| `source/` | The files that draw the banner, the link preview and the diagram |
| `mark-mono.svg` | One color, for print and stickers |
| `banner-dark.png`, `banner-light.png` | The top of the README |
| `../social-preview.png` | The link preview, 2560 by 1280 |

Leave a clear space around the logo of at least half the height of the mark. Do not stretch, recolor, rotate or outline the logo.

## Colors

| Name | Dark | Light | Use |
| --- | --- | --- | --- |
| Background | `#080a0e` | `#ffffff` | The page |
| Surface | `#0e1117` | `#f7f9fc` | Cards and code |
| Line | `#1c232e` | `#dde3ed` | Borders |
| Text | `#e6e9ef` | `#0f1724` | Headings and body |
| Blue | `#4b8bf5` | `#2c5fd0` | Links, the mark and the main button |
| Amber | `#f5a623` | `#b86e00` | Something that waits on a person |
| Green | `#3fb950` | `#1a7f37` | Healthy or measured |
| Red | `#f04438` | `#cf222e` | A confirmed threat |

Amber always means that a decision waits. Do not use amber as decoration.

## Type

The text font is IBM Plex Sans. The code font, and the font of the logo, is IBM Plex Mono. Both have the SIL Open Font License. The site serves its own copies from `docs/assets/fonts/`.

## Screenshots

Use the demo data only. Never show a real hostname, address or username. Show a healthy status in the top bar. Crop to the part that the text describes.
