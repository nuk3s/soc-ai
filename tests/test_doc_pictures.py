"""The words in the pictures of the README and the docs site.

A test cannot read a PNG, so it reads the HTML sources. The banners, the
how-it-works diagrams and the link preview are drawn from the sources of the
brand kit in ``docs/img/brand/source``, by ``render.mjs``. The architecture
picture is drawn from ``docs/dev`` by ``scripts/render-doc-pictures.py``.

The banner of release 1.6.1 wrote the name as ``soc_ai`` and stated "you own
every write" and "nothing leaves your network without your consent". Three
writes run with no press, and a gateway can send the model calls to a cloud
provider, so both claims were false (review of 2026-12-21, item R-01). The
first brand kit drew "the AI is read-only", "your model, your hardware" and
"the model runs where you host it". Kit V2 draws none of them.

The kit sources ship in the public mirror. The mirror leaves out ``docs/dev``
and the script of the architecture picture, so their tests skip there.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_KIT = "docs/img/brand/source"
# (source, theme, output name in render.mjs, width, height, picture)
_KIT_PICTURES = (
    ("banner.html", "dark", "banner-dark.png", 1280, 400, "docs/img/brand/banner-dark.png"),
    ("banner.html", "light", "banner-light.png", 1280, 400, "docs/img/brand/banner-light.png"),
    (
        "how-it-works.html",
        "dark",
        "how-it-works-dark.png",
        1280,
        610,
        "docs/img/brand/how-it-works-dark.png",
    ),
    (
        "how-it-works.html",
        "light",
        "how-it-works-light.png",
        1280,
        610,
        "docs/img/brand/how-it-works-light.png",
    ),
    ("social.html", "dark", "../social-preview.png", 1280, 640, "docs/img/social-preview.png"),
)
_BANNERS = [f"{_KIT}/banner.html", f"{_KIT}/social.html"]
_KIT_SOURCES = [*_BANNERS, f"{_KIT}/how-it-works.html"]
_ARCHITECTURE = "docs/dev/architecture.src.html"

_INTERNAL = pytest.mark.skipif(
    not (_ROOT / "docs" / "dev").is_dir(),
    reason="the public mirror leaves out docs/dev, where the architecture source is",
)
_SOURCES = [*_KIT_SOURCES, pytest.param(_ARCHITECTURE, marks=_INTERNAL)]

# Claims that a picture must not state, with the reason.
_FALSE_CLAIMS = re.compile(
    r"own every write"  # three writes run with no press
    r"|nothing leaves your network"  # the cloud route sends data out
    r"|self-hosted LLM triage"  # the old descriptor; a cloud model works too
    r"|your own model"  # the model can be a cloud model
    r"|every tool call"  # hunt and chat tool calls are not in the audit index
    r"|writes: your click"  # three writes run with no press
    r"|human-in-the-loop"  # three writes run with no press
    r"|the AI is read-only"  # soc-ai writes; only the model's tools are read-only
    r"|your model, your hardware"  # the model can be a cloud model
    r"|runs where you host it",  # the model can be a cloud model
    re.IGNORECASE,
)


def _visible_text(html: str) -> str:
    """The text of *html* with the tags, the comments and the style dropped.

    The alt text of an image stays, because the logo of the brand kit draws
    the name as an image."""
    html = re.sub(r"<!--.*?-->", " ", html, flags=re.DOTALL)
    html = re.sub(r"<(style|script)\b.*?</\1>", " ", html, flags=re.DOTALL)
    html = re.sub(r'<img\b[^>]*\balt="([^"]*)"[^>]*>', r" \1 ", html)
    return " ".join(re.sub(r"<[^>]+>", "", html).split())


def _png_size(path: Path) -> tuple[int, int]:
    head = path.read_bytes()[:24]
    assert head[:8] == b"\x89PNG\r\n\x1a\n", path
    return int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")


@pytest.mark.parametrize(("source", "theme", "name", "width", "height", "picture"), _KIT_PICTURES)
def test_each_kit_picture_has_its_source(
    source: str, theme: str, name: str, width: int, height: int, picture: str
) -> None:
    assert (_ROOT / _KIT / source).is_file()
    script = (_ROOT / _KIT / "render.mjs").read_text(encoding="utf-8")
    assert f"['{source}', '{theme}', '{name}', {width}, {height}]," in script
    # Each picture has a device scale of 2.
    assert _png_size(_ROOT / picture) == (width * 2, height * 2)


@_INTERNAL
def test_the_architecture_picture_has_its_source() -> None:
    picture = "docs/img/architecture.png"
    assert (_ROOT / picture).is_file()
    html = (_ROOT / _ARCHITECTURE).read_text(encoding="utf-8")
    assert "render-doc-pictures.py" in html
    assert picture in html
    script = (_ROOT / "scripts/render-doc-pictures.py").read_text(encoding="utf-8")
    assert f'("{_ARCHITECTURE}", "{picture}",' in script


@_INTERNAL
def test_one_script_draws_each_picture() -> None:
    """The kit script and the script of the architecture picture share none."""
    script = (_ROOT / "scripts/render-doc-pictures.py").read_text(encoding="utf-8")
    for *_, picture in _KIT_PICTURES:
        assert picture not in script, picture


def test_the_picture_check_finds_the_old_chips() -> None:
    """Negative control: the check finds each false chip of the first kit."""
    for chip in (
        "the AI is read-only",
        "your model, your hardware",
        "the model runs where you host it",
    ):
        assert _FALSE_CLAIMS.search(chip), chip
    for chip in ("runs on a model you choose", "the model has read-only tools", "free, Apache-2.0"):
        assert not _FALSE_CLAIMS.search(chip), chip


@pytest.mark.parametrize("source", _BANNERS)
def test_the_banners_draw_the_three_chips_and_the_kit_logo(source: str) -> None:
    html = (_ROOT / source).read_text(encoding="utf-8")
    text = _visible_text(html)
    for chip in ("runs on a model you choose", "the model has read-only tools", "free, Apache-2.0"):
        assert chip in text, chip
    assert "Works the alerts that fire. Hunts for the attacks that raise none." in text
    assert "l.src='../logo-on-'+t+'.svg'" in html


def test_the_diagram_states_where_the_model_runs() -> None:
    text = _visible_text((_ROOT / _KIT / "how-it-works.html").read_text(encoding="utf-8"))
    assert "the model runs where you choose" in text


@pytest.mark.parametrize("source", _SOURCES)
def test_no_picture_states_a_false_claim(source: str) -> None:
    text = _visible_text((_ROOT / source).read_text(encoding="utf-8"))
    hits = [m.group(0) for m in _FALSE_CLAIMS.finditer(text)]
    assert hits == [], f"{source} states {hits}"


# The banners draw the name with the logo of the kit, whose title is the name.
@pytest.mark.parametrize("source", _SOURCES)
def test_each_picture_writes_the_name_as_soc_ai(source: str) -> None:
    text = _visible_text((_ROOT / source).read_text(encoding="utf-8"))
    assert "soc_ai" not in text
    if source not in _BANNERS:
        assert "soc-ai" in text
        return
    for theme in ("dark", "light"):
        logo = (_ROOT / f"docs/img/brand/logo-on-{theme}.svg").read_text(encoding="utf-8")
        assert "<title>soc-ai</title>" in logo


@pytest.mark.parametrize("source", _BANNERS)
def test_the_banners_state_the_descriptor(source: str) -> None:
    text = _visible_text((_ROOT / source).read_text(encoding="utf-8"))
    assert "AI triage and threat hunting for Security Onion" in text


# render.mjs has no network block, so this check is the only guard of the kit
# sources. It finds each http address except the name of the SVG format, which
# no browser loads. It also finds an address with no scheme, in quotes or after
# src=, href=, url( or goto(.
_REMOTE = re.compile(
    r"https?://(?!www\.w3\.org/2000/svg\b)"
    r"|['\"`]//[\w.-]+\.\w"
    r"|(?:src|href|url|goto)\s*[=(]\s*['\"`]?//",
    re.IGNORECASE,
)


@pytest.mark.parametrize(
    "line",
    [
        "@import 'https://fonts.example/x.css';",
        "@import '//fonts.example/x.css';",
        "await fetch('https://cdn.example/x.json');",
        "import x from 'https://cdn.example/x.mjs';",
        "<img src=https://cdn.example/x.png>",
        "<script src=//cdn.example/x.js></script>",
        "src:url(http://fonts.example/x.woff2)",
    ],
)
def test_the_remote_check_finds_each_form(line: str) -> None:
    """Negative control: the first form of the check missed @import, fetch and import."""
    assert _REMOTE.search(line), line


def test_the_remote_check_passes_the_local_forms() -> None:
    for line in (
        '<svg xmlns="http://www.w3.org/2000/svg">',
        "// Draw the brand pictures from the HTML files in this folder.",
        "src:url(../../../assets/fonts/ibm-plex-sans-latin-400-normal.woff2)",
        "<link rel=stylesheet href=tokens.css>",
    ):
        assert _REMOTE.search(line) is None, line


def test_the_kit_sources_name_no_remote_address() -> None:
    files = sorted(p for p in (_ROOT / _KIT).iterdir() if p.suffix in {".html", ".css", ".mjs"})
    assert len(files) == 5
    for path in files:
        assert _REMOTE.search(path.read_text(encoding="utf-8")) is None, path.name


@_INTERNAL
def test_the_render_script_fetches_nothing_from_the_internet() -> None:
    script = (_ROOT / "scripts/render-doc-pictures.py").read_text(encoding="utf-8")
    assert "route.abort()" in script
    assert _REMOTE.search((_ROOT / _ARCHITECTURE).read_text(encoding="utf-8")) is None


# The brand kit: the README banner is a <picture> with a dark and a light file,
# and the docs home page states the descriptor in the title of its hero page.
def test_the_alt_text_of_the_banner_states_the_descriptor() -> None:
    text = (_ROOT / "README.md").read_text(encoding="utf-8")
    alt = re.search(r'banner-dark\.png" alt="([^"]*)"', text)
    assert alt is not None
    assert alt.group(1).startswith("soc-ai: AI triage and threat hunting for Security Onion.")


def test_the_docs_home_page_title_states_the_descriptor() -> None:
    text = (_ROOT / "docs/overrides/home.html").read_text(encoding="utf-8")
    title = re.search(r"<title>(.*?)</title>", text)
    assert title is not None
    assert title.group(1) == "soc-ai: AI triage and threat hunting for Security Onion"


# Review of Part 2, R-15: the descriptor reached the README, the docs home page
# and the tab, while these surfaces kept "self-hosted LLM triage".
@pytest.mark.parametrize(
    "path",
    [
        "frontend/src/screens/Login.tsx",
        "frontend/src/screens/AboutPanel.tsx",
        "pyproject.toml",
        "soc_ai/main.py",
        "soc_ai/__init__.py",
        "docs/WEBUI_GUIDE.md",
        "CONTRIBUTING.md",
    ],
)
def test_each_name_surface_states_the_descriptor(path: str) -> None:
    text = " ".join((_ROOT / path).read_text(encoding="utf-8").split())
    assert "AI triage and threat hunting for Security Onion" in text, path
    assert "AI alert triage" not in text, path
    assert re.search(r"self-hosted,? (?:privacy-respecting )?LLM", text, re.IGNORECASE) is None


# With hinting on, Chromium on Linux rounds each glyph advance to a whole
# pixel. A line of 12.5 px IBM Plex Mono then came out about 7 % wider than in
# the pictures of the brand kit.
@_INTERNAL
def test_the_render_script_turns_off_font_hinting() -> None:
    text = (_ROOT / "scripts/render-doc-pictures.py").read_text(encoding="utf-8")
    assert 'pw.chromium.launch(args=["--font-render-hinting=none"])' in text


# The kit draws the tagline, the chips and the box text in one gray:
# #b8c1cf on dark and #3b475a on light.
def test_the_sources_use_the_text_gray_of_the_kit() -> None:
    tokens = (_ROOT / _KIT / "tokens.css").read_text(encoding="utf-8")
    assert re.search(r"\.dark\{[^}]*--fg2:#b8c1cf;", tokens)
    assert re.search(r"\.light\{[^}]*--fg2:#3b475a;", tokens)
    for source in _KIT_SOURCES:
        html = (_ROOT / source).read_text(encoding="utf-8")
        assert "href=tokens.css" in html, source
        assert "color:var(--fg2)" in html, source
