"""Draw the banner of the README, in English and Turkish, and the picture for links.

    uv run --with pillow python scripts/banner.py

It writes banner.gif, banner-tr.gif and social-preview.png to docs/img. The links
picture is not used in the README: it goes into the repository settings on GitHub.

Needs rsvg-convert (librsvg), Pillow and the font Adwaita Sans.
"""

from __future__ import annotations

import argparse
import io
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw

OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "img"

GROUND = "#12121b"
# From the night outside to the fire in the middle of the house.
FIRE = "#fdd04b"
RINGS = (
    *("#201c45", "#3f2478", "#702b93", "#a82e88"),
    *("#dc3560", "#f24d3d", "#fa762b", "#fda52c"),
)
HOUSE = "M0-96 88-18V88H-88V-18Z"
EDGE = 16  # the line around the innermost house, which rounds its corners

LINES = {
    "en": "See what is on your home network.",
    "tr": "Ev ağınızda neler olduğunu görün.",  # noqa: RUF001
}

# What lives on a home network, each on a 24 by 24 grid, and its colour.
DEVICES = (
    (
        FIRE,  # a router
        '<rect x="2.5" y="13" width="19" height="7.5" rx="2"/>'
        '<path d="M7 13V5M17 13V5M6.5 16.8h.01M10 16.8h.01"/>',
    ),
    (RINGS[7], '<rect x="4" y="5" width="16" height="11" rx="1.8"/><path d="M2 19.5h20"/>'),
    (RINGS[6], '<rect x="7" y="2.5" width="10" height="19" rx="2.4"/><path d="M11 18.3h2"/>'),
    (RINGS[5], '<rect x="2.5" y="4.5" width="19" height="12.5" rx="1.8"/><path d="M8 20.5h8"/>'),
    (
        RINGS[4],  # a printer
        '<path d="M7 8.5v-5h10v5M7 17H5a2 2 0 0 1-2-2v-4.5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2V15'
        'a2 2 0 0 1-2 2h-2M7 14h10v6.5H7z"/>',
    ),
    (
        "#c23a9f",  # a camera
        '<circle cx="12" cy="10" r="7"/><circle cx="12" cy="10" r="2.4"/><path d="M8 20.5h8"/>',
    ),
    (
        "#9a55d6",  # a smart plug
        '<path d="M8.5 2.5v5M15.5 2.5v5M5.5 7.5h13V11a6.5 6.5 0 0 1-13 0zM12 17.5v4"/>',
    ),
)

# The movement: the rings spread outwards once, then the picture rests.
STILLS = 84
STILL = 40  # milliseconds
REST = 3600


def house(reach: float, scale: float, colour: str) -> str:
    """The house, `reach` wider on every side."""
    width = (2 * reach + EDGE) / scale
    return (
        f'<path d="{HOUSE}" transform="scale({scale})" fill="{colour}" stroke="{colour}" '
        f'stroke-width="{width:.3f}" stroke-linejoin="round"/>'
    )


def houses(x: float, y: float, scale: float, step: float, spread: float) -> str:
    """One house around the other. With `spread`, from 0 to 1, they grow outwards from
    the fire and go where the outermost one ends; 1 looks the same as 0 again."""
    count = len(RINGS)
    moved = spread * count
    drawn = []
    for number in range(2 * count):
        # First the rings that were there, then the same ones coming out of the middle.
        reach = count - number + moved
        if reach <= 0:
            break
        drawn.append(house(min(reach, count) * step, scale, RINGS[number % count]))
    drawn.append(house(0, scale, FIRE))
    floor = 88 + EDGE / 2 / scale
    drawn.append(
        f'<path d="M-34 {floor}V36A34 34 0 0 1 34 36V{floor}Z" transform="scale({scale})" '
        f'fill="{GROUND}"/>'
    )
    return f'<g transform="translate({x} {y})">{"".join(drawn)}</g>'


def mark(x: float, y: float, scale: float) -> str:
    """A house, with its roof repeated above it like a signal that spreads."""
    roofs = "".join(
        f'<path d="M-74 {-14 - up} 0 {-80 - up} 74 {-14 - up}" fill="none" stroke="{colour}" '
        'stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/>'
        for up, colour in ((62, RINGS[4]), (31, RINGS[6]))
    )
    return (
        f'<g transform="translate({x} {y}) scale({scale})">{roofs}'
        f'<path d="M0-72 66-13V74H-66V-13Z" fill="{FIRE}" stroke="{FIRE}" stroke-width="16" '
        'stroke-linejoin="round"/>'
        f'<path d="M-27 83V38A27 27 0 0 1 27 38V83Z" fill="{GROUND}"/></g>'
    )


def name(x: float, y: float, size: float, small: float, line: str) -> str:
    return (
        f'<g font-family="Adwaita Sans"><text x="{x}" y="{y}" font-size="{size}" '
        f'letter-spacing="{-size * 0.025}" fill="#fff"><tspan font-weight="700">Hearth</tspan>'
        '<tspan font-weight="300" fill="#e9e9f2">scan</tspan></text>'
        f'<text x="{x + size * 0.04}" y="{y + small * 2.05}" font-size="{small}" '
        f'fill="#c9cbd8">{line}</text></g>'
    )


def devices(x: float, y: float, size: float, gap: float) -> str:
    return "".join(
        f'<g transform="translate({x + number * gap} {y}) scale({size / 24})" fill="none" '
        f'stroke="{colour}" stroke-width="1.7" stroke-linecap="round" '
        f'stroke-linejoin="round">{shape}</g>'
        for number, (colour, shape) in enumerate(DEVICES)
    )


def render(size: tuple[int, int], view: tuple[int, int], *parts: str) -> Image.Image:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {view[0]} {view[1]}">'
        f'<rect width="{view[0]}" height="{view[1]}" fill="{GROUND}"/>{"".join(parts)}</svg>'
    )
    command = ["rsvg-convert", "-w", str(size[0]), "-h", str(size[1])]
    png = subprocess.run(command, input=svg.encode(), stdout=subprocess.PIPE, check=True).stdout
    return Image.open(io.BytesIO(png)).convert("RGB")


def ease(part: float) -> float:
    return part * part * (3 - 2 * part)


def banner(language: str, path: Path) -> None:
    size, view = (1920, 540), (2560, 720)
    still = (mark(340, 406, 1.42), name(540, 402, 176, 58, LINES[language]))
    stills = [
        render(size, view, houses(2130, 366, 1.3, 46, ease(number / STILLS)), *still)
        for number in range(STILLS)
    ]
    # One palette for all of them and no dithering: flat colours stay flat.
    sheet = Image.new("RGB", (size[0], size[1] * 4))
    for row in range(4):
        sheet.paste(stills[row * STILLS // 4], (0, row * size[1]))
    palette = sheet.quantize(255, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    corners = Image.new("L", size, 255)
    ImageDraw.Draw(corners).rounded_rectangle((0, 0, size[0] - 1, size[1] - 1), 42, fill=0)
    frames = []
    for picture in stills:
        frame = picture.quantize(palette=palette, dither=Image.Dither.NONE)
        frame.paste(255, mask=corners)  # the one colour left over is see-through
        frames.append(frame)
    frames[0].save(
        path,
        save_all=True,
        append_images=frames[1:],
        duration=[REST] + [STILL] * (STILLS - 1),
        loop=0,
        transparency=255,
        disposal=1,
    )


def link(path: Path) -> None:
    size = (1280, 640)
    render(
        size,
        size,
        houses(1120, 326, 1, 34, 0),
        mark(154, 316, 0.88),
        name(264, 314, 84, 28, LINES["en"]),
        devices(266, 418, 42, 62),
    ).save(path, optimize=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=OUTPUT, help="where to put the pictures")
    folder = parser.parse_args().output
    folder.mkdir(parents=True, exist_ok=True)
    banner("en", folder / "banner.gif")
    banner("tr", folder / "banner-tr.gif")
    link(folder / "social-preview.png")
    for path in sorted(folder.iterdir()):
        print(f"{path.name}  {path.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
