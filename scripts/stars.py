"""Draw how the stars of the repository grew, for the end of the README.

    python scripts/stars.py

It writes docs/img/stars.svg. Needs the GitHub command line program gh, logged in.
Only the times of the stars are read, no names.
"""

from __future__ import annotations

import json
import math
import subprocess
from datetime import datetime, timedelta, timezone
from itertools import pairwise
from pathlib import Path

REPO = "kalachbeg/Hearthscan"
OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "img" / "stars.svg"

# The picture, and the room around the curve.
WIDTH, HEIGHT = 1280, 460
LEFT, RIGHT, TOP, BOTTOM = 84, 56, 150, 62
FLOOR = HEIGHT - BOTTOM
END = WIDTH - RIGHT

GROUND = "#121413"
GREEN = "#5fe08a"
STOPS = (("#1f4d35", 0), ("#2a7f50", 0.35), ("#35a266", 0.65), (GREEN, 1))
PARTS = 30  # how many points the curve goes through
DAY = 86400

STYLE = """
text { font: 16px "Adwaita Sans", Inter, -apple-system, "Segoe UI", "Noto Sans", sans-serif;
  fill: #8f9994 }
.line { stroke-dasharray: 1; animation: draw 2.2s cubic-bezier(.4, 0, .2, 1) both }
.late { animation: come .6s 1.7s ease-out both }
@keyframes draw { from { stroke-dashoffset: 1 } to { stroke-dashoffset: 0 } }
@keyframes come { from { opacity: 0 } }
@media (prefers-reduced-motion: reduce) { .line, .late { animation: none } }
"""
STAR = "M0-15 4.4-5 15-4 7 3.4 9.3 14 0 8.4-9.3 14-7 3.4-15-4-4.4-5Z"


def ask(*arguments: str) -> str:
    command = ["gh", "api", *arguments]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


def moment(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


def smooth(points: list[tuple[float, float]]) -> str:
    """A curve through all points that never swings past them."""
    slopes = [(b[1] - a[1]) / (b[0] - a[0]) for a, b in pairwise(points)]
    middle = [0 if a * b <= 0 else 2 * a * b / (a + b) for a, b in pairwise(slopes)]
    leans = [slopes[0], *middle, slopes[-1]]
    path = f"M{points[0][0]:.1f} {points[0][1]:.1f}"
    for number, (a, b) in enumerate(pairwise(points)):
        third = (b[0] - a[0]) / 3
        path += (
            f"C{a[0] + third:.1f} {a[1] + leans[number] * third:.1f}"
            f" {b[0] - third:.1f} {b[1] - leans[number + 1] * third:.1f}"
            f" {b[0]:.1f} {b[1]:.1f}"
        )
    return path


def scale(count: int) -> tuple[int, int]:
    """The step between two lines and the highest line, both round numbers."""
    top = count * 1.08
    steps = (factor * 10**power for power in range(7) for factor in (1, 2, 5))
    step = next(step for step in steps if top / step <= 5)
    return step, math.ceil(top / step) * step


def draw(stars: list[float], start: float, now: float) -> str:
    step, top = scale(len(stars))

    def across(when: float) -> float:
        return LEFT + (when - start) / (now - start) * (END - LEFT)

    def up(value: float) -> float:
        return FLOOR - value / top * (FLOOR - TOP)

    times = [start + (now - start) * part / PARTS for part in range(PARTS + 1)]
    points = [(across(when), up(sum(star <= when for star in stars))) for when in times]
    curve = smooth(points)
    x, y = points[-1]

    lines = range(0, top + 1, step)
    grid = "".join(f'<path d="M{LEFT} {up(value):.1f}H{END}"/>' for value in lines)
    text = "".join(
        f'<text x="{LEFT - 16}" y="{up(value) + 5:.1f}" text-anchor="end">{value}</text>'
        for value in lines
    )
    days = (now - start) / DAY
    every = next((gap for gap in (1, 2, 7, 14, 30, 61, 91, 182) if days / gap <= 7), 365)
    day = datetime.fromtimestamp(start, timezone.utc).replace(hour=0, minute=0, second=0)
    while (day := day + timedelta(days=every)).timestamp() < now:
        place = across(day.timestamp())
        if LEFT + 20 < place < END - 20:
            year = f" {day.year}" if days >= 300 else ""
            text += (
                f'<text x="{place:.1f}" y="{HEIGHT - 26}" text-anchor="middle">'
                f"{day.day} {day:%b}{year}</text>"
            )
    stops = "".join(f'<stop offset="{at}" stop-color="{colour}"/>' for colour, at in STOPS)
    beside = LEFT + 46 + 25 * len(str(len(stars)))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" \
aria-label="{len(stars)} stars">
<defs>
<linearGradient id="c" gradientUnits="userSpaceOnUse" x1="{LEFT}" x2="{END}">{stops}\
</linearGradient>
<linearGradient id="f" x2="0" y2="1"><stop stop-color="#fff" stop-opacity=".34"/>\
<stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
<mask id="m"><path d="{curve}V{FLOOR}H{LEFT}Z" fill="url(#f)"/></mask>
</defs>
<style>{STYLE}</style>
<rect width="{WIDTH}" height="{HEIGHT}" rx="28" fill="{GROUND}"/>
<path d="{STAR}" transform="translate({LEFT} 71) scale(1.25)" fill="{GREEN}" stroke="{GREEN}" \
stroke-width="2" stroke-linejoin="round"/>
<text x="{LEFT + 34}" y="84" style="font-size: 40px; font-weight: 700; fill: #fff; \
letter-spacing: -1px">{len(stars)}</text>
<text x="{beside}" y="84" style="font-size: 22px; fill: #b9c2bd">stars</text>
<g stroke="#fff" stroke-opacity=".08">{grid}</g>
{text}
<rect class="late" x="{LEFT}" y="{TOP}" width="{END - LEFT}" height="{FLOOR - TOP}" \
fill="url(#c)" mask="url(#m)"/>
<path class="line" pathLength="1" d="{curve}" fill="none" stroke="url(#c)" stroke-width="5" \
stroke-linecap="round" stroke-linejoin="round"/>
<g class="late"><circle cx="{x:.1f}" cy="{y:.1f}" r="15" fill="{GREEN}" opacity=".25"/>\
<circle cx="{x:.1f}" cy="{y:.1f}" r="7" fill="#fff" stroke="{GREEN}" stroke-width="4"/></g>
</svg>
"""


def main() -> None:
    accept = "Accept: application/vnd.github.star+json"
    pages = f"repos/{REPO}/stargazers?per_page=100"
    listed = ask("--paginate", "-H", accept, pages, "--jq", ".[].starred_at").split()
    if not listed:
        raise SystemExit("no stars yet")
    start = moment(json.loads(ask(f"repos/{REPO}"))["created_at"])
    now = datetime.now(timezone.utc).timestamp()
    picture = draw(sorted(moment(star) for star in listed), start, now)
    OUTPUT.write_text(picture, encoding="utf-8")
    print(f"{len(listed)} stars")


if __name__ == "__main__":
    main()
