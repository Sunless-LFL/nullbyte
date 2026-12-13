"""Run the real CLI on sample_logs/ and save its coloured output as SVG (docs/).

Usage:  python tools/capture_demo_svg.py

The CLI runs in this process; its Rich consoles are replaced by one recording
console, so the SVG shows exactly what a terminal would display. Nothing in the
images is edited by hand.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from rich.console import Console  # noqa: E402

from nullbyte import cli as cli_module  # noqa: E402
from nullbyte import engine  # noqa: E402
from nullbyte.reports import renderer  # noqa: E402

WIDTH = 132


def capture(args: list[str], title: str, out: str) -> None:
    console = Console(record=True, width=WIDTH, force_terminal=True, color_system="truecolor",
                      file=open(os.devnull, "w", encoding="utf-8"))
    # Progress bars are animations; keep only the final report in the image.
    quiet = Console(file=open(os.devnull, "w", encoding="utf-8"))
    cli_module.console = console
    engine.console = quiet if args[0] == "analyze" else console
    renderer._console = console
    try:
        cli_module.cli.main(args=args, prog_name="nullbyte", standalone_mode=False, obj={})
    except SystemExit:
        pass
    console.save_svg(str(ROOT / "docs" / out), title=title)
    print("saved", out)


if __name__ == "__main__":
    db = ROOT / "nullbyte.db"
    if db.exists():
        db.unlink()
    capture(["analyze", "sample_logs/", "--no-geo"], "nullbyte analyze sample_logs/ --no-geo", "demo-analyze.svg")
    capture(["history"], "nullbyte history", "demo-history.svg")
