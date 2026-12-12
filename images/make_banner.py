"""Draws banner.png (README) and social.png (link previews) from banner.html.

Needs Python and Microsoft Edge. No image generation: the pictures are text and shapes.

    python images/make_banner.py
"""

import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PICTURES = {"banner.png": (1280, 400), "social.png": (1200, 630)}


def find_edge():
    for variable in ("ProgramFiles(x86)", "ProgramFiles"):
        edge = Path(os.environ.get(variable, "")) / "Microsoft/Edge/Application/msedge.exe"
        if edge.is_file():
            return edge
    raise SystemExit("Microsoft Edge was not found.")


def main():
    edge = find_edge()

    # a separate profile, so it doesn't touch an Edge that is already open
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        for name, (width, height) in PICTURES.items():
            picture = HERE / name
            before = picture.stat().st_mtime_ns if picture.exists() else None
            subprocess.run([
                edge, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                f"--user-data-dir={profile}", f"--window-size={width},{height}", f"--screenshot={picture}",
                f"{(HERE / 'banner.html').as_uri()}#{width}x{height}",
            ], check=True, capture_output=True, timeout=60)

            if not picture.exists() or picture.stat().st_mtime_ns == before:
                raise SystemExit(f"Edge did not save {name}.")
            print(f"{name}: {width} x {height}")


if __name__ == "__main__":
    main()
