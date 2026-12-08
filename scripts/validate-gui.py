#!/usr/bin/env python3
"""Capture real native windows on an isolated Xvfb display (no network setup)."""

import argparse
import hashlib
import pathlib
import shutil
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, text=True, timeout=10).strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--executable", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="shadowtun-gui-") as directory:
        executable = pathlib.Path(directory) / "shadowtun"
        shutil.copy2(args.executable.resolve(), executable)
        process = subprocess.Popen([str(executable)], cwd=directory)
        try:
            deadline = time.monotonic() + 15
            window = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("GUI exited before opening a window")
                result = subprocess.run(
                    ["xdotool", "search", "--onlyvisible", "--name", "^shadowTUN$"],
                    capture_output=True, text=True, timeout=5,
                )
                if result.returncode == 0 and result.stdout.strip():
                    window = result.stdout.strip().splitlines()[0]
                    break
                time.sleep(0.2)
            if not window:
                raise RuntimeError("shadowTUN window did not appear")
            time.sleep(1)
            # The sidebar uses fixed logical widths/heights; Xvfb runs at 96 DPI.
            # Capture a few representative views. This is a render smoke test,
            # not pixel-diff or interaction correctness certification.
            screenshots = set()
            for page, y in [("overview", None), ("profiles", 155), ("settings", 414)]:
                if y is not None:
                    run("xdotool", "mousemove", "--window", window, "95", str(y), "click", "1")
                    time.sleep(0.5)
                image = output / f"{page}.png"
                run("import", "-window", window, str(image))
                if image.stat().st_size < 1024:
                    raise RuntimeError(f"Empty GUI screenshot: {image}")
                pixels = subprocess.check_output(
                    ["convert", str(image), "rgba:-"], timeout=10
                )
                digest = hashlib.sha256(pixels).digest()
                if digest in screenshots:
                    raise RuntimeError(f"Navigation did not change the rendered window: {page}")
                screenshots.add(digest)
                if process.poll() is not None:
                    raise RuntimeError("GUI exited while navigating")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    main()
