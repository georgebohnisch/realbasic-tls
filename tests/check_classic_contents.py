#!/usr/bin/env python3
"""Read-only acceptance check for a mounted single-plugin QA/release image."""

import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from package_classic import PLUGIN_NAME, SAMPLE_NAME, metadata, class_metadata

REQUIRED = {PLUGIN_NAME, "Read Me.txt", "LICENSE.txt", "Third-Party Notices.txt"}


def audit(volume):
    if volume.is_symlink() or not volume.is_dir():
        raise ValueError("expected a mounted directory, not an alias or symlink")
    entries = {entry.name: entry for entry in volume.iterdir()}
    missing = REQUIRED - entries.keys()
    unexpected = entries.keys() - REQUIRED - {SAMPLE_NAME}
    if missing or unexpected:
        raise ValueError(f"missing files: {sorted(missing)}; unexpected files: {sorted(unexpected)}")
    for entry in entries.values():
        if entry.is_symlink() or not entry.is_file():
            raise ValueError(f"{entry.name}: expected a regular file")
    for name in REQUIRED - {PLUGIN_NAME}:
        if not entries[name].read_text(encoding="utf-8").strip():
            raise ValueError(f"{name}: expected nonempty text")
    metadata(entries[PLUGIN_NAME])
    if SAMPLE_NAME in entries:
        class_metadata(entries[SAMPLE_NAME])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("volume", type=Path, help="root of the read-only mounted image")
    args = parser.parse_args()
    try:
        audit(args.volume)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Contents audit failed: {error}\n")
    print("Contents audit passed: one plugin and expected documents (optional editable demo).")
    print("Clean Classic installation, native runtime, and binary rights are separate checks.")


if __name__ == "__main__":
    main()
