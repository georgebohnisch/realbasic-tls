#!/usr/bin/env python3
"""Build and verify a local, fork-preserving HFS+ plug-in disk image on macOS."""

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile

PLUGIN_NAME = "REALBasic TLS"
CLASS_NAMES = {"HTTPTLSSocket", "HTTPTLSPump", "TLSSocket", "TLSSocketPump"}
SAMPLE_NAME = "REALBasic TLS Demo.rb"
FINDER_INFO = "com.apple.FinderInfo"
FORK = "com.apple.ResourceFork"
ROOT = Path(__file__).resolve().parents[1]
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?")


def run(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def metadata(path):
    finder = run("xattr", "-px", FINDER_INFO, str(path))
    info = bytes.fromhex(finder.decode("ascii"))
    fork = bytes.fromhex(run("xattr", "-px", FORK, str(path)).decode("ascii"))
    if len(info) != 32 or not fork or info[:8] != b"RBPlRBv2":
        raise ValueError(f"{path.name}: expected a nonempty resource fork and RBPl/RBv2 Finder type/creator")
    return info, fork


def digest(data):
    return hashlib.sha256(data).hexdigest()


def class_artifacts(paths):
    if not paths:
        return {}
    if len(paths) != len(CLASS_NAMES) or {path.stem for path in paths} != CLASS_NAMES:
        raise ValueError("pass one Classic export for each of " + ", ".join(sorted(CLASS_NAMES)))
    result = {}
    for path in paths:
        if not path.is_file() or path.is_symlink() or len(path.name) > 31 or path.suffix.lower() not in {"", ".rb", ".rbo", ".xml"}:
            raise ValueError(f"{path.name}: expected an ordinary, Classic-compatible class export")
        result[path.name] = (path, class_metadata(path))
    return result


def class_metadata(path):
    attrs = set(run("xattr", str(path)).decode("utf-8").splitlines())
    info = bytes.fromhex(run("xattr", "-px", FINDER_INFO, str(path)).decode("ascii")) if FINDER_INFO in attrs else b""
    fork = bytes.fromhex(run("xattr", "-px", FORK, str(path)).decode("ascii")) if FORK in attrs else b""
    data = path.read_bytes()
    if (info and len(info) != 32) or not (data or fork):
        raise ValueError(f"{path.name}: invalid Finder information or empty class export")
    return info[:10], fork, data


def package(plugin, version, notices, out, class_files=(), sample_project=None):
    if not VERSION.fullmatch(version):
        raise ValueError("use a version such as 0.1.0-alpha.1")
    if not plugin.is_file() or plugin.is_symlink() or plugin.name != PLUGIN_NAME:
        raise ValueError(f"pass the original fork-bearing file named {PLUGIN_NAME!r}")
    if not out.is_dir():
        raise ValueError("output must be an existing directory")
    if out.resolve().is_relative_to(ROOT):
        raise ValueError("use a private output directory outside the source repository")
    source_info, source_fork = metadata(plugin)
    classes = class_artifacts(class_files)
    sample_metadata = None
    if sample_project is not None:
        if (not sample_project.is_file() or sample_project.is_symlink()
                or sample_project.name != SAMPLE_NAME):
            raise ValueError(f"pass the editable Classic sample project named {SAMPLE_NAME!r}")
        sample_metadata = class_metadata(sample_project)
    notice_bytes = notices.read_bytes()
    if not notice_bytes.strip():
        raise ValueError("pass reviewed notices for this specific linked build")
    notice_bytes.decode("utf-8")
    output = out / f"REALBasic-TLS-{version}-Classic-PPC.iso"
    checksum = output.with_suffix(output.suffix + ".sha256")
    if output.exists() or checksum.exists():
        raise FileExistsError(f"output already exists: {output.name}")

    release_readme = (
        f"REALBasic TLS {version}\n"
        "Classic PowerPC for REALbasic 5.5.5 Professional\n\n"
        "Quit REALbasic before installation. Mount this disk image in your\n"
        "Classic environment, copy REALBasic TLS to REALbasic's Plugins folder\n"
        "using Classic Finder, then reopen REALbasic. Do not install it\n"
        "alongside another version of the plug-in. Preserve its resource fork.\n\n"
        + ("Copy the Classes folder into the project workspace with Classic\n"
           "Finder. Use File > Import to copy the four exported class items\n"
           "into a new project. Do not replace existing same-name classes.\n\n" if classes else "")
        + ("Copy the editable demo project with Classic Finder before opening it.\n\n"
           if sample_project is not None else "")
        + "See the release notes for verified compatibility and limits.\n"
        "See LICENSE.txt for original project terms; third-party components\n"
        "have their own terms in Third-Party Notices.txt.\n"
    ).replace("\n", "\r")
    with tempfile.TemporaryDirectory(prefix=".rbtls-package-", dir=out) as tmp:
        temp = Path(tmp)
        stage = temp / "volume"
        stage.mkdir()
        target = stage / PLUGIN_NAME
        run("ditto", "--rsrc", str(plugin), str(target))
        if metadata(target) != (source_info, source_fork) or target.read_bytes() != plugin.read_bytes():
            raise ValueError("staging changed the plug-in data, resource fork, or Finder information")
        if classes:
            (stage / "Classes").mkdir()
            for name, (path, expected) in classes.items():
                target = stage / "Classes" / name
                run("ditto", "--rsrc", str(path), str(target))
                if class_metadata(target) != expected:
                    raise ValueError(f"staging changed the class artifact {name}")
        if sample_project is not None:
            run("ditto", "--rsrc", str(sample_project), str(stage / SAMPLE_NAME))
            if class_metadata(stage / SAMPLE_NAME) != sample_metadata:
                raise ValueError("staging changed the editable demo project")
        (stage / "Read Me.txt").write_bytes(release_readme.encode("ascii"))
        (stage / "LICENSE.txt").write_bytes((ROOT / "LICENSE").read_bytes())
        (stage / "Third-Party Notices.txt").write_bytes(notice_bytes)
        for name in ("Read Me.txt", "LICENSE.txt", "Third-Party Notices.txt"):
            run("xattr", "-wx", FINDER_INFO, (b"TEXTttxt" + bytes(24)).hex(), str(stage / name))
        # makehybrid appends .dmg to unknown extensions. It emits a raw
        # optical image, so the final .iso is the same bytes QEMU mounts.
        image = temp / "volume.dmg"
        run("hdiutil", "makehybrid", "-hfs", "-hfs-volume-name", PLUGIN_NAME,
            "-o", str(image), str(stage))
        attached = plistlib.loads(run("hdiutil", "attach", "-readonly", "-nobrowse", "-plist", str(image)))
        entities = attached["system-entities"]
        device = entities[0]["dev-entry"]
        try:
            mounts = [Path(e["mount-point"]) for e in entities if "mount-point" in e]
            if len(mounts) != 1:
                raise ValueError("expected exactly one HFS+ volume")
            mounted = mounts[0]
            packed = mounted / PLUGIN_NAME
            info, fork = metadata(packed)
            # An optical image can reset Finder's icon position for a new
            # volume. The type, creator and Finder flags must be preserved.
            if info[:10] != source_info[:10] or fork != source_fork or packed.read_bytes() != plugin.read_bytes():
                raise ValueError("disk image changed a plug-in fork, type, creator, or Finder flags")
            for name in ("Read Me.txt", "LICENSE.txt", "Third-Party Notices.txt"):
                if (mounted / name).read_bytes() != (stage / name).read_bytes():
                    raise ValueError(f"disk image changed {name}")
            for name, (_, expected) in classes.items():
                if class_metadata(mounted / "Classes" / name) != expected:
                    raise ValueError(f"disk image changed the class artifact {name}")
            if sample_project is not None and class_metadata(mounted / SAMPLE_NAME) != sample_metadata:
                raise ValueError("disk image changed the editable demo project")
        finally:
            run("hdiutil", "detach", device)
        checksum_line = f"{digest(image.read_bytes())}  {output.name}\n"
        os.link(image, output)
        try:
            with checksum.open("x", encoding="ascii") as f:
                f.write(checksum_line)
        except OSError:
            output.unlink()
            raise
    return output, checksum_line


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--plugin", required=True, type=Path, help="exact tested Finder file with original fork")
    ap.add_argument("--version", required=True)
    ap.add_argument("--notices", required=True, type=Path, help="reviewed UTF-8 notices for exact binary inputs")
    ap.add_argument("--class-file", action="append", type=Path, default=[],
                    help="add a tested Classic export (repeat four times for a complete bundle)")
    ap.add_argument("--sample-project", type=Path, help="add the tested editable Classic demo project")
    ap.add_argument("--out", required=True, type=Path, help="existing private directory outside the repository")
    a = ap.parse_args()
    try:
        image, checksum = package(a.plugin, a.version, a.notices, a.out, a.class_file, a.sample_project)
    except subprocess.CalledProcessError as e:
        detail = (e.stderr or b"").decode("utf-8", errors="replace").strip()
        ap.exit(1, f"Packaging stopped: {e.cmd[0]}: {detail or e}\n")
    except (ValueError, OSError) as e:
        ap.exit(1, f"Packaging stopped: {e}\n")
    print(f"Verified on macOS: {image}")
    print(checksum, end="")
    print("Mount and test this exact image in Classic Mac OS before release. Nothing was uploaded.")


if __name__ == "__main__":
    main()

