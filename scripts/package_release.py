#!/usr/bin/env python3
"""Build a Q-SENTINEL release archive for one platform.

The archive layout is stable across platforms:

    q-sentinel-<version>-<platform>/
    ├── q-sentinel[.exe]
    ├── q-sentinel-mcp[.exe]
    ├── README.md
    ├── SKILL.md
    ├── LICENSE
    ├── configs/
    └── docs/

Run locally or from the release workflow. Exits non-zero on a missing input
rather than producing a partial archive.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys
import tarfile
import zipfile

BINARIES = ("q-sentinel", "q-sentinel-mcp")
FILES = ("README.md", "SKILL.md", "LICENSE")
DIRS = ("configs", "docs")
EXECUTABLE_MODE = 0o755
FILE_MODE = 0o644


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="release version without a leading v")
    parser.add_argument("--platform", required=True, help="artifact platform label, e.g. linux-x86_64")
    parser.add_argument("--target-dir", required=True, help="directory holding the release binaries")
    parser.add_argument("--format", choices=("tar.gz", "zip"), required=True)
    parser.add_argument("--exe", default="", help="binary suffix, '.exe' on Windows")
    parser.add_argument("--out-dir", default="dist")
    parser.add_argument("--repo", default=".", help="repository root")
    return parser.parse_args()


def gather(repo: pathlib.Path, target_dir: pathlib.Path, exe: str) -> list[tuple[pathlib.Path, str, int]]:
    entries: list[tuple[pathlib.Path, str, int]] = []
    for name in BINARIES:
        source = target_dir / f"{name}{exe}"
        if not source.is_file():
            sys.exit(f"missing binary: {source}")
        entries.append((source, f"{name}{exe}", EXECUTABLE_MODE))
    for name in FILES:
        source = repo / name
        if not source.is_file():
            sys.exit(f"missing file: {source}")
        entries.append((source, name, FILE_MODE))
    for name in DIRS:
        root = repo / name
        if not root.is_dir():
            sys.exit(f"missing directory: {root}")
        for path in sorted(root.rglob("*")):
            if path.is_file():
                entries.append((path, path.relative_to(repo).as_posix(), FILE_MODE))
    return entries


def write_tar(path: pathlib.Path, stem: str, entries: list[tuple[pathlib.Path, str, int]]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for source, name, mode in entries:
            info = archive.gettarinfo(str(source), arcname=f"{stem}/{name}")
            info.mode = mode
            with source.open("rb") as handle:
                archive.addfile(info, handle)


def write_zip(path: pathlib.Path, stem: str, entries: list[tuple[pathlib.Path, str, int]]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for source, name, mode in entries:
            info = zipfile.ZipInfo(f"{stem}/{name}")
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (mode & 0xFFFF) << 16
            archive.writestr(info, source.read_bytes())


def main() -> None:
    args = parse_args()
    repo = pathlib.Path(args.repo).resolve()
    target_dir = pathlib.Path(args.target_dir).resolve()
    out_dir = pathlib.Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    stem = f"q-sentinel-{args.version}-{args.platform}"
    archive = out_dir / (f"{stem}.zip" if args.format == "zip" else f"{stem}.tar.gz")
    entries = gather(repo, target_dir, args.exe)

    if args.format == "zip":
        write_zip(archive, stem, entries)
    else:
        write_tar(archive, stem, entries)

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    print(f"{archive}  {archive.stat().st_size} bytes  sha256={digest}")


if __name__ == "__main__":
    main()
