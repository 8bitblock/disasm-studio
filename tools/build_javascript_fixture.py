"""Build the authored Electron fixture as a deterministic ASAR, using only Python.

Default output: build/javascript-demo/app.asar. No source is executed, no npm
packages are installed, and no application files outside the fixture are read.

The layout follows Electron's official format and Pickle implementation:
https://github.com/electron/asar#format
https://github.com/electron/asar/blob/main/src/pickle.ts
https://github.com/electron/asar/blob/main/src/disk.ts
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct


REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "tests" / "fixtures" / "javascript_app"
BLOCK_SIZE = 4 * 1024 * 1024


def fixture_files() -> list[Path]:
    """Only regular files, with platform-independent ordering and no links."""
    entries = sorted(SOURCE.rglob("*"), key=lambda path: path.relative_to(SOURCE).as_posix())
    files = []
    for path in entries:
        if path.is_symlink():
            raise ValueError(f"Fixture must not contain links: {path}")
        if path.is_file():
            files.append(path)
    return files


def build_archive() -> tuple[bytes, dict]:
    header = {"files": {}}
    payloads = []
    offset = 0
    for path in fixture_files():
        content = path.read_bytes()
        tree = header["files"]
        parts = path.relative_to(SOURCE).parts
        for parent in parts[:-1]:
            tree = tree.setdefault(parent, {"files": {}})["files"]
        hashes = [
            hashlib.sha256(content[pos:pos + BLOCK_SIZE]).hexdigest()
            for pos in range(0, len(content), BLOCK_SIZE)
        ]
        tree[parts[-1]] = {
            "size": len(content),
            "offset": str(offset),
            "integrity": {
                "algorithm": "SHA256",
                "hash": hashlib.sha256(content).hexdigest(),
                "blockSize": BLOCK_SIZE,
                "blocks": hashes,
            },
        }
        payloads.append(content)
        offset += len(content)

    # Pickle strings store byte length, UTF-8 bytes, then zero padding to four.
    encoded = json.dumps(header, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    padded = encoded + b"\0" * (-len(encoded) % 4)
    header_pickle = struct.pack("<II", 4 + len(padded), len(encoded)) + padded
    size_pickle = struct.pack("<II", 4, len(header_pickle))
    return size_pickle + header_pickle + b"".join(payloads), header


def verify_archive(archive: bytes, expected_header: dict) -> None:
    """Check field lengths, every archived byte, and each SHA-256 after encoding."""
    size_payload, header_size, header_payload, string_size = struct.unpack_from("<IIII", archive)
    if size_payload != 4 or header_payload + 4 != header_size:
        raise ValueError("Invalid Pickle lengths")
    payload_start = 8 + header_size
    header = json.loads(archive[16:16 + string_size].decode("utf-8"))
    if header != expected_header:
        raise ValueError("Header did not round-trip")
    for path in fixture_files():
        entry = header
        for part in path.relative_to(SOURCE).parts:
            entry = entry["files"][part]
        start = payload_start + int(entry["offset"])
        archived = archive[start:start + entry["size"]]
        if archived != path.read_bytes():
            raise ValueError(f"Archived bytes differ: {path}")
        if hashlib.sha256(archived).hexdigest() != entry["integrity"]["hash"]:
            raise ValueError(f"Archived digest differs: {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=REPO / "build" / "javascript-demo" / "app.asar")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.is_relative_to(SOURCE):
        parser.error("Output must be outside the source fixture directory")
    archive, header = build_archive()
    verify_archive(archive, header)
    duplicate, _ = build_archive()
    if duplicate != archive:
        raise ValueError("Fixture changed while packing")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(archive)
    print(f"ASAR: {output}")
    print(f"Files: {len(fixture_files())}; bytes: {len(archive)}")
    print(f"SHA256: {hashlib.sha256(archive).hexdigest()}")


if __name__ == "__main__":
    main()
