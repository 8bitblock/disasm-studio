"""Verify selected production exports against an explicitly supplied source.

Reads JavaScript as bytes and parses generated Python syntax; never imports or
executes either. Passing checks does not establish JavaScript/Python behavior
equivalence, complete JS syntax coverage, or correctness of source attribution.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import sys

TEXT_LIMIT = 16 * 1024 * 1024
HEADER_LIMIT = 64 * 1024 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def unique_object(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def json_load(data: bytes) -> dict:
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(value, dict), "Expected a JSON object")
    return value


def relative_parts(name: str) -> tuple[str, ...]:
    require(isinstance(name, str) and bool(name), "Empty or invalid relative path")
    normalized = name.replace("\\", "/")
    parts = normalized.split("/")
    require(not PurePosixPath(normalized).is_absolute() and
            all(part not in ("", ".", "..") and ":" not in part and
                not any(ord(char) < 32 for char in part) for part in parts),
            f"Unsafe relative path: {name!r}")
    return tuple(parts)


def below(root: Path, name: str) -> Path:
    candidate = root
    for part in relative_parts(name):
        candidate = candidate / part
        require(not candidate.is_symlink() and not candidate.is_junction(),
                f"Refusing linked path: {candidate}")
    require(candidate.resolve().is_relative_to(root.resolve()),
            f"Path escapes source/export root: {name}")
    return candidate


def read_bounded(path: Path, limit: int = TEXT_LIMIT) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f"File exceeds verification bound: {path}")
    return data


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class OriginalSource:
    """Independent selected-entry reader for loose files and packed ASAR."""

    def __init__(self, source: Path):
        self.path = source.resolve(strict=True)
        self.header = None
        if self.path.is_file() and self.path.suffix.lower() == ".asar":
            self.size = self.path.stat().st_size
            with self.path.open("rb") as stream:
                prefix = stream.read(8)
                require(len(prefix) == 8, "Truncated ASAR size Pickle")
                payload, header_size = struct.unpack("<II", prefix)
                require(payload == 4 and 8 <= header_size <= HEADER_LIMIT,
                        "Invalid or oversized ASAR header Pickle")
                require(8 + header_size <= self.size, "ASAR header exceeds file")
                header = stream.read(header_size)
                require(len(header) == header_size, "Truncated ASAR header")
            payload, json_size = struct.unpack("<II", header[:8])
            require(payload + 4 == header_size and payload % 4 == 0 and
                    json_size + 4 <= payload and payload - json_size - 4 < 4,
                    "Inconsistent ASAR header Pickle lengths")
            self.header = json_load(header[8:8 + json_size])
            self.body_start = 8 + header_size

    def read(self, name: str) -> tuple[bytes, str]:
        parts = relative_parts(name)
        if self.header is None:
            path = below(self.path, name) if self.path.is_dir() else self.path
            if self.path.is_file():
                require(parts == (self.path.name,),
                        "Standalone source name differs from exported path")
            return read_bounded(path), "not an archive"
        node = self.header
        for part in parts:
            files = node.get("files")
            require(isinstance(files, dict) and part in files,
                    f"Selected path absent from ASAR: {name}")
            node = files[part]
            require(isinstance(node, dict), f"Invalid ASAR entry: {name}")
            require("link" not in node and not node.get("unpacked", False),
                    f"Refusing linked or unpacked ASAR entry: {name}")
        require("files" not in node, f"Selected ASAR entry is a directory: {name}")
        size, offset = node.get("size"), node.get("offset")
        require(type(size) is int and 0 <= size <= TEXT_LIMIT and
                isinstance(offset, str) and re.fullmatch(r"[0-9]+", offset) is not None,
                f"Invalid ASAR size/offset: {name}")
        start = self.body_start + int(offset)
        require(start <= self.size and size <= self.size - start,
                f"ASAR entry exceeds file: {name}")
        with self.path.open("rb") as stream:
            stream.seek(start)
            data = stream.read(size)
        require(len(data) == size, f"Truncated ASAR entry: {name}")
        integrity = node.get("integrity")
        status = "absent"
        if isinstance(integrity, dict) and integrity.get("algorithm") == "SHA256":
            expected = integrity.get("hash")
            require(isinstance(expected, str) and digest(data) == expected.lower(),
                    f"ASAR entry SHA256 does not match stored integrity: {name}")
            status = "selected-entry SHA256 matches archive metadata"
        elif integrity is not None:
            status = "unrecognized metadata; not verified"
        return data, status


def physical_lines(data: bytes) -> int:
    # JavaScript line terminators: CRLF is one boundary; U+2028/U+2029 are
    # boundaries too. Python splitlines also counts characters JS does not.
    return 1 + len(re.findall(rb"\r\n|\r|\n|\xe2\x80[\xa8\xa9]", data))


def integer(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def inspect(generated: Path, source_path: Path, selected: list[str]) -> dict:
    generated = generated.resolve(strict=True)
    report = json_load(read_bounded(generated / "report.json"))
    entries = report.get("files")
    require(isinstance(entries, list) and bool(entries), "Report has no selected files")
    source = OriginalSource(source_path)
    names, used_exports, results = set(), set(), []
    for entry in entries:
        require(isinstance(entry, dict), "Invalid report entry")
        name = "/".join(relative_parts(entry.get("path")))
        require(name not in names, f"Duplicate selected path: {name}")
        names.add(name)
        paths = [below(generated, entry.get(key)) for key in ("original", "python")]
        for path in paths:
            require(path.resolve() not in used_exports, f"Reused export file: {path}")
            used_exports.add(path.resolve())
        original, integrity = source.read(name)
        exported = read_bounded(paths[0])
        require(exported == original, f"Exported original differs byte for byte: {name}")
        python_bytes = read_bounded(paths[1])
        python = python_bytes.decode("utf-8")
        require(not python or python.endswith("\n"), f"Missing final Python newline: {name}")
        require("\r" not in python, f"Unexpected CR in generated Python: {name}")
        tree = ast.parse(python, filename=str(paths[1]))
        lines = python[:-1].split("\n") if python else []
        mapping = entry.get("lineSource")
        source_lines, actual_lines = entry.get("sourceLines"), physical_lines(original)
        require(integer(source_lines, 0, actual_lines), f"Invalid source line count: {name}")
        require(source_lines in (0, actual_lines), f"Incorrect physical source line count: {name}")
        require(isinstance(mapping, list) and len(mapping) == len(lines),
                f"Python line count differs from map: {name}")
        require(all(integer(line, 0, source_lines) for line in mapping),
                f"Source map has an invalid line: {name}")
        for text, line in zip(lines, mapping):
            require(not text.strip() or text.lstrip().startswith("#") or line > 0,
                    f"Generated statement lacks source navigation: {name}")
        diagnostics, functions, complete = (entry.get(key) for key in
                                             ("diagnostics", "functions", "complete"))
        require(isinstance(diagnostics, list) and len(diagnostics) <= 128 and
                isinstance(functions, list) and type(complete) is bool,
                f"Invalid coverage metadata: {name}")
        require(complete == (not diagnostics), f"Completeness disagrees with diagnostics: {name}")
        require(source_lines != 0 or (not complete and not functions and not any(mapping)),
                f"Missing source count without explicit translation refusal: {name}")
        diagnostic_lines = set()
        for diagnostic in diagnostics:
            require(isinstance(diagnostic, dict) and
                    integer(diagnostic.get("line"), 0, actual_lines) and
                    isinstance(diagnostic.get("message"), str) and
                    bool(diagnostic["message"].strip()), f"Invalid diagnostic: {name}")
            diagnostic_lines.add(diagnostic["line"])
        unsupported = [line for text, line in zip(lines, mapping)
                       if text.lstrip().startswith("# Unsupported JavaScript:")]
        uncovered = [line for line in unsupported if line not in diagnostic_lines]
        require(not uncovered or len(diagnostics) == 128,
                f"Unsupported output lacks a corresponding diagnostic: {name}")
        definitions = Counter(mapping[node.lineno - 1] for node in ast.walk(tree)
                              if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)))
        indexed = Counter()
        for function in functions:
            require(isinstance(function, dict) and isinstance(function.get("name"), str) and
                    bool(function["name"]) and integer(function.get("line"), 1, actual_lines) and
                    integer(function.get("endLine"), function["line"], actual_lines),
                    f"Invalid indexed function: {name}")
            indexed[function["line"]] += 1
        require(definitions == indexed, f"Indexed functions differ from generated definitions: {name}")
        results.append({"path": name, "originalBytes": len(original),
                        "originalSha256": digest(original), "pythonSha256": digest(python_bytes),
                        "archiveIntegrity": integrity, "sourceLines": actual_lines,
                        "pythonLines": len(lines), "mappedLines": sum(line != 0 for line in mapping),
                        "indexedFunctions": len(functions), "complete": complete,
                        "diagnostics": diagnostics, "unsupportedRecords": len(unsupported),
                        "diagnosticLimitReached": len(diagnostics) == 128,
                        "unsupportedRecordsPastDiagnosticLimit": len(uncovered)})
        print(f"PASS {name}: exact {len(original)} source bytes, SHA256 {digest(original)}, "
              f"{len(lines)} Python lines, {len(functions)} functions, {len(diagnostics)} diagnostics")
    if selected:
        expected = {"/".join(relative_parts(name)) for name in selected}
        require(names == expected, "Report selection differs from requested --entry selection")
    return {"source": str(source.path), "generated": str(generated), "files": results,
            "scope": "Exact selected-source bytes/SHA256, Python AST syntax, physical source-map "
                     "bounds, indexed-definition correspondence, and diagnostic metadata only. "
                     "No execution or behavioral equivalence was tested; source-map bounds do not "
                     "prove attribution or complete JavaScript syntax coverage."}


def inspect_excerpts(generated: Path, source_path: Path, provenance_path: Path) -> dict:
    """Verify byte-range provenance plus each standalone production report."""
    provenance_path = provenance_path.resolve(strict=True)
    provenance = json_load(read_bounded(provenance_path))
    source = OriginalSource(source_path)
    require(source.header is not None, "Excerpt provenance requires an explicit ASAR source")
    hasher = hashlib.sha256()
    with source.path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            hasher.update(block)
    package_hash = hasher.hexdigest()
    require(package_hash == provenance.get("packageSha256"), "Package provenance hash differs")
    original, _ = source.read(provenance.get("entry"))
    node = source.header
    for part in relative_parts(provenance["entry"]):
        node = node["files"][part]
    entry_offset = source.body_start + int(node["offset"])
    require(entry_offset == provenance.get("entryAsarOffset") and
            len(original) == provenance.get("entryBytes") and
            digest(original) == provenance.get("entrySha256"), "Entry provenance differs")
    excerpts = provenance.get("excerpts")
    require(isinstance(excerpts, list) and bool(excerpts), "No excerpt provenance records")
    results, names = [], set()
    for excerpt in excerpts:
        require(isinstance(excerpt, dict), "Invalid excerpt record")
        name = excerpt.get("name")
        require(relative_parts(name) == (name,) and name not in names, "Invalid/duplicate excerpt name")
        names.add(name)
        path = below(provenance_path.parent, name + ".js")
        require(Path(excerpt["path"]).resolve() == path.resolve(), f"Excerpt path differs: {name}")
        data = read_bounded(path)
        start, end = (excerpt["utf8ByteRange"][key] for key in ("start", "endExclusive"))
        require(integer(start, 0, len(original)) and integer(end, start + 1, len(original)),
                f"Invalid excerpt byte range: {name}")
        absolute_start, absolute_end = (excerpt["asarAbsoluteByteRange"][key]
                                        for key in ("start", "endExclusive"))
        require((absolute_start, absolute_end) == (entry_offset + start, entry_offset + end),
                f"Excerpt ASAR offset differs: {name}")
        with source.path.open("rb") as stream:
            stream.seek(absolute_start)
            raw = stream.read(end - start)
        require(original[start:end] == data == raw and len(data) == excerpt.get("bytes") and
                digest(data) == excerpt.get("sha256") and excerpt.get("rewritten") is False,
                f"Excerpt is not the claimed exact byte slice: {name}")
        for byte_offset, key in ((start, "start"), (end, "endExclusive")):
            utf16_offset = len(original[:byte_offset].decode("utf-8").encode("utf-16-le")) // 2
            require(utf16_offset == excerpt["utf16CodeUnitRange"][key],
                    f"Excerpt UTF-16 offset differs: {name}")
        source_line = physical_lines(original[:start])
        require(source_line == excerpt.get("sourceLine"),
                f"Excerpt bundle source line differs: {name} is on line {source_line}")
        verified = inspect(below(generated.resolve(), name), path, [path.name])
        results.append({"name": name, "exactArchiveSlice": True, "sourceLine": source_line,
                        "utf8ByteRange": [start, end], "asarAbsoluteByteRange": [absolute_start, absolute_end],
                        "utf16OffsetsVerified": True, "files": verified["files"]})
    return {"source": str(source.path), "packageSha256": package_hash,
            "entrySha256": digest(original), "entryAsarOffset": entry_offset, "excerpts": results,
            "scope": "Exact selected function byte slices and archive/UTF-8/UTF-16 offsets verified. "
                     "Python AST, map bounds, indexed definitions and diagnostic metadata checked. "
                     "No app execution or behavioral equivalence tested. Excerpts do not establish "
                     "whole-file coverage or retain surrounding bindings."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generated", type=Path, help="Directory containing production report.json")
    parser.add_argument("--source", type=Path, required=True,
                        help="Explicit original JS file, source directory, or packed ASAR")
    parser.add_argument("--entry", action="append", default=[],
                        help="Expected exact report selection; repeat for multiple entries")
    parser.add_argument("--provenance", type=Path,
                        help="Verify exact excerpt ranges; generated contains one report directory per excerpt")
    parser.add_argument("--output", type=Path, help="Optional verification JSON path")
    args = parser.parse_args()
    try:
        require(not args.provenance or not args.entry, "--entry does not apply to excerpt provenance")
        result = (inspect_excerpts(args.generated, args.source, args.provenance) if args.provenance else
                  inspect(args.generated, args.source, args.entry))
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(result["scope"])
        return 0
    except (OSError, ValueError, TypeError, SyntaxError, KeyError, RecursionError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
