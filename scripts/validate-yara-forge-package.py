#!/usr/bin/env python3
"""Fetch, stream-verify and compile the latest YARA Forge Full package with YARA 4.5.0."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

if len(sys.argv) != 2:
    raise SystemExit("usage: validate-yara-forge-package.py /path/to/yarac")
yarac = pathlib.Path(sys.argv[1]).resolve()
if not yarac.is_file():
    raise SystemExit(f"yarac not found: {yarac}")

headers = {"User-Agent": "IKAR-YARA-Forge-CI", "Accept": "application/vnd.github+json"}
github_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
if github_token:
    headers["Authorization"] = f"Bearer {github_token}"
request = urllib.request.Request(
    "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", headers=headers
)
with urllib.request.urlopen(request, timeout=30) as response:
    release = json.load(response)

tag = release.get("tag_name", "")
if not tag.isdigit() or len(tag) != 8:
    raise SystemExit(f"Invalid YARA Forge release tag: {tag!r}")
asset = next(
    (item for item in release.get("assets", [])
     if item.get("name") == "yara-forge-rules-full.zip"),
    None,
)
if not asset:
    raise SystemExit("YARA Forge Full ZIP asset is missing")
expected_digest = (asset.get("digest") or "").removeprefix("sha256:").lower()
expected_size = int(asset.get("size") or 0)
if len(expected_digest) != 64 or expected_size <= 0:
    raise SystemExit("YARA Forge asset has no valid SHA-256 digest or size")

with tempfile.TemporaryDirectory(prefix="ikar-yara-forge-") as temporary:
    root = pathlib.Path(temporary).resolve()
    archive_path = root / "yara-forge-rules-full.zip"
    download = urllib.request.Request(asset["browser_download_url"], headers=headers)
    digest = hashlib.sha256()
    downloaded = 0
    with urllib.request.urlopen(download, timeout=90) as response, archive_path.open("wb") as output:
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) != expected_size:
            raise SystemExit("YARA Forge HTTP Content-Length differs from release metadata")
        while True:
            chunk = response.read(64 * 1024)
            if not chunk:
                break
            downloaded += len(chunk)
            if downloaded > expected_size:
                raise SystemExit("YARA Forge download exceeds release metadata size")
            digest.update(chunk)
            output.write(chunk)
    if downloaded != expected_size:
        raise SystemExit("YARA Forge archive size mismatch")
    actual_digest = digest.hexdigest()
    if actual_digest != expected_digest:
        raise SystemExit("YARA Forge archive SHA-256 mismatch")

    rules_root = root / "rules"
    rules_root.mkdir()
    rule_files = []
    with zipfile.ZipFile(archive_path) as package:
        for entry in package.infolist():
            name = entry.filename.replace(chr(92), "/")
            path = pathlib.PurePosixPath(name)
            if path.is_absolute() or any(part in ("", "..") for part in path.parts):
                raise SystemExit(f"Unsafe path in YARA Forge archive: {name!r}")
            if entry.is_dir():
                continue
            suffix = path.suffix.lower()
            is_license_file = path.name.upper() in {"LICENSE", "COPYING", "NOTICE", "AUTHORS"}
            if suffix not in {
                ".yar", ".yara", ".inc", ".txt", ".md", ".json",
                ".yml", ".yaml", ".license", ".licence", ".toml"
            } and not is_license_file:
                continue
            target = rules_root.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with package.open(entry) as source, target.open("wb") as output:
                while True:
                    chunk = source.read(64 * 1024)
                    if not chunk:
                        break
                    # Preserve a disk reserve for the runner; do not cap rule count or database size.
                    if shutil.disk_usage(rules_root).free < 128 * 1024 * 1024:
                        raise SystemExit("Insufficient free disk space while extracting YARA Forge")
                    output.write(chunk)
            if suffix in (".yar", ".yara"):
                rule_files.append(target)

    if not rule_files:
        raise SystemExit("YARA Forge Full package contains no .yar/.yara rules")
    compiled = root / "yara-forge-full.yarc"
    command = [str(yarac)] + [str(path) for path in sorted(rule_files)] + [str(compiled)]
    subprocess.run(command, check=True)
    if not compiled.is_file() or compiled.stat().st_size == 0:
        raise SystemExit("YARA compiler produced no compiled rules")
    print(
        f"YARA Forge {tag}: {len(rule_files)} rule files compiled successfully "
        f"with YARA 4.5.0; archive SHA-256 {actual_digest}"
    )
