#!/usr/bin/env python3
"""Fetch, verify and compile the latest YARA Forge Full package with YARA 4.5.0.

The limits intentionally mirror the Android updater: 64 MiB compressed,
512 MiB expanded and 100,000 ZIP entries. There is no rule-count or
per-rule-file-size cap. Extraction is streamed to avoid large CI allocations.
"""
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
MAX_ENTRIES = 100_000
CHUNK_BYTES = 64 * 1024
ACCEPTED_SUFFIXES = {
    ".yar", ".yara", ".inc", ".txt", ".md", ".json",
    ".yml", ".yaml", ".license", ".licence", ".toml"
}
LICENSE_NAMES = {"LICENSE", "COPYING", "NOTICE", "AUTHORS"}


def fail(message):
    raise SystemExit(message)


if len(sys.argv) not in (2, 3):
    fail("usage: validate-yara-forge-package.py /path/to/yarac [/path/to/yara]")
yarac = pathlib.Path(sys.argv[1]).resolve()
if not yarac.is_file():
    fail(f"yarac not found: {yarac}")
yara = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) == 3 else None
if yara is not None and not yara.is_file():
    fail(f"yara runtime not found: {yara}")

headers = {"User-Agent": "IKAR-YARA-Forge-CI", "Accept": "application/vnd.github+json"}
github_token = os.environ.get("GITHUB_TOKEN", "").strip()
if github_token:
    headers["Authorization"] = f"Bearer {github_token}"
request = urllib.request.Request(
    "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest", headers=headers
)
with urllib.request.urlopen(request, timeout=30) as response:
    release = json.load(response)

tag = release.get("tag_name", "")
if not tag.isdigit() or len(tag) != 8:
    fail(f"Invalid YARA Forge release tag: {tag!r}")
asset = next(
    (item for item in release.get("assets", [])
     if item.get("name") == "yara-forge-rules-full.zip"),
    None,
)
if not asset:
    fail("YARA Forge Full ZIP asset is missing")
expected_digest = (asset.get("digest") or "").removeprefix("sha256:").lower()
expected_size = int(asset.get("size") or 0)
if len(expected_digest) != 64 or expected_size <= 0 or expected_size > MAX_ARCHIVE_BYTES:
    fail("YARA Forge archive metadata is outside the Android updater's accepted bounds")

with tempfile.TemporaryDirectory(prefix="ikar-yara-forge-") as temporary:
    root = pathlib.Path(temporary).resolve()
    archive_path = root / "yara-forge-full.zip"
    download = urllib.request.Request(asset["browser_download_url"], headers={
        "User-Agent": "IKAR-YARA-Forge-CI",
        "Accept": "application/octet-stream",
    })
    digest = hashlib.sha256()
    downloaded = 0
    with urllib.request.urlopen(download, timeout=90) as response, archive_path.open("wb") as output:
        while True:
            chunk = response.read(CHUNK_BYTES)
            if not chunk:
                break
            downloaded += len(chunk)
            if downloaded > MAX_ARCHIVE_BYTES:
                fail("YARA Forge archive exceeds 64 MiB")
            digest.update(chunk)
            output.write(chunk)
    actual_digest = digest.hexdigest()
    if downloaded != expected_size:
        fail(f"YARA Forge archive size mismatch: got {downloaded}, expected {expected_size}")
    if actual_digest != expected_digest:
        fail("YARA Forge archive SHA-256 mismatch")

    rules_root = root / "rules"
    rules_root.mkdir()
    rule_files = []
    expanded = 0
    with zipfile.ZipFile(archive_path) as package:
        entries = package.infolist()
        if len(entries) > MAX_ENTRIES:
            fail("YARA Forge archive contains more than 100,000 ZIP entries")
        for entry in entries:
            raw_name = entry.filename.replace("\\", "/")
            trimmed = raw_name.rstrip("/")
            parts = trimmed.split("/") if trimmed else []
            path = pathlib.PurePosixPath(raw_name)
            if path.is_absolute() or not parts or any(part in ("", ".", "..") for part in parts):
                fail(f"Unsafe path in YARA Forge archive: {raw_name!r}")
            unix_mode = (entry.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                fail(f"Symbolic link rejected in YARA Forge archive: {raw_name!r}")
            if entry.is_dir():
                continue
            suffix = path.suffix.lower()
            is_license_file = path.name.upper() in LICENSE_NAMES
            accepted = suffix in ACCEPTED_SUFFIXES or is_license_file
            target = rules_root.joinpath(*path.parts)
            if accepted:
                target.parent.mkdir(parents=True, exist_ok=True)
                stream = target.open("wb")
            else:
                stream = None
            actual_entry_size = 0
            try:
                with package.open(entry, "r") as source:
                    while True:
                        chunk = source.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        actual_entry_size += len(chunk)
                        expanded += len(chunk)
                        if expanded > MAX_EXPANDED_BYTES:
                            fail("YARA Forge expanded archive exceeds 512 MiB")
                        if stream is not None:
                            stream.write(chunk)
            finally:
                if stream is not None:
                    stream.close()
            if actual_entry_size != entry.file_size:
                fail(f"YARA Forge entry size mismatch: {raw_name!r}")
            if accepted and suffix in (".yar", ".yara"):
                rule_files.append(target)

    if not rule_files:
        fail("YARA Forge Full package contains no .yar/.yara rules")
    compiled = root / "yara-forge-full.yarc"
    command = [str(yarac)] + [str(path) for path in sorted(rule_files)] + [str(compiled)]
    subprocess.run(command, check=True)
    if not compiled.is_file() or compiled.stat().st_size == 0:
        fail("YARA compiler produced no compiled rules")

    # Exercise the YARA runtime with the harmless EICAR test string and a clean file.
    # This validates matching and the no-match path, not malware-removal behavior.
    if yara is not None:
        eicar_rule = root / "eicar-test.yar"
        eicar_sample = root / "eicar.com.txt"
        clean_sample = root / "clean-test.txt"
        eicar_rule.write_text(r'''rule IKAR_EICAR_Test {
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
''', encoding="utf-8")
        eicar_sample.write_text(
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            encoding="ascii",
        )
        clean_sample.write_text("IKAR clean fixture: ordinary text only.\\n", encoding="ascii")
        detected = subprocess.run(
            [str(yara), str(eicar_rule), str(eicar_sample)],
            check=True, capture_output=True, text=True,
        ).stdout
        if "IKAR_EICAR_Test" not in detected:
            fail("YARA runtime did not detect the harmless EICAR test fixture")

        # Also require the actual downloaded YARA Forge Full catalogue to detect
        # the same harmless fixture; a passing synthetic rule alone is insufficient.
        forge_detected = subprocess.run(
            [str(yara), "-C", str(compiled), str(eicar_sample)],
            check=True, capture_output=True, text=True,
        ).stdout
        if not forge_detected.strip():
            fail("YARA Forge Full did not detect the harmless EICAR test fixture")
        print("YARA Forge Full EICAR detections: " + ", ".join(forge_detected.split()))

        clean = subprocess.run(
            [str(yara), str(eicar_rule), str(clean_sample)],
            check=True, capture_output=True, text=True,
        ).stdout
        if clean.strip():
            fail("YARA runtime falsely matched the clean fixture")
        print("YARA runtime EICAR positive test and clean negative test passed")

    print(
        f"YARA Forge {tag}: {len(rule_files)} rule files compiled successfully "
        f"with YARA 4.5.0; archive={downloaded} bytes; expanded={expanded} bytes; "
        f"SHA-256={actual_digest}"
    )
