#!/usr/bin/env python3
"""Repository policy and hygiene checker for V-WISE.

Checks:
- Zero Markdown pipe tables or HTML <table> tags in any .md or .html file.
- Zero hardcoded high-entropy secrets or banned TLS verify=False calls.
- Unix LF line endings in all .sh, .cnf, FreeRADIUS, hostapd, and supplicant files.
- Valid YAML and JSON syntax across the repo.
- All 10 required SVG + PNG (>=3200 px wide) diagram pairs exist in docs/assets/.
- Zero forbidden personal identifiers (supervisor, university, emails, real project IDs).
- STATUS: TESTED marker present in operational shell scripts and systemd units (and no STATUS: UNTESTED left).
"""

from __future__ import annotations

import argparse
import json
import math
import pathlib
import re
import struct

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache"}

REQUIRED_DIAGRAMS = (
    "hero",
    "architecture",
    "gcp-nesting",
    "network",
    "firewall-zones",
    "wifi-topology",
    "eap-tls-flow",
    "pki-chain",
    "wids-pipeline",
    "validation",
    "tech-stack",
)

REQUIRED_LOGOS = (
    "google-cloud.svg",
    "proxmox.svg",
    "pfsense.svg",
    "debian.svg",
    "ubuntu.svg",
    "openssl.svg",
    "python.svg",
    "fastapi.svg",
    "grafana.svg",
    "sqlite.svg",
    "freeradius.svg",
    "mininet-wifi.png",
)

SECRET_RE = re.compile(
    r"(?i)(secret|password|passwd|token|api_key|private_key)\s*[:=]\s*[\"']?([A-Za-z0-9+/=_-]{32,})[\"']?"
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ALLOWED_EMAIL_DOMAINS = ("networkradius.com",)
MD_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)+\|?\s*$")
HTML_TABLE_RE = re.compile(r"<\s*table\b", re.IGNORECASE)
FORBIDDEN_TERMS = ("adawi", "world islamic", "wise.edu", "42010")
ALLOW_SECRET_PREFIXES = ("CHANGE_ME_", "replace-with-", "00000000000000000000000000000000", "synthetic-test-")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) / len(s) for ch in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def _png_width(path: pathlib.Path) -> int:
    data = path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return 0
    return int(struct.unpack(">I", data[16:20])[0])


def _iter_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        files.append(path)
    return files


def check_tables(files: list[pathlib.Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        if path.suffix.lower() not in {".md", ".html"}:
            continue
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if MD_TABLE_SEP_RE.match(line):
                errors.append(f"Markdown table detected in {rel}:{lineno}")
            if HTML_TABLE_RE.search(line):
                errors.append(f"HTML <table> detected in {rel}:{lineno}")
    return errors


def check_secrets_and_pii(files: list[pathlib.Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        if path.suffix.lower() in {".png", ".jpg", ".gif", ".ico"}:
            continue
        rel = path.relative_to(ROOT).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        lower = text.lower()
        for term in FORBIDDEN_TERMS:
            if term in lower and rel != "scripts/check_repo.py":
                errors.append(f"Forbidden personal/institutional term '{term}' in {rel}")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if path.suffix == ".py" and "verify=False" in line and rel != "scripts/check_repo.py":
                errors.append(f"Banned TLS verify=False in {rel}:{lineno}")
            for match in SECRET_RE.finditer(line):
                val = match.group(2)
                if any(val.startswith(p) for p in ALLOW_SECRET_PREFIXES) or val.startswith("${"):
                    continue
                if re.fullmatch(r"0{64}|[a-f0-9]{64}", val) and ("hash" in line.lower() or "sha256" in line.lower()):
                    continue
                if _entropy(val) >= 3.3:
                    errors.append(f"Potential hardcoded secret in {rel}:{lineno}")
            for email in EMAIL_RE.findall(line):
                if not any(email.lower().endswith(d) for d in ALLOWED_EMAIL_DOMAINS):
                    errors.append(f"Potential email address '{email}' in {rel}:{lineno}")
    return errors


def check_line_endings_and_status(files: list[pathlib.Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        check_lf = (
            path.suffix in {".sh", ".cnf", ".service", ".tmpl"}
            or rel.startswith("radius/sites/")
            or rel in {"radius/eap", "radius/authorize", "radius/logging"}
        )
        if check_lf and b"\r\n" in path.read_bytes():
            errors.append(f"CRLF line endings found in {rel}")
        if path.suffix in {".sh", ".service"}:
            text = path.read_text(encoding="utf-8")
            if "STATUS: TESTED" not in text:
                errors.append(f"Missing 'STATUS: TESTED' marker in {rel}")
            if "STATUS: UNTESTED" in text:
                errors.append(f"Unexpected 'STATUS: UNTESTED' marker in {rel}")
    return errors


def check_yaml_and_json(files: list[pathlib.Path]) -> list[str]:
    errors: list[str] = []
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        if path.suffix in {".yaml", ".yml"}:
            try:
                yaml.safe_load(path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Invalid YAML in {rel}: {exc}")
        elif path.suffix == ".json":
            try:
                json.loads(path.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Invalid JSON in {rel}: {exc}")
    return errors


def check_diagrams() -> list[str]:
    errors: list[str] = []
    assets = ROOT / "docs" / "assets"
    for name in REQUIRED_DIAGRAMS:
        svg = assets / f"{name}.svg"
        png = assets / f"{name}.png"
        if not svg.exists():
            errors.append(f"Missing diagram SVG: docs/assets/{name}.svg")
        if not png.exists():
            errors.append(f"Missing diagram PNG: docs/assets/{name}.png")
        else:
            w = _png_width(png)
            if w < 3200:
                errors.append(f"Diagram PNG {name}.png width {w} < 3200 px")
    logos = assets / "logos"
    for logo in REQUIRED_LOGOS:
        if not (logos / logo).exists():
            errors.append(f"Missing vendor logo: docs/assets/logos/{logo}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="V-WISE repository policy checker")
    parser.add_argument("--only-tables", action="store_true")
    parser.add_argument("--only-secrets", action="store_true")
    args = parser.parse_args()

    files = _iter_files()
    errors: list[str] = []
    if args.only_tables:
        errors.extend(check_tables(files))
    elif args.only_secrets:
        errors.extend(check_secrets_and_pii(files))
    else:
        errors.extend(check_tables(files))
        errors.extend(check_secrets_and_pii(files))
        errors.extend(check_line_endings_and_status(files))
        errors.extend(check_yaml_and_json(files))
        errors.extend(check_diagrams())

    if errors:
        print("check_repo FAILED:", *errors, sep="\n  ")
        return 1
    print(f"check_repo OK ({len(files)} files checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
