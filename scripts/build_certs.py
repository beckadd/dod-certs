#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "asn1crypto>=1.5",
#   "feedparser>=6.0",
# ]
# ///
"""Watch cyber.mil PKI RSS feeds, extract DoD cert families, and package with nFPM."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

import feedparser
from asn1crypto import cms, pem, x509

ROOT = Path(__file__).resolve().parent.parent
STAGING_DIR = ROOT / "build" / "certs"
NFPM_CONFIG = ROOT / "nfpm.yaml"
FORMATS = ("deb", "apk", "rpm", "archlinux")

VER_TITLE_RE = re.compile(r"Version\s+([0-9]+(?:\.[0-9]+)*)", re.I)
VER_PATH_RE = re.compile(r"(?:^|[_\-/])v([0-9]+(?:[._][0-9]{1,3}(?![0-9]))+)", re.I)


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "dod-cert-packager/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def parse_rss_items(xml_bytes: bytes) -> list[dict[str, str]]:
    parsed = feedparser.parse(xml_bytes)
    items = []
    for entry in parsed.entries:
        title = (entry.get("title") or "").strip()
        link = (entry.get("link") or "").strip()
        if title and link:
            items.append({
                "title": title,
                "link": link,
                "pubDate": (entry.get("published") or "").strip(),
                "description": (entry.get("summary") or "").strip(),
            })
    return items


def resolve_family_source(family_cfg: dict, rss_items: list[dict[str, str]]) -> dict[str, str]:
    pattern = re.compile(family_cfg["title_regex"], re.I)
    for item in rss_items:
        if item["link"].lower().endswith(".zip") and pattern.search(item["title"]):
            m = VER_TITLE_RE.search(item["title"])
            return {
                "url": item["link"],
                "version": m.group(1) if m else "",
                "source": "rss",
                "title": item["title"],
                "description": item["description"],
            }
    return {
        "url": family_cfg["fallback_url"],
        "version": "",
        "source": "fallback",
        "title": family_cfg["description"],
        "description": family_cfg["description"],
    }


def version_from_zip(zf: zipfile.ZipFile, zip_bytes: bytes) -> str:
    for name in zf.namelist():
        m = VER_PATH_RE.search(name)
        if m:
            return m.group(1).replace("_", ".")
    return f"0.0.{hashlib.sha256(zip_bytes).hexdigest()[:8]}"


def extract_certs_from_zip(zf: zipfile.ZipFile, p7b_glob: str | None) -> list[x509.Certificate]:
    names = [n for n in zf.namelist() if not n.endswith("/")]
    certs: list[x509.Certificate] = []

    if p7b_glob:
        matched = [n for n in names if fnmatch.fnmatch(Path(n).name.lower(), p7b_glob.lower())]
        if not matched:
            matched = [n for n in names if n.lower().endswith(".p7b")]
        if not matched:
            raise ValueError(f"No PKCS#7 (.p7b) bundle found matching {p7b_glob}")
        for name in matched:
            raw = zf.read(name)
            der = pem.unarmor(raw)[2] if pem.detect(raw) else raw
            # asn1crypto handles DoD's BER-encoded PKCS#7 and legacy ECDSA params that cryptography rejects.
            ci = cms.ContentInfo.load(der)
            certs.extend(c.chosen for c in ci["content"]["certificates"] if c.name == "certificate")
    else:
        for name in names:
            if not name.lower().endswith((".cer", ".crt", ".pem")):
                continue
            raw = zf.read(name)
            if pem.detect(raw):
                for _, _, der in pem.unarmor(raw, multiple=True):
                    certs.append(x509.Certificate.load(der))
            else:
                certs.append(x509.Certificate.load(raw))

    return certs


def write_unique_certs(family: str, certs: list[x509.Certificate], out_dir: Path) -> int:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    written = 0

    for cert in certs:
        fp = cert.sha256.hex()
        if fp in seen:
            continue
        seen.add(fp)

        cn_val = cert.subject.native.get("common_name") or "cert"
        cn = cn_val[0] if isinstance(cn_val, list) else str(cn_val)
        safe_cn = re.sub(r"[^A-Za-z0-9._-]+", "_", cn).strip("_")[:64] or "cert"
        (out_dir / f"{family}-{safe_cn}-{fp[:8]}.crt").write_bytes(pem.armor("CERTIFICATE", cert.dump()))
        written += 1

    if written == 0:
        raise ValueError(f"No valid certificates extracted for {family}")
    return written


def write_sha256sums(pkg_dir: Path) -> None:
    entries = [
        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}"
        for p in sorted(pkg_dir.iterdir())
        if p.is_file() and p.name != "SHA256SUMS"
    ]
    if entries:
        (pkg_dir / "SHA256SUMS").write_text("\n".join(entries) + "\n", encoding="utf-8")


def build_family(
    family: str,
    family_cfg: dict,
    resolved: dict[str, str],
    out_root: Path,
    formats: list[str],
    skip_package: bool,
) -> dict:
    zip_bytes = fetch_bytes(resolved["url"])
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        version = resolved["version"] or version_from_zip(zf, zip_bytes)
        certs = extract_certs_from_zip(zf, family_cfg.get("p7b_glob"))

    tag = f"{family}-v{version}"
    cert_count = write_unique_certs(family, certs, STAGING_DIR)

    pkg_dir = out_root / tag
    if pkg_dir.exists():
        shutil.rmtree(pkg_dir)
    pkg_dir.mkdir(parents=True)

    env = {
        **os.environ,
        "PKG_NAME": family_cfg["package"],
        "VERSION": version,
        "DESCRIPTION": family_cfg["description"],
    }
    if not skip_package:
        for fmt in formats:
            subprocess.run(
                ["nfpm", "package", "--config", str(NFPM_CONFIG), "--packager", fmt, "--target", str(pkg_dir)],
                cwd=ROOT,
                env=env,
                check=True,
            )

    write_sha256sums(pkg_dir)
    print(f"[built] {tag}: {cert_count} certs ({resolved['source']}) -> {pkg_dir}")
    return {
        "family": family,
        "package": family_cfg["package"],
        "version": version,
        "tag": tag,
        "source_url": resolved["url"],
        "source": resolved["source"],
        "title": resolved["title"],
        "description": resolved["description"],
        "cert_count": cert_count,
        "dir": str(pkg_dir),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build Linux packages for DoD CA cert families.")
    parser.add_argument("--config", type=Path, default=ROOT / "sources.json")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--families", nargs="*", help="Subset of family keys to build")
    parser.add_argument("--formats", nargs="+", default=list(FORMATS), choices=list(FORMATS))
    parser.add_argument("--skip-package", action="store_true", help="Extract certs without running nfpm")
    args = parser.parse_args()

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    rss_items: list[dict[str, str]] = []
    for feed_url in cfg["feeds"]:
        try:
            rss_items.extend(parse_rss_items(fetch_bytes(feed_url)))
        except Exception as exc:
            # shortcut: falls back to configured URLs if an RSS feed is temporarily down; add strict mode if you want CI to fail on RSS outages.
            print(f"[warn] failed to fetch RSS feed {feed_url}: {exc}", file=sys.stderr)

    selected = args.families or list(cfg["families"])
    args.out.mkdir(parents=True, exist_ok=True)

    try:
        built = [
            build_family(family, cfg["families"][family], resolve_family_source(cfg["families"][family], rss_items), args.out, args.formats, args.skip_package)
            for family in selected
        ]
    finally:
        if STAGING_DIR.exists():
            shutil.rmtree(STAGING_DIR)

    (args.out / "manifest.json").write_text(json.dumps(built, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
