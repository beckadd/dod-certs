#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "asn1crypto>=1.5",
#   "feedparser>=6.0",
# ]
# ///
"""Minimal tests for build_certs.py."""

import json
import subprocess

import build_certs as bc

SAMPLE_RSS = b"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
  <item>
    <title>DoD PKI - PKCS#7 CA Certificate Bundle - Version 5.14</title>
    <link>https://crl.gds.disa.mil/pke/config/certificates_pkcs7_dod.zip</link>
  </item>
  <item>
    <title>DoD-Approved External PKIs Master Document - Version 12.0</title>
    <link>https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/pdf/master.pdf</link>
  </item>
  <item>
    <title>DoD-Approved External PKIs Trust Chains - Version 12.0</title>
    <link>https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/ext.zip</link>
  </item>
  <item>
    <title>DoD-Approved External PKIs Trust Chains - Version 11.5</title>
    <link>https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/ext_old.zip</link>
  </item>
</channel></rss>
"""


def test_rss_resolution() -> None:
    cfg = json.loads((bc.ROOT / "sources.json").read_text())
    items = bc.parse_rss_items(SAMPLE_RSS)

    dod = bc.resolve_family_source(cfg["families"]["dod-pki"], items)
    assert dod["source"] == "rss" and dod["version"] == "5.14"

    ext = bc.resolve_family_source(cfg["families"]["dod-external"], items)
    assert ext["source"] == "rss" and ext["version"] == "12.0" and ext["url"].endswith("ext.zip")

    eca = bc.resolve_family_source(cfg["families"]["dod-eca"], items)
    assert eca["source"] == "fallback" and eca["url"] == cfg["families"]["dod-eca"]["fallback_url"]


def test_static_nfpm_and_hooks() -> None:
    nfpm_text = bc.NFPM_CONFIG.read_text()
    for token in ("deb:", "apk:", "rpm:", "archlinux:", "postinstall.sh", "postremove.sh"):
        assert token in nfpm_text, f"missing {token} in nfpm.yaml"
    for script in ("postinstall.sh", "postremove.sh"):
        subprocess.run(["sh", "-n", str(bc.ROOT / "scripts" / "hooks" / script)], check=True)


if __name__ == "__main__":
    test_rss_resolution()
    test_static_nfpm_and_hooks()
    print("All tests passed.")
