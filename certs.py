#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "aiohttp",
#   "asn1crypto",
# ]
# ///

"""Script to handle CI packaging of DOD certs.

This small set of functions checks the DoD's public cyber.mil RSS feeds for updates
to PKI and extracts them into a set of discrete .pem/.crt certificates (as opposed
to the less ergonomic p7b/zip archive that the site serves by default).
"""

import asyncio
import hashlib
import io
import json
import re
import ssl
import tomllib
from pathlib import Path
from typing import TypedDict, cast
from zipfile import ZipFile

import aiohttp
from asn1crypto import cms, pem, x509


class BundleConfig(TypedDict):
    name: str
    description: str
    url: str


class CertsConfig(TypedDict):
    destination: str
    bundles: dict[str, BundleConfig]


class Settings(TypedDict):
    certs: CertsConfig


def read_settings(config_path: Path = Path("config.toml")) -> Settings:
    with config_path.open("rb") as config_file:
        return cast(Settings, tomllib.load(config_file))


async def download_archive(
    session: aiohttp.ClientSession,
    bundle_url: str,
) -> io.BytesIO:
    """Download a zip archive into an in-memory buffer."""
    async with session.get(bundle_url) as response:
        response.raise_for_status()
        return io.BytesIO(await response.read())


def validate_archive(archive: ZipFile) -> None:
    """Verify every file in the archive matches its SHA-256 in the .sha256 manifest."""
    manifest_member = next(
        member for member in archive.namelist() if member.endswith(".sha256")
    )

    content_info = cms.ContentInfo.load(archive.read(manifest_member))
    signed_data = content_info["content"]
    manifest_bytes = signed_data["encap_content_info"]["content"].native

    if not isinstance(manifest_bytes, bytes):
        raise TypeError(f"Expected raw bytes in CMS manifest {manifest_member}")

    members_by_filename = {Path(member).name: member for member in archive.namelist()}

    for line in manifest_bytes.decode("utf-8").splitlines():
        stripped_line = line.strip()

        if not stripped_line:
            continue

        expected_digest, filename = stripped_line.split(maxsplit=1)
        member_path = members_by_filename[filename]
        actual_digest = hashlib.sha256(archive.read(member_path)).hexdigest()

        if actual_digest != expected_digest:
            raise ValueError(
                f"Checksum mismatch for {filename}: expected {expected_digest}, got {actual_digest}"
            )


def extract_certs(archive: ZipFile, family_name: str) -> tuple[x509.Certificate, ...]:
    """Extract all X.509 certificates from the family's combined *_der.p7b bundle."""
    bundle_suffix = f"_{family_name}_der.p7b"
    bundle_member = next(
        member for member in archive.namelist() if member.endswith(bundle_suffix)
    )
    content_info = cms.ContentInfo.load(archive.read(bundle_member))
    signed_data = content_info["content"]
    return tuple(
        cert_choice.chosen
        for cert_choice in signed_data["certificates"]
        if cert_choice.name == "certificate"
    )


def write_certs(
    certs: tuple[x509.Certificate, ...],
    output_dir: Path,
    family_name: str,
) -> list[Path]:
    """Write unique PEM-encoded certificates to output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    written_paths: list[Path] = []
    seen_fingerprints: set[str] = set()

    for cert in certs:
        fingerprint = cert.sha256.hex()
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)

        common_name = cert.subject.native.get("common_name") or "cert"
        if isinstance(common_name, list):
            common_name = common_name[0]
        safe_name = (
            re.sub(r"[^A-Za-z0-9._-]+", "_", str(common_name)).strip("_")[:64] or "cert"
        )

        cert_path = output_dir / f"{family_name}-{safe_name}-{fingerprint[:8]}.crt"
        cert_path.write_bytes(pem.armor("CERTIFICATE", cert.dump()))
        written_paths.append(cert_path)

    return written_paths


class BundleManifestEntry(TypedDict):
    family: str
    package: str
    version: str
    description: str
    certs_dir: str
    cert_count: int
    source_url: str


VERSION_RE = re.compile(r"_v(\d+(?:_\d+)+)_", re.IGNORECASE)


def extract_version(archive: ZipFile) -> str:
    """Extract the dotted bundle version (e.g. '5.14') from archive member paths."""
    for member in archive.namelist():
        match = VERSION_RE.search(member)
        if match:
            return match.group(1).replace("_", ".")
    raise ValueError("Could not determine bundle version from archive paths")


async def process_bundle(
    session: aiohttp.ClientSession,
    family_name: str,
    bundle: BundleConfig,
    destination: Path,
) -> BundleManifestEntry:
    """Download, validate, extract, and write certificates for one bundle family."""
    archive_buffer = await download_archive(session, bundle["url"])
    with ZipFile(archive_buffer) as archive:
        validate_archive(archive)
        version = extract_version(archive)
        certs = extract_certs(archive, family_name)

    output_dir = destination / family_name
    written_paths = write_certs(certs, output_dir, family_name)
    return {
        "family": family_name,
        "package": f"dod-certs-{family_name}",
        "version": version,
        "description": bundle["description"],
        "certs_dir": str(output_dir),
        "cert_count": len(written_paths),
        "source_url": bundle["url"],
    }


async def main() -> None:
    settings = read_settings()
    destination = Path(settings["certs"]["destination"])

    ssl_context = ssl.create_default_context()
    roots_file = Path("dod-roots.pem")
    if roots_file.exists():
        ssl_context.load_verify_locations(cafile=str(roots_file))

    async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=ssl_context)) as session:
        manifest = await asyncio.gather(
            *(
                process_bundle(session, family_name, bundle, destination)
                for family_name, bundle in settings["certs"]["bundles"].items()
            )
        )

    destination.mkdir(parents=True, exist_ok=True)
    (destination / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )
    for entry in manifest:
        print(
            f"[{entry['family']}] v{entry['version']}: "
            f"{entry['cert_count']} certs -> {entry['certs_dir']}"
        )
    


if __name__ == "__main__":
    asyncio.run(main())
