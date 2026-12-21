#!/usr/bin/env python3
"""Build a signed static multi-distro Linux package repository for GitHub Pages."""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path


def _gpg_base_cmd(passphrase: str) -> list[str]:
    cmd = ["gpg", "--batch", "--yes", "--pinentry-mode", "loopback"]
    if passphrase:
        cmd.extend(["--passphrase", passphrase])
    return cmd


def gpg_detach_sign(path: Path, out_path: Path, passphrase: str, *, armor: bool) -> None:
    cmd = _gpg_base_cmd(passphrase)
    if armor:
        cmd.append("--armor")
    cmd.extend(["--detach-sign", "--output", str(out_path), str(path)])
    subprocess.run(cmd, check=True)


def gpg_clearsign(path: Path, out_path: Path, passphrase: str) -> None:
    cmd = _gpg_base_cmd(passphrase)
    cmd.extend(["--clearsign", "--output", str(out_path), str(path)])
    subprocess.run(cmd, check=True)


def export_public_key(site_dir: Path) -> str:
    """Export ASCII-armored GPG public key to site/gpg.asc and return its fingerprint."""
    key_path = site_dir / "gpg.asc"
    key_bytes = subprocess.check_output(["gpg", "--armor", "--export"])
    if not key_bytes.strip():
        return ""
    key_path.write_bytes(key_bytes)

    colons = subprocess.check_output(
        ["gpg", "--with-colons", "--fingerprint"], text=True
    )
    for line in colons.splitlines():
        if line.startswith("fpr:"):
            return line.split(":")[9]
    return ""


def build_deb_repo(packages: list[Path], repo_dir: Path, passphrase: str, sign: bool) -> None:
    if not packages:
        return
    repo_dir.mkdir(parents=True, exist_ok=True)
    for pkg in packages:
        shutil.copy2(pkg, repo_dir / pkg.name)

    packages_index = subprocess.check_output(
        ["dpkg-scanpackages", "--multiversion", "."], cwd=repo_dir
    )
    (repo_dir / "Packages").write_bytes(packages_index)
    (repo_dir / "Packages.gz").write_bytes(gzip.compress(packages_index))

    release_bytes = subprocess.check_output(
        [
            "apt-ftparchive",
            "-o", "APT::FTPArchive::Release::Origin=dod-certs",
            "-o", "APT::FTPArchive::Release::Label=DoD CA Certificates",
            "-o", "APT::FTPArchive::Release::Suite=stable",
            "-o", "APT::FTPArchive::Release::Codename=stable",
            "-o", "APT::FTPArchive::Release::Architectures=all",
            "release",
            ".",
        ],
        cwd=repo_dir,
    )
    release_path = repo_dir / "Release"
    release_path.write_bytes(release_bytes)

    if sign:
        gpg_detach_sign(release_path, repo_dir / "Release.gpg", passphrase, armor=True)
        gpg_clearsign(release_path, repo_dir / "InRelease", passphrase)


def build_rpm_repo(packages: list[Path], repo_dir: Path, passphrase: str, sign: bool) -> None:
    if not packages:
        return
    repo_dir.mkdir(parents=True, exist_ok=True)
    for pkg in packages:
        shutil.copy2(pkg, repo_dir / pkg.name)

    subprocess.run(["createrepo_c", "--no-database", "."], cwd=repo_dir, check=True)
    repomd = repo_dir / "repodata" / "repomd.xml"
    if sign and repomd.exists():
        gpg_detach_sign(repomd, repo_dir / "repodata" / "repomd.xml.asc", passphrase, armor=True)


def _parse_pkginfo(pkg_path: Path) -> dict[str, list[str]]:
    raw = subprocess.check_output(
        ["tar", "--zstd", "-xOf", str(pkg_path), ".PKGINFO"], text=True
    )
    fields: dict[str, list[str]] = {}
    for line in raw.splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        fields.setdefault(key, []).append(value)
    return fields


def build_arch_repo(packages: list[Path], repo_dir: Path, passphrase: str, sign: bool) -> None:
    if not packages:
        return
    repo_dir.mkdir(parents=True, exist_ok=True)

    db_tar_path = repo_dir / "dod-certs.db.tar.gz"
    with tarfile.open(db_tar_path, "w:gz") as db_tar:
        for pkg in sorted(packages):
            dest = repo_dir / pkg.name
            shutil.copy2(pkg, dest)

            sig_b64 = ""
            if sign:
                sig_path = repo_dir / f"{pkg.name}.sig"
                gpg_detach_sign(dest, sig_path, passphrase, armor=False)
                sig_b64 = base64.b64encode(sig_path.read_bytes()).decode("ascii")

            info = _parse_pkginfo(dest)
            raw_bytes = dest.read_bytes()
            pkgname = info["pkgname"][0]
            pkgver = info["pkgver"][0]
            desc_sections = [
                f"%FILENAME%\n{dest.name}",
                f"%NAME%\n{pkgname}",
                f"%BASE%\n{info.get('pkgbase', [pkgname])[0]}",
                f"%VERSION%\n{pkgver}",
                f"%DESC%\n{info.get('pkgdesc', [''])[0]}",
                f"%CSIZE%\n{len(raw_bytes)}",
                f"%ISIZE%\n{info.get('size', ['0'])[0]}",
                f"%SHA256SUM%\n{hashlib.sha256(raw_bytes).hexdigest()}",
                f"%ARCH%\n{info.get('arch', ['any'])[0]}",
            ]
            if sig_b64:
                desc_sections.append(f"%PGPSIG%\n{sig_b64}")
            if "depend" in info:
                desc_sections.append("%DEPENDS%\n" + "\n".join(info["depend"]))

            desc_bytes = ("\n\n".join(desc_sections) + "\n").encode("utf-8")
            tar_info = tarfile.TarInfo(name=f"{pkgname}-{pkgver}/desc")
            tar_info.size = len(desc_bytes)
            db_tar.addfile(tar_info, io.BytesIO(desc_bytes))

    # Pacman requests dod-certs.db (symlink or copy of dod-certs.db.tar.gz).
    shutil.copy2(db_tar_path, repo_dir / "dod-certs.db")
    if sign:
        gpg_detach_sign(db_tar_path, repo_dir / "dod-certs.db.tar.gz.sig", passphrase, armor=False)
        shutil.copy2(repo_dir / "dod-certs.db.tar.gz.sig", repo_dir / "dod-certs.db.sig")


def build_ipk_repo(packages: list[Path], repo_dir: Path, passphrase: str, sign: bool) -> None:
    if not packages:
        return
    repo_dir.mkdir(parents=True, exist_ok=True)
    stanzas: list[str] = []

    for pkg in sorted(packages):
        dest = repo_dir / pkg.name
        shutil.copy2(pkg, dest)
        raw_bytes = dest.read_bytes()

        outer = subprocess.check_output(["tar", "-tzf", str(dest)], text=True)
        control_tar_member = next(
            m for m in outer.splitlines() if m.lstrip("./").startswith("control.tar")
        )
        control_tar_bytes = subprocess.check_output(
            ["tar", "-xOzf", str(dest), control_tar_member]
        )
        with tarfile.open(fileobj=io.BytesIO(control_tar_bytes), mode="r:*") as tf:
            control_member = next(
                m for m in tf.getmembers() if m.name.lstrip("./") == "control"
            )
            control_text = tf.extractfile(control_member).read().decode("utf-8").strip()

        stanzas.append(
            "\n".join(
                [
                    control_text,
                    f"Filename: {dest.name}",
                    f"Size: {len(raw_bytes)}",
                    f"SHA256sum: {hashlib.sha256(raw_bytes).hexdigest()}",
                ]
            )
        )

    index_bytes = ("\n\n".join(stanzas) + "\n").encode("utf-8")
    index_path = repo_dir / "Packages"
    index_path.write_bytes(index_bytes)
    (repo_dir / "Packages.gz").write_bytes(gzip.compress(index_bytes))
    if sign:
        gpg_detach_sign(index_path, repo_dir / "Packages.sig", passphrase, armor=True)


def build_apk_repo(packages: list[Path], repo_dir: Path) -> None:
    if not packages:
        return
    arch_dir = repo_dir / "noarch"
    arch_dir.mkdir(parents=True, exist_ok=True)
    for pkg in sorted(packages):
        shutil.copy2(pkg, arch_dir / pkg.name)


def write_index_html(site_dir: Path, base_url: str, fingerprint: str) -> None:
    url = base_url.rstrip("/")
    fpr_note = f"<code>{fingerprint}</code>" if fingerprint else "<em>unsigned preview build</em>"
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>DoD CA Certificates Package Repository</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 820px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }}
    pre {{ background: #f4f4f6; padding: 0.9rem; border-radius: 6px; overflow-x: auto; }}
    code {{ font-family: ui-monospace, monospace; }}
  </style>
</head>
<body>
  <h1>DoD CA Certificates Package Repository</h1>
  <p>Automated Linux packages for DoD PKI CA bundles (<code>dod-certs-dod</code>, <code>dod-certs-eca</code>, <code>dod-certs-wcf</code>, <code>dod-certs-jitc</code>).</p>
  <p><strong>GPG Key:</strong> <a href="gpg.asc">{url}/gpg.asc</a><br>
     <strong>Fingerprint:</strong> {fpr_note}</p>

  <h2>Debian / Ubuntu (APT)</h2>
  <pre>curl -fsSL {url}/gpg.asc | sudo gpg --dearmor -o /usr/share/keyrings/dod-certs.gpg
echo "deb [signed-by=/usr/share/keyrings/dod-certs.gpg] {url}/deb ./" | sudo tee /etc/apt/sources.list.d/dod-certs.list
sudo apt-get update && sudo apt-get install dod-certs-dod</pre>

  <h2>RHEL / Fedora / Rocky / Alma (DNF)</h2>
  <pre>sudo tee /etc/yum.repos.d/dod-certs.repo &lt;&lt;'EOF'
[dod-certs]
name=DoD CA Certificates
baseurl={url}/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey={url}/gpg.asc
EOF
sudo dnf install dod-certs-dod</pre>

  <h2>SLES / openSUSE (Zypper)</h2>
  <pre>sudo rpm --import {url}/gpg.asc
sudo zypper addrepo --refresh --gpgcheck {url}/rpm/ dod-certs
sudo zypper install dod-certs-dod</pre>

  <h2>Arch Linux (Pacman)</h2>
  <pre># Add to /etc/pacman.conf:
[dod-certs]
SigLevel = Required DatabaseOptional
Server = {url}/archlinux/

# Import and locally sign the key, then install:
curl -fsSL {url}/gpg.asc | sudo pacman-key --add -
sudo pacman -Sy dod-certs-dod</pre>

  <h2>OpenWrt (opkg)</h2>
  <pre>echo "src/gz dod_certs {url}/ipk" &gt;&gt; /etc/opkg/customfeeds.conf
opkg update && opkg install dod-certs-dod</pre>

  <h2>Alpine Linux (APK)</h2>
  <pre># Direct install from {url}/apk/noarch/
apk add --allow-untrusted {url}/apk/noarch/&lt;package&gt;.apk</pre>
</body>
</html>
"""
    (site_dir / "index.html").write_text(html, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build signed static Linux package repos.")
    parser.add_argument("--packages-dir", type=Path, required=True, help="Directory containing built packages (recursive)")
    parser.add_argument("--site-dir", type=Path, default=Path("site"), help="Output directory for GitHub Pages")
    parser.add_argument("--base-url", required=True, help="Public base URL of the GitHub Pages site")
    args = parser.parse_args()

    if args.site_dir.exists():
        shutil.rmtree(args.site_dir)
    args.site_dir.mkdir(parents=True)

    passphrase = os.environ.get("GPG_PASSPHRASE", "")
    fingerprint = export_public_key(args.site_dir)
    sign = bool(fingerprint)

    all_files = [p for p in args.packages_dir.rglob("*") if p.is_file()]
    build_deb_repo([p for p in all_files if p.name.endswith(".deb")], args.site_dir / "deb", passphrase, sign)
    build_rpm_repo([p for p in all_files if p.name.endswith(".rpm")], args.site_dir / "rpm", passphrase, sign)
    build_arch_repo([p for p in all_files if p.name.endswith(".pkg.tar.zst")], args.site_dir / "archlinux", passphrase, sign)
    build_ipk_repo([p for p in all_files if p.name.endswith(".ipk")], args.site_dir / "ipk", passphrase, sign)
    build_apk_repo([p for p in all_files if p.name.endswith(".apk")], args.site_dir / "apk")

    write_index_html(args.site_dir, args.base_url, fingerprint)
    print(f"[repo] built site at {args.site_dir} (signed={sign}, fingerprint={fingerprint or 'none'})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
