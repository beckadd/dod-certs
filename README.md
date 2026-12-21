# DoD Cert Package

This small set of packages distributes DoD cert families using your system's package manager.

It pulls cert archives from the upstream `https://crl.gds.disa.mil/pke/` site. This site is super simple, so cool tricks like ETags or RSS-based update schemas aren't really available here. Instead, I just have a cronjob that updates certs as changes are detected in the downloaded certs. This runs every 6 hours in Github Actions.

## Packages

| Package | Description |
|---|---|
| `dod-certs-dod` | DoD Public Key Infrastructure (PKI) CA certificates |
| `dod-certs-eca` | DoD External Certificate Authority (ECA) CA certificates |
| `dod-certs-wcf` | DoD Web Content Filtering (WCF) CA certificates |
| `dod-certs-jitc` | DoD Joint Interoperability Test Command (JITC) CA certificates |

## Installation

### Debian / Ubuntu (APT)

```bash
curl -fsSL https://beckadd.github.io/dod-certs/gpg.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/dod-certs.gpg

echo "deb [signed-by=/usr/share/keyrings/dod-certs.gpg] https://beckadd.github.io/dod-certs/deb ./" \
  | sudo tee /etc/apt/sources.list.d/dod-certs.list

sudo apt-get update && sudo apt-get install dod-certs-dod
```

### RHEL / Fedora / Rocky / Alma (DNF)

```bash
sudo tee /etc/yum.repos.d/dod-certs.repo <<'EOF'
[dod-certs]
name=DoD CA Certificates
baseurl=https://beckadd.github.io/dod-certs/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://beckadd.github.io/dod-certs/gpg.asc
EOF

sudo dnf install dod-certs-dod
```

### SLES / openSUSE (Zypper)

```bash
sudo rpm --import https://beckadd.github.io/dod-certs/gpg.asc
sudo zypper addrepo --refresh --gpgcheck https://beckadd.github.io/dod-certs/rpm/ dod-certs
sudo zypper install dod-certs-dod
```

### Arch Linux / Alpine / OpenWrt

Download the `.pkg.tar.zst`, `.apk`, or `.ipk` package and matching `SHA256SUMS` / `SHA256SUMS.asc` directly from [GitHub Releases](https://github.com/beckadd/dod-certs/releases).

## Security

This project enforces commit signing for all git commits using approved DoD PKI chains that you can verify against the distributed CA roots.

In addition and where supported packages are hashed and signed by a public GPG key. This signature is provided in all releases for those looking to verify the integrity of the certificate package.

- **Public GPG Key:** `https://beckadd.github.io/dod-certs/gpg.asc`
- **Fingerprint:** `41CF CA1F 468C B29B 2B81 39C7 B540 A619 FAC2 A6B4`
