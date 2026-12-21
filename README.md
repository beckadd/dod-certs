# DoD Cert Package

This small set of packages distributes DoD cert families using your system's package manager.

It pulls cert archives from the upstream `https://crl.gds.disa.mil/pke/` site. This site is super simple, so cool tricks like ETags or RSS-based update schemas aren't really available here. Instead, I just have a cronjob that updates certs as changes are detected in the downloaded certs. This runs every 6 hours in Github Actions.

## Security

This project enforces commit signing for all git commits using approved DoD PKI chains that you can verify against the distributed CA roots.

In addition and where supported packages are hashed and signed by a public GPG key. This signature is provided in all releases for those looking to verify the integrity of the certificate package.
