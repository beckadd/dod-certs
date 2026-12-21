# DoD Cert Package

This small set of packages distributes DoD cert families using your system's package manager.

This project's (and associated Bot) watch the public [cyber.mil](https://cyber.mil) PKI RSS feeds (see the configuration file in source) to package the certs as soon as they are published on the RSS feed.

The project uses nFPM to package the certs to various systems. A complete compatibility list is provided below.

## Security

This project enforces commit signing for all git commits using approved DoD PKI chains that you can verify against the distributed CA roots.

In addition and where supported packages are hashed and signed by a public GPG key. This signature is provided in all releases for those looking to verify the integrity of the certificate package.
