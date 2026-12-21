#!/bin/sh
set -e

if command -v update-ca-trust >/dev/null 2>&1; then
  update-ca-trust extract
elif command -v update-ca-certificates >/dev/null 2>&1; then
  # Debian/Alpine support --fresh to prune removed symlinks; openSUSE/SLES does not.
  update-ca-certificates --fresh 2>/dev/null || update-ca-certificates
elif command -v c_rehash >/dev/null 2>&1; then
  c_rehash /etc/ssl/certs
fi
