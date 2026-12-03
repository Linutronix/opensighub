<!--
SPDX-FileCopyrightText: 2026 Linutronix GmbH

SPDX-License-Identifier: 0BSD
-->

# OpenSigHub

This project is maintained by:

<a href="https://www.linutronix.de">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Linutronix/.github/master/images/lx_logo_w.png">
    <img alt="Linutronix" width="33%" src="https://raw.githubusercontent.com/Linutronix/.github/master/images/lx_logo.png">
  </picture>
</a>

# Overview

OpenSigHub signs boot and operating system artifacts like UEFI Secure Boot,
NXP HAB4 or swupdate files, and manages the related PKI.

Signing operations are performed through PKCS#11 for generic HSM integration.

It supports two modes of operation:
- Artifact mode: Sign artifacts in their native signature format, e.g. UEFI
  binaries with Authenticode.
- Package mode: Sign Debian packages following the
  [Debian packaging convention for Secure Boot signing](https://wiki.debian.org/SecureBoot/Discussion).
  The package includes recipes for signing multiple files using different
  signers at once.

## Quick Start

```
pipx install opensighub
```

Install system dependencies (Debian/Ubuntu)

```
sudo apt install softhsm2 p11-kit pkcs11-provider libengine-pkcs11-openssl \
     sbsigntool devscripts dpkg-dev sbuild
```

Set up a user-local SoftHSM token, a CA and a signing key issued by it

```
opensighub setup softhsm
opensighub setup genkey --key-id acme-ca --ca
opensighub setup genkey --key-id acme-uefi --issuer acme-ca --use-for uefi
```

Sign systemd-boot from the Debian archive with your own key

```
opensighub --output ./signed debsign \
    --archive debian-trixie --suite trixie --version 257.13-1~deb13u1 \
    --architecture amd64 \
    --build \
    systemd-boot-efi-amd64-signed-template
```

## Documentation

- [User Manual](https://github.com/Linutronix/opensighub/blob/main/docs/user-manual.md)
- [Key Management Workflow](https://github.com/Linutronix/opensighub/blob/main/docs/key-management.md)
- [Development](https://github.com/Linutronix/opensighub/blob/main/docs/development.md)
