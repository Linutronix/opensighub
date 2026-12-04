<!--
SPDX-FileCopyrightText: 2026 Linutronix GmbH

SPDX-License-Identifier: 0BSD
-->

# User Manual

See the [Quick Start](../README.md#quick-start) for a self-contained
walkthrough against a local SoftHSM test key. This document covers the
subcommands, `config.yaml` in full, and what to install for real use.

## Subcommands

Every subcommand shares `-c/--config` (default:
`$XDG_CONFIG_HOME/opensighub/config.yaml`, usually
`~/.config/opensighub/config.yaml`), `-p/--parallel`, and `-o/--output`
(default: current directory). Run `opensighub <command> --help` for the full option
list and examples of each; only a summary is given here.

- `opensighub debsign TEMPLATE...` runs the Debian workflow described below.
  It downloads one or more `*-signed-template` packages and their
  dependencies, signs the files they list and writes a signed source package
  tree per template.
- `opensighub efibinarysign BINARY...` signs (U)EFI PE/COFF binaries with
  sbsign. The signature is embedded by default, so the binary can be booted
  or verified directly. `--detached` writes a separate `.sig` file instead.
- `opensighub uefivarsign NAME:BLOB...` signs a data blob as a UEFI
  authenticated variable with sbvarsign, for example to update `db`, `dbx`,
  `KEK` or `PK`.
- `opensighub swusign FILE` signs or re-signs a swupdate `.swu` file.
- `opensighub setup softhsm` sets up a local SoftHSM token for the quick
  start. It is not meant for production keys.
- `opensighub setup genkey`, `setup csr`, `setup importcert` and
  `setup delkey` generate a production signing key, request and install its
  certificate, and retire it. The [Key Management Workflow](key-management.md)
  walks through all steps. With `--ca`, genkey creates a CA key, and with
  `--issuer` such a key issues the certificate of the new key.
- `opensighub setup assign KEY_ID SIGNER...` assigns a configured key to
  signers, and `setup unassign SIGNER...` removes it again.
- `opensighub setup listprofiles` lists the signer profiles in the config.
- `opensighub setup exportcert KEY_ID` writes the certificate of a key. With
  `--chain`, the certificates of its issuers follow.

### Signing in place and `--output`

`--output` defaults to the current directory, so a signed file can end up
overwriting its own input if `--output` isn't set explicitly (e.g. running
`opensighub efibinarysign` in the same directory as the input, or with
`--output .`). `opensighub` reacts differently depending on what that actually does:

- `swusign`: signing in place is not possible (the underlying tool truncates
  the output before reading the input), so `opensighub` always refuses with an
  error.
- `efibinarysign` without `--detached`: signing in place works and produces a
  valid signed replacement, but silently discards the unsigned original, so
  `opensighub` asks for interactive confirmation (in the style of `cp -i`/`rm -i`).
  Outside a terminal (e.g. in a pipeline) it refuses instead of guessing.
- `efibinarysign --detached`: the output would contain only the detached
  signature, not the binary, so signing in place would destroy the artifact
  for no usable result; `opensighub` always refuses.
- `uefivarsign`, kernel module, HAB4, OPTEE TA, and RPi boot container
  signing have no realistic in-place collision and are unaffected.

## Configuration (`config.yaml`)

```yaml
# Apt archive(s) where to download signed-templates and packages listed in
# files.json. Key is a freely chosen identifier, passed to --archive.
archives:
  debian_org:
    deb:
      - url: http://ftp.de.debian.org/debian
      - url: http://security.debian.org/debian-security
        suffix: "-security"   # appended to the suite codename in sources.list
      - url: http://localhost:8123   # e.g. a local test repo without a signed Release file
        trusted: true                # apt's [trusted=yes], skips Release signature checks
        prefix: ""                   # optional prefix before the suite codename

# Key(s) that signed the archive's Release files, used to verify downloads.
# Any keyring format apt's trusted.gpg.d accepts (binary .gpg/.pgp or
# ASCII-armored .asc) works; the extension is preserved when opensighub links it in.
archive-keyring: /usr/share/keyrings/debian-archive-keyring.gpg

# Available signing keys, referenced by name from the sections below.
signing-keys:
  acme-2025-uefi:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acme2025uefi?pin-source=/tmp/pinfile"
    issuer: acme-ca   # optional, key that issued the certificate
  acme-ca:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acmeca?pin-source=/tmp/pinfile"
  acme-srk1:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acmesrk1?pin-source=/tmp/pinfile"
  acme-srk2:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acmesrk2?pin-source=/tmp/pinfile"
  acme-hab4-csf:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acmehab4csf?pin-source=/tmp/pinfile"
    issuer: acme-srk1
  acme-hab4-img:
    pkcs11_uri: "pkcs11:token=SoftHSM;object=acmehab4img?pin-source=/tmp/pinfile"
    issuer: acme-srk1

log-level: INFO   # DEBUG, INFO, WARNING, ERROR, ...

# Files listed as type "efi" in files.json, and "opensighub efibinarysign", are
# signed with this key. The public key certificate's PKCS#11 URI is derived
# automatically by replacing type=cert in the key's URI.
uefi:
  key: acme-2025-uefi
  variables:            # optional, for "opensighub uefivarsign"
    db:
      key: acme-2025-uefi
      attributes: ["NON_VOLATILE", "BOOTSERVICE_ACCESS", "RUNTIME_ACCESS", "TIME_BASED_AUTHENTICATED_WRITE_ACCESS"]
      guid: "d719b2cb-3d3a-4596-a3bc-dad00e67656f"

# Files listed as type "linux-module" are signed with sign-file.
kernel_modules:
  key: acme-2025-uefi

# Files listed as type "hab4" are signed with NXP's cst. The certificates of
# srks form the SRK table, in this order. Its hash is fused into the device.
# img_key and csf_key must be issued by the same SRK, which HAB then uses.
hab4:
  img_key: acme-hab4-img
  csf_key: acme-hab4-csf
  srks: [acme-srk1, acme-srk2]

# Files listed as type "optee-ta-core" are signed via sign_encrypt.py.
optee_ta:
  key: acme-2025-uefi
  hash: sha256
  padding: pkcs1   # or pss
  # saltlen: digest   # only used when padding: pss
  # mgf1_md: sha256   # only used when padding: pss, defaults to hash

# Files listed as type "rpi-boot" (Raspberry Pi boot container) are signed
# with a raw RSA signature via OpenSSL. Same fields as optee_ta above.
rpi:
  key: acme-2025-uefi
  hash: sha256
  padding: pkcs1

# opensighub swusign uses this key.
swu:
  key: acme-2025-uefi

# Optional signer profiles, each with its own signer sections.
profiles:
  product1:
    uefi:
      key: acme-2025-uefi
```

Profiles let products use different keys for the same signer, for example one
UEFI key per product line. All profiles share the keys under `signing-keys`.
The signing commands select a profile with `-P/--profile` or the environment
variable `OPENSIGHUB_PROFILE`. Without one, the sections at the top level
apply. The setup commands take the profile as prefix of the signer, as in
`--use-for product1/uefi` or `setup assign acme-2026-uefi product1/uefi`.

A signing key's PKCS#11 URI needs to carry its PIN somehow. Two forms are
understood, both by libp11/pkcs11-provider and by opensighub itself:

- `pin-source=/path/to/file` (recommended): PIN is read from a text file
  (must not contain a trailing newline).
- `pin-value=plaintext`: PIN embedded directly in the URI.

Note that `p11-kit`'s own CLI (used by `opensighub setup genkey` to generate
keys) only understands `pin-value` or an interactive terminal prompt for
`--login`, not `pin-source` — this only matters if you use `p11-kit` yourself
to provision keys.

A `--suite` value ending in `/` (e.g. `opensighub debsign --suite trixie/ ...`)
addresses a flat, `dists`-less repository instead, as produced by a plain
`dpkg-scanpackages . > Packages` served from that same directory.

## The `debsign` workflow

`opensighub debsign` downloads and extracts one or more `*-signed-template` Debian
binary packages. By convention, a `-signed-template` package provides a
`debian/` skeleton for the final signed source package, plus a
`files.json` that lists the binary packages providing the actual
to-be-signed content (also downloaded and extracted automatically) and, per
package, which files to sign and how.

`files.json`'s `sig_type` values map to a config.yaml section and a signer:

| `sig_type`       | config.yaml section | Signer            |
|------------------|----------------------|--------------------|
| `efi`            | `uefi`               | UefiSign (sbsign)  |
| `linux-module`   | `kernel_modules`      | LinuxModuleSign (sign-file) |
| `hab4`           | `hab4`                | Hab4Sign (cst)     |
| `optee-ta-core`  | `optee_ta`            | OpteeTaSign (sign_encrypt.py) |
| `rpi-boot`       | `rpi`                 | RpiSign (raw RSA via OpenSSL) |

If `files.json` lists a `sig_type` whose section isn't configured, `opensighub
debsign` fails with an error naming the missing section.

The result of `opensighub debsign` is an extracted source package tree under
`--output`. For example, signing `linux-image-amd64-signed-template` from
the official Debian archive produces (tree redacted to files relevant to
signing):

```
/tmp/signed/linux-signed-amd64/
└── debian/
    ├── control          # depends on the matching linux-image-*-unsigned
    │                     # packages, which provide unsigned boot/vmlinuz-*
    ├── rules
    ├── rules.real        # runs sbattach --attach during the binary build
    └── signatures/
        ├── linux-image-6.12.94+deb13-amd64-unsigned/
        │   └── boot/vmlinuz-6.12.94+deb13-amd64.sig
        ├── linux-image-6.12.94+deb13-cloud-amd64-unsigned/
        │   └── boot/vmlinuz-6.12.94+deb13-cloud-amd64.sig
        └── linux-image-6.12.94+deb13-rt-amd64-unsigned/
            └── boot/vmlinuz-6.12.94+deb13-rt-amd64.sig
```

The exact contents of the source package tree are up to the signed-template
package's author, but two principles hold generally:

- The `-signed` source package contains detached signatures, not the signed
  binaries themselves.
- `debian/rules` attaches those signatures (e.g. via `sbattach`) while
  building the final `-signed` binary package.

The source package tree can then be built with standard Debian tooling, e.g.:

```
sbuild /tmp/signed/linux-signed-amd64
```

## System Dependencies

`opensighub` shells out to native tools rather than reimplementing cryptographic
signing. OpenSSL must be able to load a PKCS#11 module; installing `libp11`
and `p11-kit` is normally enough, as most PKCS#11 modules register
themselves with p11-kit automatically. If not, see p11-kit's [manual
configuration
guide](https://p11-glue.github.io/p11-glue/p11-kit/manual/pkcs11-conf.html#config-locations).

| Component | Used for | Debian package |
|---|---|---|
| sbsigntool | `sbsign`/`sbvarsign`, backing UefiSign and UEFI variable signing. `sbverify` is used by integration tests. | sbsigntool |
| sign-file | Backs LinuxModuleSign (kernel module signing). | linux-kbuild |
| cst (IMX Code Signing Tool) | Backs Hab4Sign (HABv4/AHAB). `hab_csf_parser` is used by integration tests. | imx-code-signing-tool |
| OpenSSL | All backends eventually call into libssl; forwards to an HSM via the engine API (deprecated) or the newer provider API. | openssl, libssl3 |
| p11-kit | Default PKCS#11 module (`libp11-kit.so.0`) loaded by libp11 and pkcs11-provider; the `p11-kit` command manages keys in `opensighub setup` and exports certificates for signing. | libp11-kit0, p11-kit-modules, p11-kit |
| libp11 (OpenSC) | `libengine-pkcs11-openssl` provides the OpenSSL engine used by other backends on older toolchains. | libengine-pkcs11-openssl |
| pkcs11-provider | Raw RSA signing (OPTEE TA, RPi) and newer sbsign/sign-file versions use OpenSSL's provider API instead of the engine API. | pkcs11-provider |
| SoftHSM v2 | Emulates an HSM, used by `opensighub setup` and for testing. | softhsm2 |
| swugenerator | Backs SwuSign (swupdate `.swu` files); version 0.6-1 or higher required. | swugenerator (trixie's main archive only has 0.4-1; use trixie-backports or pip) |
| sign_encrypt.py | Backs OpteeTaSign (OPTEE trusted applications); found under `optee_source/scripts/` in an OP-TEE checkout. | not packaged, ships with OP-TEE |
| rpi-eeprom | Used by integration tests to verify RPi boot containers. | not packaged, see [raspberrypi/rpi-eeprom](https://github.com/raspberrypi/rpi-eeprom) |
| Your HSM/Smart Card's PKCS#11 module | Each vendor ships their own `*.so` implementing the Cryptoki C API. | e.g. softhsm2, ykcs11, opensc |
