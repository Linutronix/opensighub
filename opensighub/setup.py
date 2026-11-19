# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import logging
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

import yaml
from platformdirs import user_data_path

from opensighub.config import Config, QualifiedSignerPath, SigningKey
from opensighub.publicobjects import PublicObjectCache
from opensighub.signers import confirm_overwrite, confirm_yn
from opensighub.tools import OpenSSL, P11Kit
from opensighub.util import (
    BasicConstraints,
    KeyProperties,
    KeyType,
    OpensighubError,
    Pkcs11ObjectType,
    Pkcs11Uri,
    Pkcs11UriQattr,
    Subject,
    X509Info,
    raise_if_tool_missing,
    x509_cert_pubkey_hash,
    x509_issued_by,
)

logger = logging.getLogger("opensighub")

SOFTHSM_LOCAL_TOKEN_LABEL = "opensighub-local"
SOFTHSM_LOCAL_PIN = "1234"
SOFTHSM_LOCAL_SO_PIN = "5678"
SOFTHSM_TEST_UEFI_KEY_LABEL = "opensighub-test"


class ExtendedKeyUsage(StrEnum):
    """RFC 5280 §4.2.1.12 (OID 2.5.29.37) well-known purposes; openssl's symbolic names."""

    SERVER_AUTH = "serverAuth"
    CLIENT_AUTH = "clientAuth"
    CODE_SIGNING = "codeSigning"
    EMAIL_PROTECTION = "emailProtection"
    TIME_STAMPING = "timeStamping"
    OCSP_SIGNING = "OCSPSigning"


DEFAULT_PURPOSE = (ExtendedKeyUsage.CODE_SIGNING,)
SELF_SIGNED_CERT_DAYS = 3650
ISSUED_CA_CERT_DAYS = 1825
ISSUED_LEAF_CERT_DAYS = 1095


def _opensighub_paths(config_path: Path) -> tuple[Path, Path, Path, Path]:
    data_dir = user_data_path("opensighub")
    return (
        data_dir,
        config_path.parent / "softhsm2.conf",
        data_dir / "softhsm2-tokens",
        data_dir / "pin",
    )


DEBIAN_ARCHIVE_KEYRING = Path("/usr/share/keyrings/debian-archive-keyring.gpg")


def enable_local_softhsm2(config_path: Path) -> None:
    _, softhsm2_conf, _, _ = _opensighub_paths(config_path)
    if softhsm2_conf.exists():
        os.environ["SOFTHSM2_CONF"] = str(softhsm2_conf)


def setup_local_token(config_path: Path) -> None:
    raise_if_tool_missing("softhsm2-util")
    data_dir, softhsm2_conf, token_dir, pin_file = _opensighub_paths(config_path)
    data_dir.mkdir(parents=True, exist_ok=True)
    token_dir.mkdir(exist_ok=True)
    softhsm2_conf.parent.mkdir(parents=True, exist_ok=True)
    if not softhsm2_conf.exists():
        logger.debug(f"Writing opensighub-specific local SoftHSM configuration to {softhsm2_conf}")
        softhsm2_conf.write_text(
            f"directories.tokendir = {token_dir}\nobjectstore.backend = file\nlog.level = INFO\n"
        )
    else:
        logger.warning(f"{softhsm2_conf} already exists, leaving it untouched")

    if not pin_file.exists():
        pin_file.write_text(SOFTHSM_LOCAL_PIN)
    else:
        logger.warning(f"{pin_file} already exists, leaving it untouched")

    enable_local_softhsm2(config_path)
    slots = subprocess.check_output(["softhsm2-util", "--show-slots"]).decode()
    if not SOFTHSM_LOCAL_TOKEN_LABEL in slots:
        logger.debug(f"Setting up local SoftHSM token in {token_dir}")
        subprocess.check_call(
            [
                "softhsm2-util",
                "--init-token",
                "--free",
                "--label",
                SOFTHSM_LOCAL_TOKEN_LABEL,
                "--pin",
                SOFTHSM_LOCAL_PIN,
                "--so-pin",
                SOFTHSM_LOCAL_SO_PIN,
            ],
        )
    else:
        logger.warning(f"Token '{SOFTHSM_LOCAL_TOKEN_LABEL}' already exists, skipping init")

    if not config_path.exists():
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config = {
            "archives": {
                "debian-trixie": {
                    "deb": [
                        {"url": "http://deb.debian.org/debian"},
                        {
                            "url": "http://security.debian.org/debian-security",
                            "suffix": "-security",
                        },
                    ]
                }
            },
            "archive-keyring": str(DEBIAN_ARCHIVE_KEYRING),
            "signing-keys": {},
        }
        config_path.write_text(yaml.safe_dump(config, sort_keys=False))
    else:
        logger.warning(f"{config_path} already exists, leaving it untouched")

    logger.info(
        f"Done. SOFTHSM2_CONF={softhsm2_conf} will be automatically loaded when running opensighub."
    )


def issue_certificate(
    config: Config,
    key_id: str,
    csr: Path,
    cert_out: Path,
    days: int,
    basic_constraints: BasicConstraints,
    purpose: Sequence[str] = (),
) -> None:
    key = config.signing_keys[key_id]
    issuer = key.issuer or key
    issuer_key_uri = replace(issuer.pkcs11_uri, type=Pkcs11ObjectType.PRIVATE)
    with PublicObjectCache() as certs:
        issuer_cert = None
        if key.issuer is not None:
            issuer_cert = certs.certificate(issuer.pkcs11_uri)
            _check_issuer(issuer.cfg_id, X509Info.from_file(issuer_cert), basic_constraints, days)
        OpenSSL.sign_csr(
            csr, cert_out, days, issuer_key_uri, issuer_cert, basic_constraints, purpose
        )


def _check_issuer(issuer_id: str, issuer: X509Info, requested: BasicConstraints, days: int) -> None:
    issuer_bc = issuer.basic_constraints
    if not issuer_bc.ca:
        raise OpensighubError(f"Certificate of issuer '{issuer_id}' is not a CA certificate")
    if requested.ca and issuer_bc.pathlen == 0:
        raise OpensighubError(
            f"Issuer '{issuer_id}' has pathlen 0 and cannot issue CA certificates"
        )
    if not requested.fits_in_pathlen_of(issuer_bc):
        raise OpensighubError(f"pathlen must be lower than issuer pathlen {issuer_bc.pathlen}")
    remaining = (issuer.not_after - datetime.now(UTC)).days
    if remaining <= 0:
        raise OpensighubError(f"Certificate of issuer '{issuer_id}' has expired")
    if days > remaining:
        raise OpensighubError(
            f"Validity of {days} days exceeds the remaining {remaining} days of issuer "
            f"'{issuer_id}'. Pass a lower --days or renew the issuer first."
        )


def _confirm_assign_key(
    config: Config, key_id: str, signers: Sequence[QualifiedSignerPath], assume_yes: bool
) -> None:
    for signer in signers:
        if signer.profile is not None and signer.profile not in config.profiles:
            confirm_yn(
                f"profile '{signer.profile}' does not exist in '{config._source}', create it",
                f"Profile '{signer.profile}' does not exist. Pass -y/--yes to create it "
                "automatically.",
                assume_yes,
            )
            continue
        current = config.signer_profile(signer.profile).key_for_signer(signer.path)
        if current is not None and current.cfg_id != key_id:
            confirm_yn(
                f"signer '{signer}' uses key '{current.cfg_id}', replace it with '{key_id}'",
                f"Signer '{signer}' already uses key '{current.cfg_id}'. Pass -y/--yes to "
                "replace it.",
                assume_yes,
            )


def setup_genkey(
    config: Config,
    key_id: str,
    key_properties: KeyProperties,
    token: str = SOFTHSM_LOCAL_TOKEN_LABEL,
    pin_source: str | None = None,
    use_for: Sequence[QualifiedSignerPath] = (),
    issuer: str | None = None,
    subject: Subject | None = None,
    days: int | None = None,
    basic_constraints: BasicConstraints | None = None,
    purpose: Sequence[ExtendedKeyUsage] | None = None,
    assume_yes: bool = False,
) -> None:
    raise_if_tool_missing("p11-kit", "openssl")
    if config._source is None:
        raise OpensighubError("Config has no source path to save to")
    if key_properties.key_type == KeyType.RSA and not key_properties.bits:
        raise OpensighubError("Key length missing for RSA key")
    if key_properties.key_type == KeyType.ECDSA and not key_properties.curve:
        raise OpensighubError("Curve missing for EC key")
    if issuer is not None and issuer not in config.signing_keys:
        raise OpensighubError(f"Unknown issuer key '{issuer}'")
    basic_constraints = basic_constraints or BasicConstraints()
    if purpose is None:
        purpose = DEFAULT_PURPOSE
    if days is None:
        days = (
            SELF_SIGNED_CERT_DAYS
            if issuer is None
            else ISSUED_CA_CERT_DAYS
            if basic_constraints.ca
            else ISSUED_LEAF_CERT_DAYS
        )
    subject = subject or Subject()
    if not subject.common_name:
        subject = replace(subject, common_name=key_id)
    is_local = token == SOFTHSM_LOCAL_TOKEN_LABEL
    _data_dir, _softhsm2_conf, _softhsm2_token, local_pin_file = _opensighub_paths(config._source)
    if is_local and pin_source is None:
        if not local_pin_file.exists():
            raise OpensighubError("Run 'opensighub setup softhsm' first.")
        pin_source = str(local_pin_file)
    token_uri = P11Kit.resolve_token(
        Pkcs11Uri(token=token, qattr=Pkcs11UriQattr(pin_source=pin_source) if pin_source else None)
    )
    key_uri = replace(token_uri, object=key_id, id=key_id.encode())
    if key_id in config.signing_keys:
        raise OpensighubError(f"Key '{key_id}' is already configured")
    if P11Kit.resolve(replace(token_uri, object=key_id), login=True):
        raise OpensighubError(f"Objects with label '{key_id}' already exist")
    if P11Kit.resolve(replace(token_uri, id=key_uri.id), login=True):
        raise OpensighubError(f"Objects with ID '{key_id}' already exist")
    _confirm_assign_key(config, key_id, use_for, assume_yes)

    try:
        logger.debug(f"Generating key on {token_uri}")
        P11Kit.generate_keypair(token_uri, key_id, key_properties)
        # This should really be checked by API object handle, but we can't as long as we shell out to p11-kit.
        if Pkcs11ObjectType.PRIVATE not in P11Kit.resolve(key_uri, login=True):
            raise OpensighubError(f"Generated key not available under '{key_uri}'")
        config.add_signing_key(key_id, key_uri, issuer)

        with tempfile.TemporaryDirectory() as tmp_dir:
            csr = Path(tmp_dir) / f"{key_id}.csr"
            cert_pem = Path(tmp_dir) / f"{key_id}.pem"
            logger.debug(f"Generating certificate for {key_id}")
            OpenSSL.generate_csr(key_uri, subject, csr)
            issue_certificate(config, key_id, csr, cert_pem, days, basic_constraints, purpose)
            logger.debug(f"Import certificate to {token_uri}")
            P11Kit.import_object(token_uri, cert_pem, key_id, key_uri.id)
    finally:
        config.save()
    certificate = f"certificate issued by '{issuer}'" if issuer else "self-signed certificate"
    logger.info(f"Key '{key_id}' with {certificate} created on token '{token_uri.token}'.")
    if use_for:
        if basic_constraints.ca:
            logger.warning(
                f"CA key '{key_id}' is also used to sign artifacts, consider separate keys"
            )
        _assign_key(config, key_id, use_for)


def setup_assign(
    config: Config, key_id: str, signers: Sequence[QualifiedSignerPath], assume_yes: bool = False
) -> None:
    if config._source is None:
        raise OpensighubError("Config has no source path to save to")
    if key_id not in config.signing_keys:
        raise OpensighubError(f"No signing key '{key_id}'")
    _confirm_assign_key(config, key_id, signers, assume_yes)
    cert_uri = replace(config.signing_keys[key_id].pkcs11_uri, type=Pkcs11ObjectType.CERT)
    try:
        info = X509Info.from_bytes(P11Kit.export_object(cert_uri), str(cert_uri))
    except OpensighubError as e:
        logger.info(
            f"Certificate of '{key_id}' not readable, skipping advice on key suitability: {e}"
        )
        info = None
    if info is not None and info.basic_constraints.ca:
        logger.warning(f"CA key '{key_id}' is also used to sign artifacts, consider separate keys")
    _assign_key(config, key_id, signers)


def _assign_key(config: Config, key_id: str, signers: Sequence[QualifiedSignerPath]) -> None:
    for signer in signers:
        if signer.profile is not None and signer.profile not in config.profiles:
            config.add_profile(signer.profile)
        config.set_key_for_signer(signer, key_id)
    config.save()
    logger.info(f"Key '{key_id}' assigned to {', '.join(map(str, signers))}.")


def setup_unassign(config: Config, signers: Sequence[QualifiedSignerPath]) -> None:
    if config._source is None:
        raise OpensighubError("Config has no source path to save to")
    for signer in signers:
        profile = config.signer_profile(signer.profile)
        current = profile.key_for_signer(signer.path)
        if current is None:
            logger.info(f"Signer '{signer}' has no key assigned.")
            continue
        profile.unassign_signer(signer.path)
        logger.info(f"Key '{current.cfg_id}' unassigned from signer '{signer}'.")
    config.save()


def setup_delkey(config: Config, key_id: str, assume_yes: bool = False) -> None:
    raise_if_tool_missing("p11-kit")
    if config._source is None:
        raise OpensighubError("Config has no source path to save to")
    signing_key = config.signing_keys.get(key_id)
    if signing_key is None:
        raise OpensighubError(f"No signing key '{key_id}'")
    subjects = config.issued_by(key_id)
    if subjects:
        confirm_yn(
            f"key '{key_id}' is the issuer of {', '.join(subjects)}, delete it",
            f"Key '{key_id}' is the issuer of {', '.join(subjects)}. Pass -y/--yes to delete it.",
            assume_yes,
        )
    key_uri = signing_key.pkcs11_uri
    deleted = P11Kit.delete_key_and_cert(key_uri)
    from_token = f" from {key_uri.token}" if key_uri.token else ""
    if Pkcs11ObjectType.CERT in deleted:
        logger.info(f"Certificate '{key_id}' deleted{from_token}.")
    if deleted & {Pkcs11ObjectType.PRIVATE, Pkcs11ObjectType.PUBLIC}:
        logger.info(f"Key '{key_id}' deleted{from_token}.")
    for subject in subjects:
        config.signing_keys[subject].issuer = None

    config.remove_signing_key(key_id)
    config.save()


def setup_importcert(
    config: Config,
    cert_path: Path,
    key_id: str | None = None,
    force_overwrite: bool = False,
) -> None:
    raise_if_tool_missing("p11-kit", "openssl")

    if not cert_path.exists():
        raise OpensighubError(f"Certificate file '{cert_path}' not found")

    if key_id is not None:
        if key_id not in config.signing_keys:
            raise OpensighubError(f"Signing key '{key_id}' not configured")
    else:
        cert_hash = x509_cert_pubkey_hash(cert_path)
        key_info = get_key_info(config, [KeyInfoColumn.KEYID, KeyInfoColumn.PUBKEY_HASH])
        matches = [row[0] for row in key_info if row[1] == cert_hash]
        if not matches:
            raise OpensighubError("Certificate has no matching key")
        if len(matches) > 1:
            raise OpensighubError(
                f"Multiple configured keys match this certificate: {', '.join(matches)}. "
                "Use --key-id to disambiguate."
            )
        key_id = matches[0]

    key_uri = config.signing_keys[key_id].pkcs11_uri
    _validate_cert_binding(config.signing_keys[key_id], cert_path)
    token_uri = Pkcs11Uri(token=key_uri.token, qattr=key_uri.qattr)
    cert_uri = replace(key_uri, type=Pkcs11ObjectType.CERT)
    key = P11Kit.resolve(replace(key_uri, type=Pkcs11ObjectType.PUBLIC))
    if Pkcs11ObjectType.PUBLIC not in key:
        raise OpensighubError(f"No public key '{key_uri}' found on the token")
    if Pkcs11ObjectType.CERT in P11Kit.resolve(cert_uri):
        confirm_overwrite(
            f"certificate for key '{key_id}' on token '{key_uri.token}'", force_overwrite
        )
        P11Kit.delete_object(cert_uri)
        logger.debug("Previous certificate deleted")

    P11Kit.import_object(token_uri, cert_path, key_id, key[Pkcs11ObjectType.PUBLIC].uri.id)
    logger.info(f"Certificate imported for key '{key_id}'.")


def _validate_cert_binding(key: SigningKey, cert: Path) -> None:
    if OpenSSL.pubkey_hash(key.pkcs11_uri) != x509_cert_pubkey_hash(cert):
        raise OpensighubError(f"Certificate does not match the public key of '{key.cfg_id}'")
    if key.issuer is not None:
        with PublicObjectCache() as certs:
            if not x509_issued_by(cert, certs.certificate(key.issuer.pkcs11_uri)):
                raise OpensighubError(
                    f"Certificate of '{key.cfg_id}' was not issued by its issuer "
                    f"'{key.issuer.cfg_id}'"
                )


def setup_exportcert(
    config: Config,
    key_id: str,
    chain: bool = False,
    outfile: Path | None = None,
    force_overwrite: bool = False,
) -> None:
    raise_if_tool_missing("p11-kit")
    if key_id not in config.signing_keys:
        raise OpensighubError(f"Signing key '{key_id}' not configured")
    key = config.signing_keys[key_id]
    with PublicObjectCache() as certs:
        pem = "".join(
            certs.certificate(k.pkcs11_uri).read_text()
            for k in [key, *key.ancestors()][: None if chain else 1]
        )
    if outfile is None:
        sys.stdout.write(pem)
        return
    if outfile.exists():
        confirm_overwrite(outfile, force_overwrite)
    outfile.write_text(pem)
    logger.info(f"Certificate{' chain' if chain else ''} of '{key_id}' written to {outfile}.")


class KeyInfoColumn(StrEnum):
    KEYID = "keyid"
    URI = "uri"
    STATUS = "status"
    PUBKEY_HASH = "pubkey_hash"


def generate_csr(
    config: Config,
    key_id: str,
    output_dir: Path,
    subject: Subject,
    force_overwrite: bool = False,
    purpose: Sequence[ExtendedKeyUsage] | None = None,
) -> None:
    raise_if_tool_missing("openssl")
    signing_key = config.signing_keys.get(key_id)
    if signing_key is None:
        raise OpensighubError(f"No signing key '{key_id}'")

    csr_path = output_dir / f"{key_id}.csr"
    if csr_path.exists():
        confirm_overwrite(csr_path, force_overwrite)
    csr_path.parent.mkdir(parents=True, exist_ok=True)

    OpenSSL.generate_csr(signing_key.pkcs11_uri, subject, csr_path, purpose)
    logger.info(f"CSR for key '{key_id}' written to {csr_path}.")


def _key_pubkey_hash(key: SigningKey) -> str:
    try:
        return OpenSSL.pubkey_hash(key.pkcs11_uri)
    except OpensighubError:
        return ""


_PARALLELIZABLE_COLUMNS: frozenset[KeyInfoColumn] = frozenset(
    {KeyInfoColumn.STATUS, KeyInfoColumn.PUBKEY_HASH}
)

KEY_INFO_COLUMNS: dict[str, Callable[[str, SigningKey], str]] = {
    KeyInfoColumn.KEYID: lambda key_id, _: key_id,
    KeyInfoColumn.URI: lambda _, key: str(key.pkcs11_uri),
    KeyInfoColumn.STATUS: lambda _, key: OpenSSL.key_status(key.pkcs11_uri),
    KeyInfoColumn.PUBKEY_HASH: lambda _, key: _key_pubkey_hash(key),
}


def get_key_info(
    config: Config, columns: Sequence[KeyInfoColumn], key_id: str | None = None
) -> list[list[str]]:
    if _PARALLELIZABLE_COLUMNS & set(columns):
        raise_if_tool_missing("openssl")

    key_ids = [key_id] if key_id is not None else list(config.signing_keys.keys())
    for k in key_ids:
        if k not in config.signing_keys:
            raise OpensighubError(f"Key '{key_id}' is not configured")

    def row(k: str) -> list[str]:
        return [KEY_INFO_COLUMNS[column](k, config.signing_keys[k]) for column in columns]

    if _PARALLELIZABLE_COLUMNS & set(columns) and len(key_ids) > 1:
        with ThreadPoolExecutor() as pool:
            return list(pool.map(row, key_ids))
    return [row(k) for k in key_ids]
