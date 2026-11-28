# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import hashlib
import logging
import re
import subprocess
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from opensighub.config import RawSigningCfg
from opensighub.util import (
    KeyStatus,
    OpensighubError,
    Pkcs11ObjectType,
    Pkcs11Uri,
    Subject,
)

logger = logging.getLogger("opensighub")


class OpenSSL:
    """Wrap the openssl command line tool."""

    @classmethod
    def generate_csr(
        cls, key_uri: str, subject: Subject, csr_out: Path, purpose: Sequence[str] | None = None
    ) -> None:
        cls._run(
            [
                "req",
                "-provider",
                "pkcs11",
                "-new",
                "-batch",
                "-subj",
                cls._encode_subject(subject),
                *(["-addext", f"extendedKeyUsage={','.join(purpose)}"] if purpose else []),
                "-key",
                key_uri,
                "-out",
                str(csr_out),
            ],
            f"Failed to generate CSR for '{key_uri}'",
        )

    @classmethod
    def self_signed_cert(cls, key_uri: Pkcs11Uri, subject: Subject, days: int, cert_out: Path):
        cls._run(
            [
                "req",
                "-provider",
                "pkcs11",
                "-new",
                "-batch",
                "-x509",
                "-days",
                str(days),
                "-subj",
                cls._encode_subject(subject),
                "-key",
                str(key_uri),
                "-out",
                str(cert_out),
            ],
            f"Failed to generate self-signed certificate for '{key_uri}'",
        )

    @classmethod
    def key_status(cls, pkcs11_uri: str | None) -> KeyStatus:
        if pkcs11_uri is None:
            return KeyStatus.INVALID
        try:
            Pkcs11Uri.try_parse(pkcs11_uri)
        except ValueError:
            return KeyStatus.INVALID
        try:
            result = subprocess.run(
                ["openssl", "storeutl", "-provider", "pkcs11", pkcs11_uri],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                start_new_session=True,
            )
        except (OSError, subprocess.TimeoutExpired):
            return KeyStatus.OFFLINE
        return cls._decode_storeutl(result.stdout, result.stderr)

    @classmethod
    def pubkey_hash(cls, uri: Pkcs11Uri) -> str:
        """SHA-256 of the DER encoded public key of a key on a token."""
        pubkey_uri = replace(uri, type=Pkcs11ObjectType.PUBLIC)
        result = cls._run(
            [
                "pkey",
                "-provider",
                "pkcs11",
                "-pubin",
                "-in",
                str(pubkey_uri),
                "-pubout",
                "-outform",
                "DER",
            ],
            f"Failed to read public key for '{pubkey_uri}'",
            timeout=5,
        )
        return hashlib.sha256(result.stdout).hexdigest()

    @classmethod
    def cert_pubkey_hash(cls, cert: Path) -> str:
        """SHA-256 of the DER encoded public key of a certificate."""
        result = cls._run(
            ["x509", "-in", str(cert), "-pubkey", "-noout"],
            f"Failed to read certificate '{cert}'",
        )
        return hashlib.sha256(cls._decode_pem(result.stdout)).hexdigest()

    @classmethod
    def sign_digest(cls, config: RawSigningCfg, digest: Path, signed_digest: Path) -> None:
        assert config.key.pkcs11_uri is not None
        key_uri = Pkcs11Uri.try_parse(config.key.pkcs11_uri)
        cls._run(
            [
                "pkeyutl",
                "-engine",
                "pkcs11",
                "-keyform",
                "engine",
                "-sign",
                "-inkey",
                str(key_uri),
                *cls._encode_pkeyopts(config),
                "-in",
                str(digest),
                "-out",
                str(signed_digest),
            ],
            f"Failed to sign '{digest}' with '{key_uri}'",
        )

    @classmethod
    def digest(cls, alg_hash: str, artifact: Path, digest: Path) -> None:
        cmd = ["openssl", "dgst", "-" + alg_hash, "-binary", "-out", str(digest), str(artifact)]
        logger.debug("%s", " ".join(cmd))
        subprocess.check_call(cmd)

    @staticmethod
    def _encode_subject(subject: Subject) -> str:
        fields = [
            ("C", subject.country),
            ("ST", subject.state_or_province),
            ("L", subject.locality),
            ("O", subject.organization),
            ("OU", subject.organizational_unit),
            ("CN", subject.common_name),
            ("emailAddress", subject.email_address),
        ]
        escapes = str.maketrans({"\\": r"\\", "/": r"\/"})
        escaped = [(name, value.translate(escapes)) for name, value in fields if value]
        return "/" + "/".join(f"{name}={value}" for name, value in escaped)

    @staticmethod
    def _encode_pkeyopts(config: RawSigningCfg) -> list[str]:
        assert config.alg_hash is not None
        args = [
            "-pkeyopt",
            "digest:" + config.alg_hash,
            "-pkeyopt",
            "rsa_padding_mode:" + config.padding,
        ]
        if config.padding == "pss":
            assert config.salt_len is not None
            mgf1 = config.mgf1_md or config.alg_hash
            args += [
                "-pkeyopt",
                "rsa_pss_saltlen:" + config.salt_len,
                "-pkeyopt",
                "rsa_mgf1_md:" + mgf1,
            ]
        return args

    @staticmethod
    def _decode_storeutl(stdout: str, stderr: str) -> KeyStatus:
        match = re.search(r"Total found:\s+(\d+)", stdout)
        if match and int(match.group(1)) > 0:
            return KeyStatus.AVAILABLE
        if "pass phrase" in stderr or "PIN" in stderr:
            return KeyStatus.LOGIN_REQUIRED
        return KeyStatus.OFFLINE

    @staticmethod
    def _decode_pem(pem: bytes) -> bytes:
        return base64.b64decode(b"".join(pem.splitlines()[1:-1]))

    @staticmethod
    def _run(
        args: Sequence[str], failure: str, timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            result = subprocess.run(
                ["openssl", *args],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=True,
                start_new_session=True,
            )
        except subprocess.CalledProcessError as e:
            detail = e.stderr.decode().strip() if e.stderr else str(e)
            raise OpensighubError(f"{failure}: {detail}") from e
        except (OSError, subprocess.TimeoutExpired) as e:
            raise OpensighubError(f"{failure}: {e}") from e
        if result.stderr:
            logger.debug(result.stderr.decode().strip())
        return result
