# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import logging
import os
import re
import secrets
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from enum import Enum
from pathlib import Path
from typing import ClassVar, Self

from opensighub.config import RawSigningCfg, SigningKey
from opensighub.secret import SecretList, SecretStr
from opensighub.util import (
    BasicConstraints,
    KeyProperties,
    KeyStatus,
    KeyType,
    MlDsaParameterSet,
    OpensighubError,
    Pkcs11Object,
    Pkcs11ObjectType,
    Pkcs11Uri,
    Subject,
    run_tool,
)

logger = logging.getLogger("opensighub")


class OpenSSL:
    """Wrap the openssl command line tool."""

    @classmethod
    def generate_csr(
        cls,
        key_uri: Pkcs11Uri,
        subject: Subject,
        csr_out: Path,
        purpose: Sequence[str] | None = None,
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
                key_uri.secret_str(),
                "-out",
                str(csr_out),
            ],
            f"Failed to generate CSR for '{key_uri}'",
        )

    @classmethod
    def sign_csr(
        cls,
        csr: Path,
        cert_out: Path,
        days: int,
        signer_key_uri: Pkcs11Uri,
        signer_cert: Path | None,
        basic_constraints: BasicConstraints,
        purpose: Sequence[str],
    ) -> None:
        """Issue a certificate for a CSR, self-signed if signer_cert is None.

        The serial is 128 bit random, as CA/Browser Forum requires 64 bit entropy at least.
        The empty -config keeps the extensions of the system openssl.cnf out.
        """
        extensions = cls._encode_extensions(basic_constraints, purpose, signer_cert is None)
        signer_args = (
            ["-key", signer_key_uri.secret_str()]
            if signer_cert is None
            else ["-CA", str(signer_cert), "-CAkey", signer_key_uri.secret_str()]
        )
        cls._run(
            [
                "req",
                "-provider",
                "pkcs11",
                "-in",
                str(csr),
                "-x509",
                "-config",
                os.devnull,
                "-days",
                str(days),
                "-set_serial",
                f"0x{secrets.token_hex(16)}",
                *(arg for extension in extensions for arg in ("-addext", extension)),
                *signer_args,
                "-out",
                str(cert_out),
            ],
            f"Failed to issue certificate with '{signer_key_uri}'",
        )

    @classmethod
    def key_status(cls, pkcs11_uri: Pkcs11Uri) -> KeyStatus:
        try:
            result = subprocess.run(
                SecretList(
                    ["openssl", "storeutl", "-provider", "pkcs11", pkcs11_uri.secret_str()]
                ).unsafe,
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
                pubkey_uri.secret_str(),
                "-pubout",
                "-outform",
                "DER",
            ],
            f"Failed to read public key for '{pubkey_uri}'",
            timeout=5,
        )
        return hashlib.sha256(result.stdout).hexdigest()

    @classmethod
    def sign_digest(
        cls, config: RawSigningCfg[SigningKey], digest: Path, signed_digest: Path
    ) -> None:
        key_uri = config.key.pkcs11_uri
        cls._run(
            [
                "pkeyutl",
                "-provider",
                "pkcs11",
                "-sign",
                "-inkey",
                key_uri.secret_str(),
                *cls._encode_pkeyopts(config),
                "-in",
                str(digest),
                "-out",
                str(signed_digest),
            ],
            f"Failed to sign '{digest}' with '{key_uri}'",
        )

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
    def _encode_extensions(
        basic_constraints: BasicConstraints,
        purpose: Sequence[str],
        self_signed: bool,
    ) -> list[str]:
        if basic_constraints.ca:
            pathlen = (
                f",pathlen:{basic_constraints.pathlen}"
                if basic_constraints.pathlen is not None
                else ""
            )
            usage = [
                f"basicConstraints=critical,CA:TRUE{pathlen}",
                "keyUsage=critical,keyCertSign,cRLSign",
            ]
        else:
            usage = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature"]
            if purpose:
                usage.append(f"extendedKeyUsage={','.join(purpose)}")
        return [
            *usage,
            "subjectKeyIdentifier=hash",
            f"authorityKeyIdentifier={'none' if self_signed else 'keyid'}",
        ]

    @staticmethod
    def _encode_pkeyopts(config: RawSigningCfg[SigningKey]) -> list[str]:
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
    def _run(
        args: Sequence[str], failure: str, timeout: float | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        try:
            cmd = SecretList(["openssl", *args])
            result = subprocess.run(
                cmd.unsafe,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
                start_new_session=True,
            )
        except OSError as e:
            raise OpensighubError(f"{failure}: {e}") from e
        except subprocess.TimeoutExpired as e:
            raise OpensighubError(f"{failure}: timed out after {timeout} seconds") from e
        if result.returncode != 0:
            detail = cmd.redact(result.stderr.decode().strip()) or f"exit code {result.returncode}"
            raise OpensighubError(f"{failure}: {detail}")
        if result.stderr:
            logger.debug(cmd.redact(result.stderr.decode().strip()))
        return result


class P11Kit:
    """Wrap the p11-kit command line tool."""

    class Feature(Enum):
        PARAMETER_SET = ("parameter set for the key generation", "--parameter-set")

        def __init__(self, description: str, option: str):
            self.description = description
            self.option = option

        def __str__(self) -> str:
            return f"{self.description} ({self.option})"

    _PARAMETER_SETS: ClassVar[dict[MlDsaParameterSet, str]] = {
        MlDsaParameterSet.ML_DSA_44: "44",
        MlDsaParameterSet.ML_DSA_65: "65",
        MlDsaParameterSet.ML_DSA_87: "87",
    }

    @classmethod
    def _supports(cls, feature: Feature) -> bool:
        return feature.option in cls._generate_keypair_usage()

    @classmethod
    def ensure_features(cls, features: list[Feature]) -> None:
        if missing := [feature for feature in features if not cls._supports(feature)]:
            raise OpensighubError(f"p11-kit does not support {', '.join(map(str, missing))}")

    @staticmethod
    def _generate_keypair_usage() -> str:
        try:
            result = subprocess.run(
                ["p11-kit", "generate-keypair", "--help"],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            raise OpensighubError(f"Failed to get features of p11-kit: {e}") from e
        return result.stdout + result.stderr

    @classmethod
    def resolve(
        cls, uri: Pkcs11Uri, login: bool = False
    ) -> dict[Pkcs11ObjectType | None, Pkcs11Object]:
        """Find object set by URI.

        The result is considered valid if all objects correlate per ID, and if there are no duplicate types.
        Raises otherwise.
        """
        objects = cls._list_objects(uri, login)
        matches = ", ".join(str(o.uri) for o in objects)
        if len({o.uri.id or None for o in objects}) > 1:
            raise OpensighubError(f"'{uri}' matches objects with different IDs: {matches}")
        by_type: dict[Pkcs11ObjectType | None, Pkcs11Object] = {}
        for obj in objects:
            if obj.uri.type in by_type:
                raise OpensighubError(f"'{uri}' matches multiple {obj.uri.type} objects: {matches}")
            by_type[obj.uri.type] = obj
        return by_type

    @classmethod
    def resolve_token(cls, token_uri: Pkcs11Uri) -> Pkcs11Uri:
        """Find token by URI. Raises unless exactly one token matches."""
        result = cls._run(
            ["list-tokens", "--only-uris"], token_uri, f"Failed to list tokens for '{token_uri}'"
        )
        tokens = result.stdout.decode().split()
        if not tokens:
            raise OpensighubError(f"No token matches '{token_uri}'")
        if len(tokens) > 1:
            raise OpensighubError(f"'{token_uri}' matches multiple tokens: {', '.join(tokens)}")
        return replace(Pkcs11Uri.try_parse(tokens[0]), qattr=token_uri.qattr)

    @classmethod
    def export_object(cls, uri: Pkcs11Uri) -> bytes:
        return cls._run(["export-object"], uri, f"Failed to export object '{uri}'").stdout

    @classmethod
    def generate_keypair(cls, token_uri: Pkcs11Uri, key_id: str, key_properties: KeyProperties):
        cls._run(
            [
                "generate-keypair",
                "--label",
                key_id,
                "--id",
                key_id.encode().hex(),
                *cls._encode_key_properties(key_properties),
            ],
            token_uri,
            f"Failed to generate keypair '{key_id}' on '{token_uri}'",
            login=True,
        )

    @classmethod
    def import_object(
        cls, token_uri: Pkcs11Uri, pem_file: Path, key_id: str, object_id: bytes | None = None
    ):
        cls._run(
            [
                "import-object",
                f"--file={pem_file}",
                "--label",
                key_id,
                *(["--id", object_id.hex()] if object_id else []),
            ],
            token_uri,
            f"Failed to import object '{key_id}' on '{token_uri}'",
            login=True,
        )

    @classmethod
    def delete_object(cls, uri: Pkcs11Uri) -> None:
        cls._run(["delete-object"], uri, f"Failed to delete object '{uri}'", login=True)

    @classmethod
    def delete_key_and_cert(cls, key_uri: Pkcs11Uri) -> set[Pkcs11ObjectType]:
        """Delete certificate, public and private key of a key if present, and return the
        deleted types."""
        assert key_uri.object is not None
        order = (Pkcs11ObjectType.CERT, Pkcs11ObjectType.PUBLIC, Pkcs11ObjectType.PRIVATE)
        present = set(order) & set(cls.resolve(replace(key_uri, type=None), login=True))
        if not present:
            raise OpensighubError(f"No objects for key '{key_uri}' found on token")
        for obj_type in order:
            if obj_type in present:
                cls.delete_object(replace(key_uri, type=obj_type))
        return present

    @classmethod
    def _list_objects(cls, uri: Pkcs11Uri, login: bool) -> list[Pkcs11Object]:
        result = cls._run(["list-objects"], uri, f"Failed to list objects on '{uri}'", login)
        return cls._decode_objects(result.stdout.decode())

    @staticmethod
    def _encode_key_properties(key_properties: KeyProperties) -> list[str]:
        match key_properties.key_type:
            case KeyType.RSA:
                args = ["--bits", str(key_properties.bits)]
            case KeyType.ECDSA:
                args = ["--curve", str(key_properties.curve)]
            case KeyType.ML_DSA:
                args = ["--parameter-set", P11Kit._PARAMETER_SETS[key_properties.parameter_set]]
        return ["--type", key_properties.key_type, *args]

    @staticmethod
    def _decode_objects(listing: str) -> list[Pkcs11Object]:
        objects = []
        attrs: dict[str, str] = {}
        for line in [*listing.splitlines(), "Object: end"]:
            k, sep, v = line.partition(": ")
            if not sep:
                continue
            k = k.strip()
            v = v.strip()
            if k == "Object":
                if "uri" in attrs:
                    objects.append(Pkcs11Object(uri=Pkcs11Uri.try_parse(attrs.pop("uri")), **attrs))
                attrs.clear()
            elif k in ("uri", "key-type", "label", "id"):
                attrs[k.replace("-", "_")] = v
        return objects

    @staticmethod
    def _run(
        args: Sequence[str], uri: Pkcs11Uri, failure: str, login: bool = False
    ) -> subprocess.CompletedProcess[bytes]:
        """Run p11-kit on uri. With login, log in with the PIN of uri if it provides one."""
        login_args = ["--login"] if login and uri.provides_pin() else []
        try:
            cmd = SecretList(["p11-kit", *args, *login_args, uri.secret_str()])
            result = subprocess.run(
                cmd.unsafe,
                input=uri.pin_source_content() if login else b"",
                capture_output=True,
                check=False,
                start_new_session=True,
            )
        except OSError as e:
            raise OpensighubError(f"{failure}: {e}") from e
        if result.returncode != 0:
            detail = cmd.redact(result.stderr.decode().strip()) or f"exit code {result.returncode}"
            raise OpensighubError(f"{failure}: {detail}")
        if result.stderr:
            logger.debug(cmd.redact(result.stderr.decode().strip()))
        return result


class Swugenerator:
    """Wrap the swugenerator command line tool."""

    class Feature(Enum):
        SIGN_COMMAND = ("sign command", (0, 6))
        OPENSSL_PROVIDER = ("OpenSSL provider", (0, 7))
        MULTIPLE_SIGNERS = ("CMS signing with several signers", (0, 8))
        CMS_DIGEST_SELECTION = ("setting the message digest for CMS signing", (0, 8))

        def __init__(self, description: str, min_version: tuple[int, ...]):
            self.description = description
            self.min_version = min_version

        def __str__(self) -> str:
            return f"{self.description} (>= {'.'.join(map(str, self.min_version))})"

    def __init__(self, executable: Path, version: tuple[int, ...]):
        self.executable = executable
        self.version = version

    @classmethod
    def from_executable(cls, executable: Path) -> Self:
        return cls(executable, cls._detect_version(executable))

    def ensure_features(self, features: list[Feature]) -> None:
        if missing := [feature for feature in features if not self._supports(feature)]:
            required = ", ".join(map(str, missing))
            raise OpensighubError(
                f"swugenerator {'.'.join(map(str, self.version))} does not support {required}"
            )

    def sign(
        self,
        artifact: Path,
        signed_artifact: Path,
        signers: Sequence[tuple[Pkcs11Uri, Path]],
        cms_digest: str,
        intermediates: Path | None = None,
    ) -> None:
        """Sign a swu file with the private key and certificate of each signer.

        Intermediates of all signers are embedded into the CMS structure.
        """
        specs = [["CMS", key_uri.secret_str(), str(cert)] for key_uri, cert in signers]
        if intermediates is not None:
            specs[0] += ["", str(intermediates)]
        cmd = SecretList([str(self.executable)])
        if self._supports(self.Feature.OPENSSL_PROVIDER):
            cmd.extend(["-p", "pkcs11"])
        else:
            cmd.extend(["-g", "pkcs11", "-f", "engine"])
        if self._supports(self.Feature.CMS_DIGEST_SELECTION):
            cmd.extend(["--cms-md", cms_digest])
        else:
            # Default of the OpenSSL engine or provider for RSA and EC.
            assert cms_digest == "sha256"
        for spec in specs:
            cmd.extend(["-k", SecretStr(",").join(spec)])
        cmd.extend(["-o", str(signed_artifact.resolve()), "sign", "-i", str(artifact.resolve())])
        logger.debug("%s", " ".join([str(arg) for arg in cmd]))
        with tempfile.TemporaryDirectory() as tmp_working_dir:
            run_tool(cmd, cwd=tmp_working_dir)

    def _supports(self, feature: Feature) -> bool:
        return self.version >= feature.min_version

    @staticmethod
    def _detect_version(executable: Path) -> tuple[int, ...]:
        try:
            output = subprocess.run(
                [str(executable), "--help"], check=True, capture_output=True, text=True, timeout=30
            ).stdout
            match = re.search(r"^SWU Package Generator .* (\d+(?:\.\d+)*)", output, re.MULTILINE)
            if match is None:
                raise ValueError("no version in help text")
        except FileNotFoundError as e:
            raise OpensighubError(f"{executable} not found") from e
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            raise OpensighubError(f"Failed to get version of {executable}: {e}") from e
        return tuple(int(part) for part in match[1].split("."))
