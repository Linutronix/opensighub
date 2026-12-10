# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import logging
import re
import shutil
import string
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass, field, fields, replace
from datetime import datetime
from enum import Enum, StrEnum, auto
from pathlib import Path
from typing import Any, ClassVar, Self
from urllib.parse import quote, unquote, unquote_to_bytes

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from opensighub.secret import SecretList, SecretStr

logger = logging.getLogger("opensighub")


class OpensighubError(Exception):
    """Expected failure that aborts opensighub with a plain error message instead
    of a traceback; translated into one at the CLI entry point."""


def missing_tools(*tools: str) -> list[str]:
    return [tool for tool in tools if shutil.which(tool) is None]


def raise_if_tool_missing(*tools: str) -> None:
    if missing := missing_tools(*tools):
        raise OpensighubError(f"{', '.join(missing)} not installed in PATH")


def run_tool(cmd: SecretList | Sequence[str], **kwargs) -> None:
    """Run an external tool, raising OpensighubError on failure.

    The tool's stderr is passed on with secrets of cmd masked. Neither the command line nor
    secrets end up in tracebacks or messages.
    """
    secret_cmd = cmd if isinstance(cmd, SecretList) else SecretList(cmd)
    name = Path(secret_cmd[0]).name
    if name.startswith("python") and len(secret_cmd) > 1:
        name = Path(secret_cmd[1]).name
    try:
        result = subprocess.run(secret_cmd.unsafe, check=False, stderr=subprocess.PIPE, **kwargs)
    except OSError as e:
        raise OpensighubError(f"{name} failed: {e}") from e
    if result.stderr:
        sys.stderr.write(secret_cmd.redact(result.stderr.decode(errors="replace")))
        sys.stderr.flush()
    if result.returncode != 0:
        raise OpensighubError(f"{name} failed with exit code {result.returncode}")


class Pkcs11ObjectType(StrEnum):
    """Object class as named by the type attribute of a PKCS#11 URI (RFC 7512)."""

    PUBLIC = "public"
    PRIVATE = "private"
    CERT = "cert"
    SECRET_KEY = "secret-key"
    DATA = "data"


class Pkcs11AttrCodec(Enum):
    """Value syntax of a PKCS#11 URI attribute, following the RFC 7512 ABNF."""

    TEXT = auto()
    BINARY = auto()
    DECIMAL = auto()
    VERSION = auto()
    OBJECT_TYPE = auto()
    SECRET = auto()

    @property
    def grammar(self) -> str | None:
        match self:
            case Pkcs11AttrCodec.DECIMAL:
                return r"[0-9]+"
            case Pkcs11AttrCodec.VERSION:
                return r"[0-9]+(?:\.[0-9]+)?"
            case Pkcs11AttrCodec.OBJECT_TYPE:
                return "|".join(Pkcs11ObjectType)
            case _:
                return None

    def decode(self, value: str) -> Any:
        match self:
            case Pkcs11AttrCodec.BINARY:
                return unquote_to_bytes(value)
            case Pkcs11AttrCodec.DECIMAL:
                return int(value)
            case Pkcs11AttrCodec.OBJECT_TYPE:
                return Pkcs11ObjectType(value)
            case Pkcs11AttrCodec.SECRET:
                return SecretStr(unquote(value, errors="strict"), masked="***")
            case _:
                return unquote(value, errors="strict")

    def encode(self, value: Any, unencoded_chars: str) -> str:
        match self:
            case Pkcs11AttrCodec.BINARY:
                return "".join(f"%{b:02X}" for b in value)
            case Pkcs11AttrCodec.DECIMAL:
                return str(value)
            case Pkcs11AttrCodec.SECRET:
                return SecretStr(quote(value.unsafe, safe=unencoded_chars), masked="***")
            case _:
                return quote(value, safe=unencoded_chars)

    def attr(self) -> Any:
        return field(default=None, metadata={"codec": self})


@dataclass(frozen=True)
class Pkcs11UriAttrs:
    """Attributes of a PKCS#11 URI path or query, joined by separator."""

    # all characters except unencoded_chars are percent-encoded in a value
    unreserved_chars: ClassVar[str] = string.ascii_letters + string.digits + "-._~"
    separator: ClassVar[str]
    unencoded_chars: ClassVar[str]
    value_pattern: ClassVar[re.Pattern]

    @classmethod
    def _parse_attrs(cls, part: str) -> dict[str, Any]:
        attr_fields = {f.name.replace("_", "-"): f for f in fields(cls) if "codec" in f.metadata}
        attrs: dict[str, Any] = {}
        if not part:
            return attrs
        for attr in part.split(cls.separator):
            name, eq, value = attr.partition("=")
            if not eq:
                raise ValueError(f"PKCS#11 URI attribute '{attr}' has no value")
            attr_field = attr_fields.get(name)
            if attr_field is None:
                raise ValueError(f"unsupported PKCS#11 URI attribute '{name}'")
            if attr_field.name in attrs:
                raise ValueError(f"duplicate PKCS#11 URI attribute '{name}'")
            codec: Pkcs11AttrCodec = attr_field.metadata["codec"]
            if not cls.value_pattern.fullmatch(value) or (
                codec.grammar is not None and not re.fullmatch(codec.grammar, value)
            ):
                raise ValueError(f"invalid value for PKCS#11 URI attribute '{name}'")
            try:
                attrs[attr_field.name] = codec.decode(value)
            except UnicodeDecodeError as e:
                raise ValueError(f"PKCS#11 URI attribute '{name}' is not valid UTF-8") from e
        return attrs

    def _format_attrs(self) -> list[str]:
        return [
            f.name.replace("_", "-") + "=" + f.metadata["codec"].encode(value, self.unencoded_chars)
            for f in fields(self)
            if "codec" in f.metadata and (value := getattr(self, f.name)) is not None
        ]


@dataclass(frozen=True)
class Pkcs11UriQattr(Pkcs11UriAttrs):
    separator = "&"
    unencoded_chars = Pkcs11UriAttrs.unreserved_chars + ":[]@!$'()*+,=/?|"
    value_pattern = re.compile(rf"(?:[{re.escape(unencoded_chars)}]|%[0-9a-fA-F]{{2}})*")

    pin_source: str | None = Pkcs11AttrCodec.TEXT.attr()
    pin_value: SecretStr | None = Pkcs11AttrCodec.SECRET.attr()
    module_name: str | None = Pkcs11AttrCodec.TEXT.attr()
    module_path: str | None = Pkcs11AttrCodec.TEXT.attr()


@dataclass(frozen=True)
class Pkcs11Uri(Pkcs11UriAttrs):
    """PKCS#11 URI with attribute values in their decoded Python representation.

    Values are percent-decoded by try_parse() and percent-encoded by __str__().

    See also
    https://www.rfc-editor.org/rfc/rfc3986
    https://www.rfc-editor.org/rfc/rfc7512.html
    """

    separator = ";"
    unencoded_chars = Pkcs11UriAttrs.unreserved_chars + ":[]@!$'()*+,=&"
    value_pattern = re.compile(rf"(?:[{re.escape(unencoded_chars)}]|%[0-9a-fA-F]{{2}})*")

    token: str | None = Pkcs11AttrCodec.TEXT.attr()
    manufacturer: str | None = Pkcs11AttrCodec.TEXT.attr()
    serial: str | None = Pkcs11AttrCodec.TEXT.attr()
    model: str | None = Pkcs11AttrCodec.TEXT.attr()
    library_manufacturer: str | None = Pkcs11AttrCodec.TEXT.attr()
    library_description: str | None = Pkcs11AttrCodec.TEXT.attr()
    library_version: str | None = Pkcs11AttrCodec.VERSION.attr()
    object: str | None = Pkcs11AttrCodec.TEXT.attr()  # CKA_LABEL in PKCS #11 API
    type: Pkcs11ObjectType | None = Pkcs11AttrCodec.OBJECT_TYPE.attr()
    id: bytes | None = Pkcs11AttrCodec.BINARY.attr()  # CKA_ID in PKCS #11 API
    slot_description: str | None = Pkcs11AttrCodec.TEXT.attr()
    slot_manufacturer: str | None = Pkcs11AttrCodec.TEXT.attr()
    slot_id: int | None = Pkcs11AttrCodec.DECIMAL.attr()
    qattr: Pkcs11UriQattr | None = None

    @classmethod
    def try_parse(cls, uri: str) -> "Pkcs11Uri":
        """Decompose a PKCS#11 URI string into a structured Python type."""
        scheme, colon, rest = uri.partition(":")
        if not colon or scheme.lower() != "pkcs11":
            raise ValueError("Not a PKCS #11 URI")
        if "#" in rest:
            raise ValueError("PKCS#11 URI must not contain a fragment")
        path, _, query = rest.partition("?")
        path_vals = cls._parse_attrs(path)
        query_vals = Pkcs11UriQattr._parse_attrs(query)
        return cls(**path_vals, qattr=Pkcs11UriQattr(**query_vals) if query_vals else None)

    def to_private_cert_pair(self):
        return replace(self, type=Pkcs11ObjectType.PRIVATE), replace(
            self, type=Pkcs11ObjectType.CERT
        )

    def to_private_pubkey(self):
        return replace(self, type=Pkcs11ObjectType.PRIVATE), replace(
            self, type=Pkcs11ObjectType.PUBLIC
        )

    def pin_source_content(self) -> bytes:
        if self.qattr is not None and self.qattr.pin_source is not None:
            pin_file = Path(self.qattr.pin_source.removeprefix("file:"))
            return (pin_file.read_text() + "\n").encode()
        return b""

    def provides_pin(self) -> bool:
        return self.qattr is not None and (
            self.qattr.pin_source is not None or self.qattr.pin_value is not None
        )

    def __str__(self) -> str:
        return str(self.secret_str())

    def secret_str(self) -> SecretStr:
        """The URI with pin-value masked, and in full through unsafe."""
        uri = "pkcs11:" + SecretStr(";").join(self._format_attrs())
        if self.qattr is not None and (query := self.qattr._format_attrs()):
            uri += "?" + SecretStr("&").join(query)
        return uri


@dataclass
class Pkcs11Object:
    uri: Pkcs11Uri
    label: str | None = None
    id: str | None = None
    key_type: str | None = None


@dataclass
class Subject:
    country: str | None = None
    state_or_province: str | None = None
    locality: str | None = None
    organization: str | None = None
    organizational_unit: str | None = None
    common_name: str | None = None
    email_address: str | None = None


class KeyType(StrEnum):
    RSA = "rsa"
    ECDSA = "ecdsa"
    ML_DSA = "ml-dsa"


class MlDsaParameterSet(StrEnum):
    """Parameter sets of ML-DSA, FIPS 204 section 4."""

    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    ML_DSA_87 = "ML-DSA-87"


@dataclass
class KeyProperties:
    key_type: KeyType = KeyType.RSA
    bits: int | None = 4096
    curve: str | None = None
    parameter_set: MlDsaParameterSet = MlDsaParameterSet.ML_DSA_87


@dataclass(frozen=True)
class BasicConstraints:
    """basicConstraints extension, RFC 5280 4.2.1.9."""

    ca: bool = False
    pathlen: int | None = None

    def __post_init__(self):
        if self.pathlen is not None and not self.ca:
            raise OpensighubError("pathlen is only valid for a CA certificate")

    def fits_in_pathlen_of(self, issuer: Self) -> bool:
        """pathlen None imposes no limit."""
        if not self.ca or issuer.pathlen is None:
            return True
        return self.pathlen is not None and self.pathlen < issuer.pathlen


@dataclass
class X509Info:
    serial: str
    subject: str
    not_before: datetime
    not_after: datetime
    basic_constraints: BasicConstraints

    @classmethod
    def from_file(cls, cert: Path) -> "X509Info":
        return cls.from_bytes(cert.read_bytes(), str(cert))

    @classmethod
    def from_bytes(cls, data: bytes, source: str) -> "X509Info":
        c = x509_load(data, source)
        serial = f"{c.serial_number:X}"
        try:
            bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
            basic_constraints = BasicConstraints(ca=bc.ca, pathlen=bc.path_length)
        except x509.ExtensionNotFound:
            basic_constraints = BasicConstraints()
        return cls(
            serial=serial.zfill(len(serial) + len(serial) % 2),
            subject="".join(
                f"/{a.rfc4514_string({NameOID.EMAIL_ADDRESS: 'emailAddress'})}" for a in c.subject
            ),
            not_before=c.not_valid_before_utc,
            not_after=c.not_valid_after_utc,
            basic_constraints=basic_constraints,
        )


class KeyStatus(StrEnum):
    OFFLINE = "offline"
    AVAILABLE = "available"
    LOGIN_REQUIRED = "loginrequired"


def x509_issued_by(cert: Path, issuer_cert: Path) -> bool:
    try:
        x509_load(cert.read_bytes(), str(cert)).verify_directly_issued_by(
            x509_load(issuer_cert.read_bytes(), str(issuer_cert))
        )
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


KEY_TYPE_BY_SPKI_OID = {
    "1.2.840.113549.1.1.1": KeyType.RSA,
    "1.2.840.113549.1.1.10": KeyType.RSA,
    "1.2.840.10045.2.1": KeyType.ECDSA,
    "2.16.840.1.101.3.4.3.17": KeyType.ML_DSA,
    "2.16.840.1.101.3.4.3.18": KeyType.ML_DSA,
    "2.16.840.1.101.3.4.3.19": KeyType.ML_DSA,
}


def x509_key_type(cert: Path) -> KeyType:
    oid = x509_load(cert.read_bytes(), str(cert)).public_key_algorithm_oid.dotted_string
    if oid not in KEY_TYPE_BY_SPKI_OID:
        raise OpensighubError(f"Unsupported key type {oid} in certificate '{cert}'")
    return KEY_TYPE_BY_SPKI_OID[oid]


def x509_load(data: bytes, source: str) -> x509.Certificate:
    is_pem = b"-----BEGIN CERTIFICATE-----" in data
    try:
        if is_pem:
            return x509.load_pem_x509_certificate(data)
        return x509.load_der_x509_certificate(data)
    except ValueError as e:
        raise OpensighubError(f"'{source}' is not a PEM or DER encoded certificate") from e


def x509_cert_pubkey_hash(cert_path: Path) -> str:
    spki = (
        x509_load(cert_path.read_bytes(), str(cert_path))
        .public_key()
        .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )
    return hashlib.sha256(spki).hexdigest()
