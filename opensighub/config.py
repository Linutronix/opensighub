# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import logging
import re
from collections.abc import Iterator
from dataclasses import InitVar, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Generic, cast

import yaml
from typing_extensions import TypeVar

from opensighub.util import OpensighubError, Pkcs11Uri

logger = logging.getLogger("opensighub")

# See also
# https://salsa.debian.org/ftp-team/code-signing/-/blob/master/etc/debian-prod.yaml


@dataclass
class PublicKeyCertificate:
    pkcs11_uri: Pkcs11Uri
    cfg_id_init: InitVar[str] = ""
    _id: str = field(default="", compare=False, repr=False, init=False)

    def __post_init__(self, cfg_id_init: str):
        self._id = cfg_id_init

    @classmethod
    def from_dict(cls, cfg_id: str, data: dict):
        return cls(pkcs11_uri=Pkcs11Uri.try_parse(data["pkcs11_uri"]), cfg_id_init=cfg_id)

    def to_dict(self) -> dict:
        return {"pkcs11_uri": str(self.pkcs11_uri)}

    @property
    def cfg_id(self):
        return self._id


@dataclass
class SigningKey:
    """
    Access to private objects require a PIN. To specify a PIN, the  PKCS#11 URI
    may contain
    - pin-source=/some/text/file (recommended):
      Understood by libp11 nad pkcs11-provider. PIN value will be read
      from given text file. The file must not contain a trailing newline.
    - pin-value=plaintextpin
    """

    pkcs11_uri: Pkcs11Uri
    issuer: "SigningKey | None" = None
    cfg_id_init: InitVar[str] = ""
    _id: str = field(default="", compare=False, repr=False, init=False)

    def __post_init__(self, cfg_id_init: str):
        self._id = cfg_id_init

    @classmethod
    def from_dict(cls, cfg_id: str, data: dict, issuer: "SigningKey | None" = None):
        return cls(
            pkcs11_uri=Pkcs11Uri.try_parse(data["pkcs11_uri"]), issuer=issuer, cfg_id_init=cfg_id
        )

    def to_dict(self) -> dict:
        data: dict = {"pkcs11_uri": str(self.pkcs11_uri)}
        if self.issuer is not None:
            data["issuer"] = self.issuer.cfg_id
        return data

    @property
    def cfg_id(self):
        return self._id

    def ancestors(self) -> Iterator["SigningKey"]:
        key = self.issuer
        while key is not None:
            yield key
            key = key.issuer

    def intermediates(self) -> list["SigningKey"]:
        return [key for key in self.ancestors() if key.issuer is not None]


def _parse_signing_keys(data: dict) -> dict[str, SigningKey]:
    keys: dict[str, SigningKey] = {}

    def build(key_id: str, chain: tuple[str, ...]) -> SigningKey:
        if key_id in chain:
            raise OpensighubError(f"Signing key '{key_id}' has a cyclic issuer chain")
        if key_id not in keys:
            issuer_id = data[key_id].get("issuer")
            issuer = None if issuer_id is None else build(issuer_id, (*chain, key_id))
            keys[key_id] = SigningKey.from_dict(key_id, data[key_id], issuer)
        return keys[key_id]

    for key_id in data:
        build(key_id, ())
    return keys


@dataclass
class DebArchiveEntry:
    url: str
    prefix: str | None = None
    suffix: str | None = None
    trusted: bool = False

    def to_dict(self) -> dict:
        data: dict = {"url": self.url}
        if self.prefix is not None:
            data["prefix"] = self.prefix
        if self.suffix is not None:
            data["suffix"] = self.suffix
        if self.trusted:
            data["trusted"] = self.trusted
        return data


@dataclass
class Archive:
    deb: list[DebArchiveEntry]

    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            deb=[
                DebArchiveEntry(
                    deb_dict["url"],
                    deb_dict.get("prefix"),
                    deb_dict.get("suffix"),
                    deb_dict.get("trusted", False),
                )
                for deb_dict in data["deb"]
            ]
        )

    def to_dict(self) -> dict:
        return {"deb": [entry.to_dict() for entry in self.deb]}


@dataclass(frozen=True)
class UefiVariableCfg:
    key: SigningKey | None = None
    attributes: list[str] | None = None
    guid: str | None = None

    @classmethod
    def from_dict(cls, data: dict, keys: dict[str, SigningKey]):
        return cls(
            keys[data["key"]] if "key" in data else None,
            data.get("attributes"),
            data.get("guid"),
        )

    def to_dict(self) -> dict:
        data: dict = {"key": self.key.cfg_id} if self.key is not None else {}
        if self.attributes:
            data["attributes"] = self.attributes
        if self.guid is not None:
            data["guid"] = self.guid
        return data


class SwuCfg:
    key: SigningKey
    attributes: list[str] | None = None


K = TypeVar("K", SigningKey, SigningKey | None, default=SigningKey | None)


class SignerCfg(Generic[K]):
    """Config section of a signer. Its keys are SigningKey | None as loaded from the
    config, and SigningKey once verified."""

    def verified(self) -> "SignerCfg[SigningKey] | None":
        """This section typed with assigned keys if it is valid and complete, None
        otherwise. Checks the section only, not whether it suits a signing job."""
        raise NotImplementedError


@dataclass(frozen=True)
class SwuSigningCfg(SignerCfg[K]):
    key: K

    @classmethod
    def from_dict(cls, data: dict, keys: dict[str, SigningKey]):
        return SwuSigningCfg(key=keys[data["key"]] if "key" in data else None)

    def to_dict(self) -> dict:
        return {"key": self.key.cfg_id} if self.key is not None else {}

    def verified(self) -> "SwuSigningCfg[SigningKey] | None":
        if self.key is None:
            return None
        return cast("SwuSigningCfg[SigningKey]", self)


@dataclass(frozen=True)
class UefiSigningCfg(SignerCfg[K]):
    key: K
    variables: dict[str, UefiVariableCfg] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict, keys: dict[str, SigningKey]):
        variables = {
            k: UefiVariableCfg.from_dict(v or {}, keys)
            for k, v in (data.get("variables") or {}).items()
        }
        return UefiSigningCfg(key=keys[data["key"]] if "key" in data else None, variables=variables)

    def to_dict(self) -> dict:
        data: dict = {"key": self.key.cfg_id} if self.key is not None else {}
        if self.variables:
            data["variables"] = {k: v.to_dict() for k, v in self.variables.items()}
        return data

    def verified(self) -> "UefiSigningCfg[SigningKey] | None":
        if self.key is None:
            return None
        return cast("UefiSigningCfg[SigningKey]", self)


@dataclass(frozen=True)
class LinuxModuleSigningCfg(SignerCfg[K]):
    key: K

    @classmethod
    def from_dict(cls, data: dict, keys: dict[str, SigningKey]):
        return LinuxModuleSigningCfg(key=keys[data["key"]] if "key" in data else None)

    def to_dict(self) -> dict:
        return {"key": self.key.cfg_id} if self.key is not None else {}

    def verified(self) -> "LinuxModuleSigningCfg[SigningKey] | None":
        if self.key is None:
            return None
        return cast("LinuxModuleSigningCfg[SigningKey]", self)


@dataclass(frozen=True)
class Hab4SigningCfg(SignerCfg[K]):
    img_key: K
    csf_key: K
    srk_certificates: list[PublicKeyCertificate] = field(default_factory=list)
    srk_index: int | None = None

    @classmethod
    def from_dict(
        cls,
        data: dict,
        keys: dict[str, SigningKey],
        certs: dict[str, PublicKeyCertificate],
    ):
        return Hab4SigningCfg(
            img_key=keys[data["img_key"]] if "img_key" in data else None,
            csf_key=keys[data["csf_key"]] if "csf_key" in data else None,
            srk_certificates=[certs[cert] for cert in data.get("srk_certificates", [])],
            srk_index=int(data["srk_index"]) if "srk_index" in data else None,
        )

    def to_dict(self) -> dict:
        data: dict = {}
        if self.srk_index is not None:
            data["srk_index"] = self.srk_index
        if self.img_key is not None:
            data["img_key"] = self.img_key.cfg_id
        if self.csf_key is not None:
            data["csf_key"] = self.csf_key.cfg_id
        if self.srk_certificates:
            data["srk_certificates"] = [cert.cfg_id for cert in self.srk_certificates]
        return data

    def verified(self) -> "Hab4SigningCfg[SigningKey] | None":
        if self.img_key is None or self.csf_key is None:
            return None
        return cast("Hab4SigningCfg[SigningKey]", self)


@dataclass(frozen=True)
class RawSigningCfg(SignerCfg[K]):
    key: K
    alg_hash: str | None = None
    padding: str = "pkcs1"
    salt_len: str | None = None
    mgf1_md: str | None = None

    @classmethod
    def from_dict(cls, data: dict, keys: dict[str, "SigningKey"]):
        key = keys[data["key"]] if "key" in data else None
        alg_hash = data.get("hash")

        padding = data.get("padding", "pkcs1").lower()

        salt_len = data.get("saltlen")
        mgf1_md = data.get("mgf1_md")

        if padding == "pss":
            if salt_len is None:
                salt_len = "digest"
        else:
            salt_len = None
            mgf1_md = None

        return RawSigningCfg(
            key=key,
            alg_hash=alg_hash,
            padding=padding,
            salt_len=str(salt_len) if salt_len is not None else None,
            mgf1_md=mgf1_md,
        )

    def to_dict(self) -> dict:
        data: dict = {"key": self.key.cfg_id} if self.key is not None else {}
        data["padding"] = self.padding
        if self.alg_hash is not None:
            data["hash"] = self.alg_hash
        if self.salt_len is not None:
            data["saltlen"] = self.salt_len
        if self.mgf1_md is not None:
            data["mgf1_md"] = self.mgf1_md
        return data

    def verified(self) -> "RawSigningCfg[SigningKey] | None":
        if self.key is None:
            return None
        return cast("RawSigningCfg[SigningKey]", self)


class SignerPath(StrEnum):
    """Signer as named on the command line: path of a key in the signer sections."""

    UEFI = "uefi"
    SWU = "swu"
    KERNEL_MODULES = "kernel_modules"
    HAB4_IMG_KEY = "hab4:img_key"
    HAB4_CSF_KEY = "hab4:csf_key"
    OPTEE_TA = "optee_ta"
    RPI = "rpi"


IDENTIFIER_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
DEFAULT_PROFILE = "default"


def validate_identifier(kind: str, name: str) -> None:
    if not IDENTIFIER_PATTERN.fullmatch(name):
        raise ValueError(f"{kind} '{name}' may only contain letters, digits, '_', '.' and '-'")


def check_profile_name(name: str) -> None:
    if name == DEFAULT_PROFILE:
        raise ValueError(f"profile name '{DEFAULT_PROFILE}' is reserved")
    validate_identifier("profile name", name)


@dataclass(frozen=True)
class QualifiedSignerPath:
    """A signer, optionally of a profile: 'signer' refers to the top level, 'profile/signer'
    to a profile."""

    path: SignerPath
    profile: str | None = None

    @classmethod
    def parse(cls, value: str) -> "QualifiedSignerPath":
        profile, sep, path = value.rpartition("/")
        try:
            signer_path = SignerPath(path)
        except ValueError:
            raise ValueError(f"unknown signer '{path}'") from None
        if not sep:
            return cls(signer_path)
        check_profile_name(profile)
        return cls(signer_path, profile)

    def __str__(self) -> str:
        return f"{self.profile}/{self.path}" if self.profile else str(self.path)


@dataclass
class SignerProfile:
    """Signer configuration for one product, selecting keys from the shared key pool.

    Associated data can appear at top level (default profile), or below 'profiles:'.
    Config.active_profile selects the current profile view.
    """

    uefi: UefiSigningCfg | None = None
    swu: SwuSigningCfg | None = None
    kernel_modules: LinuxModuleSigningCfg | None = None
    hab4: Hab4SigningCfg | None = None
    optee_ta: RawSigningCfg | None = None
    rpi: RawSigningCfg | None = None

    @classmethod
    def from_dict(
        cls,
        data: dict,
        signing_keys: dict[str, SigningKey],
        trusted_certificates: dict[str, PublicKeyCertificate],
    ):
        data = {k: v or {} for k, v in data.items()}
        uefi_cfg = UefiSigningCfg.from_dict(data["uefi"], signing_keys) if "uefi" in data else None
        swu_cfg = SwuSigningCfg.from_dict(data["swu"], signing_keys) if "swu" in data else None
        kernel_modules_cfg = (
            LinuxModuleSigningCfg.from_dict(data["kernel_modules"], signing_keys)
            if "kernel_modules" in data
            else None
        )
        hab4_cfg = (
            Hab4SigningCfg.from_dict(data["hab4"], signing_keys, trusted_certificates)
            if "hab4" in data
            else None
        )
        optee_ta_cfg = (
            RawSigningCfg.from_dict(data["optee_ta"], signing_keys) if "optee_ta" in data else None
        )
        rpi_cfg = RawSigningCfg.from_dict(data["rpi"], signing_keys) if "rpi" in data else None
        return cls(
            uefi=uefi_cfg,
            swu=swu_cfg,
            kernel_modules=kernel_modules_cfg,
            hab4=hab4_cfg,
            optee_ta=optee_ta_cfg,
            rpi=rpi_cfg,
        )

    def to_dict(self) -> dict:
        data: dict = {}
        if self.uefi:
            data["uefi"] = self.uefi.to_dict()
        if self.swu:
            data["swu"] = self.swu.to_dict()
        if self.kernel_modules:
            data["kernel_modules"] = self.kernel_modules.to_dict()
        if self.hab4:
            data["hab4"] = self.hab4.to_dict()
        if self.optee_ta:
            data["optee_ta"] = self.optee_ta.to_dict()
        if self.rpi:
            data["rpi"] = self.rpi.to_dict()
        return data

    def set_key_for_signer(self, signer_path: SignerPath, key: SigningKey) -> None:
        match signer_path:
            case SignerPath.HAB4_IMG_KEY:
                self.hab4 = (
                    replace(self.hab4, img_key=key)
                    if self.hab4
                    else Hab4SigningCfg(img_key=key, csf_key=None)
                )
            case SignerPath.HAB4_CSF_KEY:
                self.hab4 = (
                    replace(self.hab4, csf_key=key)
                    if self.hab4
                    else Hab4SigningCfg(img_key=None, csf_key=key)
                )
            case SignerPath.OPTEE_TA:
                self.optee_ta = (
                    replace(self.optee_ta, key=key) if self.optee_ta else RawSigningCfg(key=key)
                )
            case SignerPath.RPI:
                self.rpi = replace(self.rpi, key=key) if self.rpi else RawSigningCfg(key=key)
            case SignerPath.UEFI:
                self.uefi = replace(self.uefi, key=key) if self.uefi else UefiSigningCfg(key=key)
            case SignerPath.SWU:
                self.swu = replace(self.swu, key=key) if self.swu else SwuSigningCfg(key=key)
            case SignerPath.KERNEL_MODULES:
                self.kernel_modules = (
                    replace(self.kernel_modules, key=key)
                    if self.kernel_modules
                    else LinuxModuleSigningCfg(key=key)
                )

    def key_for_signer(self, signer_path: SignerPath) -> SigningKey | None:
        match signer_path:
            case SignerPath.HAB4_IMG_KEY:
                return self.hab4.img_key if self.hab4 else None
            case SignerPath.HAB4_CSF_KEY:
                return self.hab4.csf_key if self.hab4 else None
            case SignerPath.OPTEE_TA:
                return self.optee_ta.key if self.optee_ta else None
            case SignerPath.RPI:
                return self.rpi.key if self.rpi else None
            case SignerPath.UEFI:
                return self.uefi.key if self.uefi else None
            case SignerPath.SWU:
                return self.swu.key if self.swu else None
            case SignerPath.KERNEL_MODULES:
                return self.kernel_modules.key if self.kernel_modules else None

    def unassign_signer(self, signer_path: SignerPath) -> None:
        """Remove key reference from a signer."""
        match signer_path:
            case SignerPath.HAB4_IMG_KEY if self.hab4:
                self.hab4 = replace(self.hab4, img_key=None)
            case SignerPath.HAB4_CSF_KEY if self.hab4:
                self.hab4 = replace(self.hab4, csf_key=None)
            case SignerPath.OPTEE_TA if self.optee_ta:
                self.optee_ta = replace(self.optee_ta, key=None)
            case SignerPath.RPI if self.rpi:
                self.rpi = replace(self.rpi, key=None)
            case SignerPath.UEFI if self.uefi:
                self.uefi = replace(self.uefi, key=None)
            case SignerPath.SWU if self.swu:
                self.swu = replace(self.swu, key=None)
            case SignerPath.KERNEL_MODULES if self.kernel_modules:
                self.kernel_modules = replace(self.kernel_modules, key=None)

    def remove_signing_key(self, key_id: str) -> None:
        """Remove signign key and delete references."""
        for signer_path in SignerPath:
            key = self.key_for_signer(signer_path)
            if key is not None and key.cfg_id == key_id:
                self.unassign_signer(signer_path)
        if self.uefi is not None:
            variables = {
                name: replace(var, key=None)
                if var.key is not None and var.key.cfg_id == key_id
                else var
                for name, var in self.uefi.variables.items()
            }
            self.uefi = replace(self.uefi, variables=variables)


@dataclass
class Config:
    """Keys and certificates shared by all profiles, plus the signer profiles.

    Signer sections at top level form the default profile, those below 'profiles:'
    named ones. The signer properties refer to the active profile.
    """

    archives: dict[str, Archive]
    archive_keyring: Path | None
    log_level: int
    signing_keys: dict[str, SigningKey]
    trusted_certificates: dict[str, PublicKeyCertificate]
    default_profile: SignerProfile = field(default_factory=SignerProfile)
    profiles: dict[str, SignerProfile] = field(default_factory=dict)
    active_profile: str | None = field(default=None, compare=False)
    _source: Path | None = field(default=None, compare=False, repr=False)
    saved_digest: str | None = field(default=None, init=False, compare=False, repr=False)

    @classmethod
    def from_dict(cls, data: dict, source: Path | None = None):
        location = f" in {source}" if source else ""
        try:
            config = cls._create_from_dict(data, source)
        except KeyError as e:
            raise OpensighubError(f"Config entry {e} missing or unknown{location}") from e
        except ValueError as e:
            raise OpensighubError(f"Invalid config{location}: {e}") from e
        return config

    @classmethod
    def _create_from_dict(cls, data: dict, source: Path | None):
        if (log_level_str := data.get("log-level")) is not None:
            log_level = logging.getLevelNamesMapping().get(log_level_str)
            if not log_level:
                logger.warning("unknown log level in config, setting to INFO")
                log_level = logging.INFO
        else:
            log_level = logging.INFO
        archives = {k: Archive.from_dict(v) for k, v in (data.get("archives") or {}).items()}
        signing_keys = _parse_signing_keys(data.get("signing-keys") or {})
        trusted_certificates = {
            k: PublicKeyCertificate.from_dict(k, v)
            for k, v in (data.get("trusted-certificates") or {}).items()
        }
        for key_id in signing_keys:
            validate_identifier("key ID", key_id)
        profiles_data = data.get("profiles") or {}
        for name in profiles_data:
            check_profile_name(name)
        return cls(
            archives=archives,
            archive_keyring=Path(data["archive-keyring"]) if "archive-keyring" in data else None,
            log_level=log_level,
            signing_keys=signing_keys,
            trusted_certificates=trusted_certificates,
            default_profile=SignerProfile.from_dict(data, signing_keys, trusted_certificates),
            profiles={
                name: SignerProfile.from_dict(p or {}, signing_keys, trusted_certificates)
                for name, p in profiles_data.items()
            },
            _source=source,
        )

    def to_dict(self) -> dict:
        data: dict = {
            "log-level": logging.getLevelName(self.log_level),
            "signing-keys": {kid: key.to_dict() for kid, key in self.signing_keys.items()},
        }
        if self.archives:
            data["archives"] = {name: a.to_dict() for name, a in self.archives.items()}
        if self.archive_keyring is not None:
            data["archive-keyring"] = str(self.archive_keyring)
        if self.trusted_certificates:
            data["trusted-certificates"] = {
                cid: cert.to_dict() for cid, cert in self.trusted_certificates.items()
            }
        data.update(self.default_profile.to_dict())
        if self.profiles:
            data["profiles"] = {name: p.to_dict() for name, p in self.profiles.items()}
        return data

    def signer_profile(self, name: str | None) -> SignerProfile:
        """Return the named profile, or the default profile for None."""
        if name is None:
            return self.default_profile
        if name not in self.profiles:
            location = f" in {self._source}" if self._source else ""
            raise OpensighubError(f"Profile '{name}' not defined{location}")
        return self.profiles[name]

    def add_profile(self, name: str) -> None:
        self.profiles.setdefault(name, SignerProfile())

    def select_profile(self, name: str | None) -> None:
        self.signer_profile(name)
        self.active_profile = name

    @property
    def profile(self) -> SignerProfile:
        return self.signer_profile(self.active_profile)

    @property
    def profile_name(self) -> str:
        return self.active_profile or "default"

    @property
    def uefi(self) -> UefiSigningCfg | None:
        return self.profile.uefi

    @property
    def swu(self) -> SwuSigningCfg | None:
        return self.profile.swu

    @property
    def kernel_modules(self) -> LinuxModuleSigningCfg | None:
        return self.profile.kernel_modules

    @property
    def hab4(self) -> Hab4SigningCfg | None:
        return self.profile.hab4

    @property
    def optee_ta(self) -> RawSigningCfg | None:
        return self.profile.optee_ta

    @property
    def rpi(self) -> RawSigningCfg | None:
        return self.profile.rpi

    @property
    def digest(self) -> str:
        return hashlib.sha256(self._serialize().encode()).hexdigest()

    def _serialize(self) -> str:
        return yaml.safe_dump(self.to_dict(), sort_keys=False)

    def save(self) -> None:
        if self._source is None:
            raise OpensighubError("Config has no source path to save to")
        self._source.parent.mkdir(parents=True, exist_ok=True)
        data = self._serialize()
        self._source.write_text(data)
        self.saved_digest = hashlib.sha256(data.encode()).hexdigest()

    def add_signing_key(
        self, key_id: str, pkcs11_uri: Pkcs11Uri, issuer: str | None = None
    ) -> None:
        if issuer is not None and issuer not in self.signing_keys:
            raise OpensighubError(f"Unknown signing key '{issuer}'")
        self.signing_keys[key_id] = SigningKey(
            pkcs11_uri=pkcs11_uri,
            issuer=self.signing_keys[issuer] if issuer is not None else None,
            cfg_id_init=key_id,
        )

    def issued_by(self, key_id: str) -> list[str]:
        return [
            subject
            for subject, key in self.signing_keys.items()
            if key.issuer is not None and key.issuer.cfg_id == key_id
        ]

    def set_key_for_signer(self, signer: QualifiedSignerPath, key_id: str) -> None:
        if key_id not in self.signing_keys:
            raise OpensighubError(f"Unknown signing key '{key_id}'")
        profile = self.signer_profile(signer.profile)
        profile.set_key_for_signer(signer.path, self.signing_keys[key_id])

    def remove_signing_key(self, key_id: str) -> None:
        if key_id not in self.signing_keys:
            raise OpensighubError(f"Unknown signing key '{key_id}'")
        if issued := self.issued_by(key_id):
            raise OpensighubError(f"Signing key '{key_id}' required by {', '.join(issued)}")
        for profile in (self.default_profile, *self.profiles.values()):
            profile.remove_signing_key(key_id)
        del self.signing_keys[key_id]
