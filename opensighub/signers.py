# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import hashlib
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass
from multiprocessing import Pool
from pathlib import Path
from typing import IO, ClassVar, Protocol, Self, TypeVar

from opensighub.config import (
    Config,
    Hab4SigningCfg,
    LinuxModuleSigningCfg,
    RawSigningCfg,
    SignerPath,
    SigningKey,
    SwuSigningCfg,
    UefiSigningCfg,
)
from opensighub.publicobjects import PublicObjectCache
from opensighub.secret import SecretList, SecretStr
from opensighub.tools import OpenSSL
from opensighub.util import (
    OpensighubError,
    raise_if_tool_missing,
)

logger = logging.getLogger("opensighub")


def confirm_yn(question: str, refusal: str, force: bool) -> None:
    """Ask a y/n question on a terminal unless forced. Without a terminal, refuse."""
    if force:
        return
    if sys.stdin.isatty() and sys.stdout.isatty():
        try:
            answer = input(f"opensighub: {question} (y/n)? ")
        except EOFError:
            answer = ""
        if answer.strip().lower() == "y":
            return
    raise OpensighubError(refusal)


def confirm_overwrite(path: Path | str, force_overwrite: bool) -> None:
    confirm_yn(
        f"overwrite '{path}'",
        f"Not overwriting '{path}'. Pass different --output or -y/--yes.",
        force_overwrite,
    )


class Signer(Protocol):
    def validate(self) -> None:
        """Validate system and configuration early."""


S = TypeVar("S", bound=Signer)
T = TypeVar("T")


class UefiSign:
    def __init__(
        self,
        public_objects: PublicObjectCache,
        config: UefiSigningCfg[SigningKey],
        force_overwrite: bool = False,
    ):
        self.public_objects: PublicObjectCache = public_objects
        self.config = config
        self.force_overwrite = force_overwrite

    @classmethod
    def from_config(
        cls,
        public_objects: PublicObjectCache,
        config: UefiSigningCfg | None,
        force_overwrite: bool = False,
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        signer = cls(public_objects, verified, force_overwrite)
        signer.validate()
        return signer

    def validate(self) -> None:
        raise_if_tool_missing("sbsign")

    def validate_job(self, artifact: Path, signed_artifact: Path, detached: bool) -> None:
        if artifact.resolve() == signed_artifact.resolve():
            if detached:
                print(
                    f"Warning: '{signed_artifact}' will be overwritten by its own detached "
                    "signature. Consider passing a different --output.",
                    file=sys.stderr,
                )
            confirm_overwrite(signed_artifact, self.force_overwrite)

    def sign(self, artifact: Path, signed_artifact: Path, detached: bool = True):
        """Sign (U)EFI PE/Coff binaries with sbsign."""
        artifact = Path(artifact).resolve()
        signed_artifact = Path(signed_artifact).resolve()
        key_uri = self.config.key.pkcs11_uri
        key_uri, cert_uri = key_uri.to_private_cert_pair()
        certificate_file = self.public_objects[cert_uri]
        intermediates = [k.pkcs11_uri for k in self.config.key.intermediates()]
        cmd = SecretList(["sbsign"])
        if detached:
            cmd.append("--detached")
        cmd.extend(
            [
                "--engine",
                "pkcs11",
                "--key",
                key_uri.secret_str(),
                "--cert",
                str(certificate_file),
                *(
                    ["--addcert", str(self.public_objects.certificate_bundle(intermediates))]
                    if intermediates
                    else []
                ),
                "--output",
                str(signed_artifact),
                str(artifact),
            ]
        )
        logger.info("Sign UEFI binary %s", artifact)
        logger.debug("%s", " ".join([str(arg) for arg in cmd]))
        with tempfile.TemporaryDirectory() as tmp_working_dir:
            returncode = subprocess.call(cmd.unsafe, cwd=tmp_working_dir)
            if returncode != 0:
                raise OpensighubError(f"sbsign failed with exit code {returncode}")


class SwuSign:
    def __init__(self, public_objects: PublicObjectCache, config: SwuSigningCfg[SigningKey]):
        self.public_objects: PublicObjectCache = public_objects
        self.config = config

    @classmethod
    def from_config(
        cls, public_objects: PublicObjectCache, config: SwuSigningCfg | None
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        signer = cls(public_objects, verified)
        signer.validate()
        return signer

    def validate(self) -> None:
        raise_if_tool_missing("swugenerator")

    def validate_job(self, artifact: Path, signed_artifact: Path) -> None:
        if artifact.resolve() == signed_artifact.resolve():
            raise OpensighubError(
                f"swusign cannot sign {signed_artifact} in place. Pass a different --output."
            )

    def sign(self, artifact: Path, signed_artifact: Path, detached: bool = True):
        """Sign swu file"""
        signed_artifact.parent.mkdir(parents=True, exist_ok=True)
        key_uri = self.config.key.pkcs11_uri
        key_uri, cert_uri = key_uri.to_private_cert_pair()
        certificate_file = self.public_objects[cert_uri]
        intermediates = [k.pkcs11_uri for k in self.config.key.intermediates()]
        sign_spec = [
            "CMS",
            key_uri.secret_str(),
            str(certificate_file),
            *(
                ["", str(self.public_objects.certificate_bundle(intermediates))]
                if intermediates
                else []
            ),
        ]
        cmd = SecretList(
            [
                "swugenerator",
                "-g",
                "pkcs11",
                "-f",
                "engine",
                "-k",
                SecretStr(",").join(sign_spec),
                "-o",
                str(signed_artifact.resolve()),
                "sign",
                "-i",
                str(artifact.resolve()),
            ]
        )
        logger.info("Signing swu file %s", artifact)
        logger.debug("%s", " ".join([str(arg) for arg in cmd]))
        with tempfile.TemporaryDirectory() as tmp_working_dir:
            returncode = subprocess.call(cmd.unsafe, cwd=tmp_working_dir)
            if returncode != 0:
                raise OpensighubError(f"swugenerator failed with exit code {returncode}")


class UefiVariableSign:
    def __init__(self, public_objects: PublicObjectCache, config: UefiSigningCfg[SigningKey]):
        self.public_objects: PublicObjectCache = public_objects
        self.config = config

    @classmethod
    def from_config(
        cls, public_objects: PublicObjectCache, config: UefiSigningCfg | None
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        signer = cls(public_objects, verified)
        signer.validate()
        return signer

    def validate(self) -> None:
        raise_if_tool_missing("sbvarsign")

    def validate_job(self, variable_name: str) -> None:
        key = self.config.key
        if key.issuer is None or not key.intermediates():
            return
        if variable_name in ("PK", "KEK"):
            trust = f"'{key.cfg_id}' is enrolled in PK"
        elif variable_name in ("db", "dbx", "dbt", "dbr"):
            trust = f"'{key.cfg_id}' is enrolled in PK or '{key.issuer.cfg_id}' is enrolled in KEK"
        else:
            return
        logger.warning(f"sbvarsign cannot embed intermediate certificates. Ensure {trust}.")

    def sign(self, artifact: Path, signed_artifact: Path, variable_name: str):
        """Sign arbitrary data blob as UEFI authenticated variable with sbvarsign.

        UEFI standardizes flexible key/value storage by means of EFI variables, where
        - the key is a simple string name, optionally scoped with a 16 byte GUID, and
        - the value can be an arbitrary blob.

        config may define a GUID. If no GUID is provided by config, the default GUID for "db" and "dbx" is
        EFI_IMAGE_SECURITY_DATABASE_GUID. For other variables, the default GUID is EFI_GLOBAL_VARIABLE as guid.

        config may define attributes for access and storage policy of the variable.

        Output of the signing process is a file consisting of attributes, authentication descriptor with signature
        and the data itself.
        """
        key_uri = self.config.key.pkcs11_uri
        key_uri, cert_uri = key_uri.to_private_cert_pair()
        certificate_file = self.public_objects[cert_uri]

        cmd = SecretList(["sbvarsign"])
        attr_cmd_arg = []
        guid_cmd_arg = []
        if variable_name in self.config.variables:
            if (attributes := self.config.variables[variable_name].attributes) is not None:
                attr_cmd_arg = ["--attr", ",".join(attributes)]
            if (guid := self.config.variables[variable_name].guid) is not None:
                guid_cmd_arg = ["--guid", guid]
        cmd.extend(
            [
                "--engine",
                "pkcs11",
                "--key",
                key_uri.secret_str(),
                "--cert",
                str(certificate_file),
                *attr_cmd_arg,
                *guid_cmd_arg,
                "--output",
                str(signed_artifact),
                variable_name,
                str(artifact),
            ]
        )
        logger.info("Sign data blob %s to UEFI authenticated variable %s", artifact, variable_name)
        logger.debug("%s", " ".join([str(arg) for arg in cmd]))
        returncode = subprocess.call(cmd.unsafe)
        if returncode != 0:
            raise OpensighubError(f"sbvarsign failed with exit code {returncode}")


class LinuxModuleSign:
    def __init__(
        self, public_objects: PublicObjectCache, config: LinuxModuleSigningCfg[SigningKey]
    ):
        self.public_objects: PublicObjectCache = public_objects
        self.config = config

    @classmethod
    def from_config(
        cls, public_objects: PublicObjectCache, config: LinuxModuleSigningCfg | None
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        signer = cls(public_objects, verified)
        signer.validate()
        return signer

    def validate(self) -> None:
        raise_if_tool_missing("sign-file")
        key = self.config.key
        if key.issuer is not None and key.intermediates():
            logger.warning(
                f"sign-file cannot embed intermediate certificates. The kernel must trust "
                f"'{key.cfg_id}' directly."
            )

    def sign(self, artifact: Path, signed_artifact: Path, detached: bool = True):
        """Sign a Linux Kernel module (*.ko) with sign-file.

        artifact: Linux kernel loadable module (.ko)
        signed_artifact: Detached signature file if detached is True, otherwise signed .ko file.
        detached: If True, don't append signature to .ko file but store separately

        For further information see
        https://docs.kernel.org/admin-guide/module-signing.html
        """
        key_uri = self.config.key.pkcs11_uri
        key_uri, cert_uri = key_uri.to_private_cert_pair()
        certificate_file = self.public_objects[cert_uri]
        with tempfile.TemporaryDirectory() as tmp_dir_name:
            artifact_copy = Path(tmp_dir_name) / "module.ko"
            move_detached_signature = None
            shutil.copyfile(artifact, artifact_copy)
            cmd = SecretList(["sign-file"])
            if detached:
                cmd.append("-d")
            cmd.extend(["sha512", key_uri.secret_str(), str(certificate_file), str(artifact_copy)])
            if not detached:
                # custom destination is only supported for non-detached
                cmd.append(str(signed_artifact))
            else:
                move_detached_signature = Path(tmp_dir_name) / "module.ko.p7s"
            logger.info("Sign Linux Kernel Module %s", artifact)
            logger.debug("%s", " ".join([str(arg) for arg in cmd]))
            returncode = subprocess.call(cmd.unsafe, cwd=tmp_dir_name)
            if returncode != 0:
                raise OpensighubError(f"sign-file failed with exit code {returncode}")
            if move_detached_signature:
                shutil.move(move_detached_signature, signed_artifact)


class Hab4Sign:
    def __init__(
        self,
        public_objects: PublicObjectCache,
        img_key: SigningKey,
        csf_key: SigningKey,
        srk_table: list[SigningKey],
        srk_index: int,
    ):
        self.public_objects: PublicObjectCache = public_objects
        self.img_key = img_key
        self.csf_key = csf_key
        self.srk_table = srk_table
        self.srk_index = srk_index

    @classmethod
    def from_config(
        cls, public_objects: PublicObjectCache, config: Hab4SigningCfg | None
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        if not verified.srks:
            raise OpensighubError("hab4 signing requires srks configured")

        # CSF and IMG keys must be issued directly by an SRK
        def srk_index(signer_path: SignerPath, key: SigningKey) -> int:
            if key.issuer is None or key.issuer not in verified.srks:
                raise OpensighubError(f"{signer_path} '{key.cfg_id}' must be issued by one of srks")
            return verified.srks.index(key.issuer)

        img_srk_index = srk_index(SignerPath.HAB4_IMG_KEY, verified.img_key)
        csf_srk_index = srk_index(SignerPath.HAB4_CSF_KEY, verified.csf_key)
        if img_srk_index != csf_srk_index:
            raise OpensighubError(
                f"{SignerPath.HAB4_IMG_KEY} '{verified.img_key.cfg_id}' and "
                f"{SignerPath.HAB4_CSF_KEY} '{verified.csf_key.cfg_id}' must be issued by the "
                "same SRK"
            )
        signer = cls(
            public_objects, verified.img_key, verified.csf_key, verified.srks, csf_srk_index
        )
        signer.validate()
        return signer

    def validate(self) -> None:
        raise_if_tool_missing("srktool", "cst")

    def make_srktable(self, output_dir: Path) -> Path:
        """Create a temporary SRK table blob from public key certificates.

        Requires srktool from NXP imx code signing tools.
        """
        srk_certs = [str(self.public_objects.certificate(srk.pkcs11_uri)) for srk in self.srk_table]
        env = os.environ.copy()
        table_bin_outfile = output_dir / "table.bin"
        efuses_outfile = output_dir / "efuses.bin"
        cmd = [
            "srktool",
            "--hab_ver",
            "4",
            "--table",
            str(table_bin_outfile),
            "--efuses",
            str(efuses_outfile),
            "--digest",
            "sha256",
            "--certs",
            ",".join(srk_certs),
        ]
        logger.info("Generate HAB4 SRK table from certificates")
        logger.debug("%s", " ".join([str(arg) for arg in cmd]))
        returncode = subprocess.call(cmd, env=env)
        if returncode != 0:
            raise OpensighubError(f"srktool failed with exit code {returncode}")
        return table_bin_outfile

    @staticmethod
    def csf_substitute(
        csf_in_file: IO[str],
        csf_out_file: IO[str],
        srk_table: Path,
        srk_src_idx: int,
        csf_uri: str,
        img_uri: str,
        auth_data_prefix: Path = Path("/"),
    ):
        """Replace certificate paths in sequence file with real locations.

        For a specification of the CSF text format see NXP UG10106 6.1.
        """
        section_pattern = re.compile(r"\[(.*)]")
        key_pattern = re.compile(r"^\s*(.*?)\s*=(.*)$")
        section = None
        key = None
        value = None
        prev_line = None
        for line in csf_in_file:
            if line.endswith("\\\n"):
                line = line.rstrip("\\\n")
                prev_line = line if not prev_line else f"{prev_line} {line}"
                continue
            elif prev_line is not None:
                line = f"{prev_line} {line}"
                prev_line = None
            if matches := re.findall(section_pattern, line):
                section = matches[0].lower()
                key = None
            elif matches := re.findall(key_pattern, line):
                key = matches[0][0].lower()
                value = matches[0][1]
            elif not line.strip() or line.strip().startswith("#"):
                key = None
            if section == "install srk" and key == "file":
                csf_out_file.write(f'  File = "{srk_table}"\n')
            elif section == "install srk" and key == "source index":
                csf_out_file.write(f"  Source Index = {srk_src_idx}\n")
            elif section == "install csfk" and key == "file":
                csf_out_file.write(f'  File = "{csf_uri}"\n')
            elif section == "install key" and key == "file":
                csf_out_file.write(f'  File = "{img_uri}"\n')
            elif section == "authenticate data" and key == "blocks" and value:
                blocks = value.split(",")
                block_lines: list[str] = []
                for block in blocks:
                    block_args = block.strip().split(maxsplit=3)
                    prefixed_file = Path(auth_data_prefix) / Path(
                        block_args[3].lstrip(" \"'").rstrip(" \"'")
                    ).relative_to("/")
                    block_args[3] = f'"{prefixed_file}"'
                    if not block_lines:
                        block_lines.append("  Blocks = " + " ".join(block_args))
                    else:
                        block_lines.append("           " + " ".join(block_args))
                csf_out_file.write(", \\\n".join(block_lines) + "\n")
            else:
                csf_out_file.write(line)
        csf_out_file.flush()

    def sign(
        self, csf_txt_in_path: Path, csf_bin_out_path: Path, auth_data_prefix: Path = Path("/")
    ):
        """Create a CSF binary including signatures to verify a HAB4 binary.

        The signing process is as follows:
        1. Temporarily export public key certificates from PKCS#11 provider.
        2. Create temporary SRK table from the public key certificates.
        3. Replace File in the CSF with the SRK table and PKCS#11 URIs.
        4. Sign using NXP cst 4.0 and keys from PKCS#11 provider.

        Note: File URIs refer to public key certificates. Corresponding
        private keys will be looked up by cst automatically by convention.
        """
        with (
            open(csf_txt_in_path, "r") as csf_in,
            tempfile.NamedTemporaryFile("w") as csf_tmp_out,
            tempfile.TemporaryDirectory() as tmp_working_dir,
        ):
            tmp_working_dir_path = Path(tmp_working_dir)
            srk_table = self.make_srktable(tmp_working_dir_path)
            self.csf_substitute(
                csf_in,
                csf_tmp_out,
                srk_table,
                self.srk_index,
                self.csf_key.pkcs11_uri.secret_str().unsafe,
                self.img_key.pkcs11_uri.secret_str().unsafe,
                auth_data_prefix,
            )
            cmd = ["cst", "-i", csf_tmp_out.name, "-o", str(csf_bin_out_path), "-b", "pkcs11"]
            logger.info("Sign HAB4 command sequence file %s", csf_txt_in_path)
            logger.debug("%s", " ".join([str(arg) for arg in cmd]))
            returncode = subprocess.call(cmd, cwd=tmp_working_dir_path)
            if returncode != 0:
                raise OpensighubError(f"cst failed with exit code {returncode}")


class RawSign:
    def __init__(self, public_objects: PublicObjectCache, config: RawSigningCfg[SigningKey]):
        self.public_objects: PublicObjectCache = public_objects
        self.config = config

    @classmethod
    def from_config(
        cls, public_objects: PublicObjectCache, config: RawSigningCfg | None
    ) -> Self | None:
        verified = config.verified() if config else None
        if verified is None:
            return None
        signer = cls(public_objects, verified)
        signer.validate()
        return signer

    def validate(self) -> None:
        if self.config.alg_hash is None:
            raise OpensighubError("signing requires 'hash' configured")
        raise_if_tool_missing("openssl")

    def sign_digest(self, digest: Path, signed_digest: Path) -> None:
        logger.info("sign raw digest %s", digest)
        OpenSSL.sign_digest(self.config, digest, signed_digest)

    def digest(self, artifact: Path, digest: Path):
        assert self.config.alg_hash is not None
        logger.info("Digest raw binary %s", artifact)
        with artifact.open("rb") as f:
            try:
                hashed = hashlib.file_digest(f, self.config.alg_hash)
            except ValueError as e:
                raise OpensighubError(f"Unsupported hash '{self.config.alg_hash}'") from e
        digest.write_bytes(hashed.digest())


class OpteeTaSign(RawSign):
    def validate(self) -> None:
        super().validate()
        raise_if_tool_missing("sign_encrypt.py")

    def sign(self, artifact: Path, signed_artifact: Path, ta_ver: int | None) -> None:
        """
        Creates optee-specific digest signature for trusted application.

        artifact          - .stripped.elf file
        signed_artifact   - file with detached signature (base64)
        """
        ta_uuid = artifact.name.removesuffix(".stripped.elf")

        key_uri = self.config.key.pkcs11_uri
        pubkey_path = self.public_objects.public_key(key_uri)

        with tempfile.TemporaryDirectory() as tmpdir_str:
            tmpdir = Path(tmpdir_str)
            dig_file = tmpdir / (ta_uuid + ".dig")
            digest_bin = tmpdir / "digest.bin"
            sig_bin = tmpdir / "sig.bin"

            tool = shutil.which("sign_encrypt.py")
            assert tool is not None

            # 1) Create optee specific digest
            cmd_digest = [
                "/usr/bin/python3",
                tool,
                "digest",
                "--key",
                str(pubkey_path),
                "--uuid",
                ta_uuid,
                "--in",
                str(artifact),
                "--dig",
                str(dig_file),
            ]
            if ta_ver is not None:
                cmd_digest += ["--ta-version", str(ta_ver)]
            returncode = subprocess.call(cmd_digest)
            if returncode != 0:
                raise OpensighubError(f"sign_encrypt.py failed with exit code {returncode}")

            # 2) Decode base64 payload
            dig_b64 = dig_file.read_bytes()
            dig_raw = base64.b64decode(dig_b64)
            digest_bin.write_bytes(dig_raw)

            # 3) Sign digest
            super().sign_digest(digest_bin, sig_bin)

            # 4) Encode back with base64
            sig_raw = sig_bin.read_bytes()
            sig_b64 = base64.b64encode(sig_raw)
            signed_artifact.write_bytes(sig_b64)

            # 5) Save ta rollback version (sign_encrypt.py defaults to 0 when
            # --ta-version is omitted)
            ver_path = signed_artifact.with_suffix(".ver")
            ver_path.write_text(str(ta_ver if ta_ver is not None else 0))


class RpiSign(RawSign):
    def sign(self, artifact: Path, signature: Path) -> None:
        """
        Sign a Raspberry boot container
        """
        with tempfile.TemporaryDirectory() as tmpdir_str:
            tmpdir = Path(tmpdir_str)
            digest_bin = tmpdir / "tmp.dig"
            sig_bin = tmpdir / "sig.bin"

            super().digest(artifact, digest_bin)

            # Create signature
            super().sign_digest(digest_bin, sig_bin)

            # Create the format needed by rpi
            digest_hex = digest_bin.read_bytes().hex()
            sig_hex = sig_bin.read_bytes().hex()
            ts = int(time.time())
            signature.write_text(f"{digest_hex}\nts: {ts}\nrsa2048: {sig_hex}\n")


class RpiEepromSign(RawSign):
    def validate(self) -> None:
        super().validate()
        raise_if_tool_missing("rpi-sign-bootcode")

    def sign(
        self, artifact: Path, signature: Path, version: int | None, keynum: int | None
    ) -> None:
        """
        Sign Raspberry eeprom file
        """
        with tempfile.TemporaryDirectory() as tmpdir_str:
            tmpdir = Path(tmpdir_str)
            digest_bin = tmpdir / "tmp.dig"
            bootcode_prep = tmpdir / "bootcode.prep"

            tool_sign_bootcode = shutil.which("rpi-sign-bootcode")
            assert tool_sign_bootcode is not None

            cmd_sign_bootcode = [
                "/usr/bin/python3",
                tool_sign_bootcode,
                "-c",
                "2712",
                "-n",
                str(keynum),
                "-v",
                str(version),
                "--prepare",
                "-i",
                str(artifact),
                "-o",
                str(bootcode_prep),
            ]

            returncode = subprocess.call(cmd_sign_bootcode)
            if returncode != 0:
                raise OpensighubError(f"rpi-sign-bootcode failed with exit code {returncode}")

            super().digest(bootcode_prep, digest_bin)
            super().sign_digest(digest_bin, signature)


class SignerRegistry:
    def __init__(
        self,
        instances: dict[type[Signer], Signer],
        errors: dict[type[Signer], OpensighubError],
    ):
        self.instances = instances
        self.errors = errors

    def get_instance(self, cls: type[S]) -> S:
        instance = self.instances[cls]
        assert isinstance(instance, cls)
        return instance

    @staticmethod
    def _assigned(signer: T | None, config: Config, *paths: SignerPath) -> T:
        if signer is None:
            unassigned = [path for path in paths if config.profile.key_for_signer(path) is None]
            raise OpensighubError(f"no key assigned to {', '.join(unassigned)}")
        return signer

    @classmethod
    def from_config(
        cls,
        config: Config,
        public_objects: PublicObjectCache,
        signer_types: Collection[type[Signer]],
        force_overwrite: bool = False,
    ) -> Self:
        factories: dict[type[Signer], Callable[[], Signer]] = {
            UefiSign: lambda: cls._assigned(
                UefiSign.from_config(public_objects, config.uefi, force_overwrite),
                config,
                SignerPath.UEFI,
            ),
            UefiVariableSign: lambda: cls._assigned(
                UefiVariableSign.from_config(public_objects, config.uefi), config, SignerPath.UEFI
            ),
            SwuSign: lambda: cls._assigned(
                SwuSign.from_config(public_objects, config.swu), config, SignerPath.SWU
            ),
            LinuxModuleSign: lambda: cls._assigned(
                LinuxModuleSign.from_config(public_objects, config.kernel_modules),
                config,
                SignerPath.KERNEL_MODULES,
            ),
            Hab4Sign: lambda: cls._assigned(
                Hab4Sign.from_config(public_objects, config.hab4),
                config,
                SignerPath.HAB4_IMG_KEY,
                SignerPath.HAB4_CSF_KEY,
            ),
            OpteeTaSign: lambda: cls._assigned(
                OpteeTaSign.from_config(public_objects, config.optee_ta),
                config,
                SignerPath.OPTEE_TA,
            ),
            RpiSign: lambda: cls._assigned(
                RpiSign.from_config(public_objects, config.rpi), config, SignerPath.RPI
            ),
            RpiEepromSign: lambda: cls._assigned(
                RpiEepromSign.from_config(public_objects, config.rpi), config, SignerPath.RPI
            ),
        }
        instances: dict[type[Signer], Signer] = {}
        errors: dict[type[Signer], OpensighubError] = {}
        for signer_type in signer_types:
            try:
                instances[signer_type] = factories[signer_type]()
            except OpensighubError as e:
                errors[signer_type] = OpensighubError(f'Profile "{config.profile_name}": {e}')
        return cls(instances, errors)


class SignJob:
    signer_type: ClassVar[type[Signer]]

    def validate(self, registry: SignerRegistry) -> None:
        """Validate parameters and artifacts per job."""

    def sign(self, registry: SignerRegistry) -> None:
        raise NotImplementedError


@dataclass
class SwuSignJob(SignJob):
    signer_type = SwuSign

    artifact: Path
    signed_artifact: Path

    def validate(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).validate_job(self.artifact, self.signed_artifact)

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(self.artifact, self.signed_artifact)


@dataclass
class UefiSignJob(SignJob):
    signer_type = UefiSign

    artifact: Path
    signed_artifact: Path
    detached: bool = True

    def validate(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).validate_job(
            self.artifact, self.signed_artifact, self.detached
        )

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.artifact, self.signed_artifact, self.detached
        )


@dataclass
class UefiVariableSignJob(SignJob):
    signer_type = UefiVariableSign

    variable_name: str
    artifact: Path
    signed_artifact: Path

    def validate(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).validate_job(self.variable_name)

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.artifact, self.signed_artifact, self.variable_name
        )


@dataclass
class LinuxModuleSignJob(SignJob):
    signer_type = LinuxModuleSign

    artifact: Path
    signed_artifact: Path
    detached: bool = True

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.artifact, self.signed_artifact, self.detached
        )


@dataclass
class Hab4SignJob(SignJob):
    signer_type = Hab4Sign

    csf_txt_in_path: Path
    csf_bin_out_path: Path
    auth_data_prefix: Path

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.csf_txt_in_path, self.csf_bin_out_path, self.auth_data_prefix
        )


@dataclass
class RawSignJob(SignJob):
    artifact: Path
    signed_artifact: Path


@dataclass
class OpteeTaSignJob(RawSignJob):
    signer_type = OpteeTaSign

    ta_type: str
    ta_ver: int | None

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.artifact, self.signed_artifact, self.ta_ver
        )


@dataclass
class RpiSignJob(RawSignJob):
    signer_type = RpiSign

    artifact: Path
    signed_artifact: Path

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(self.artifact, self.signed_artifact)


@dataclass
class RpiEepromSignJob(RawSignJob):
    signer_type = RpiEepromSign

    artifact: Path
    signed_artifact: Path
    version: int | None = None
    keynum: int | None = None

    def sign(self, registry: SignerRegistry) -> None:
        registry.get_instance(self.signer_type).sign(
            self.artifact, self.signed_artifact, self.version, self.keynum
        )


def _worker_init() -> None:
    # Leave Ctrl-C handling to the main process. It sends SIGTERM to workers.
    signal.signal(signal.SIGINT, lambda _signum, _frame: None)


class SigningPool:
    def __init__(self, registry: SignerRegistry, parallel: int):
        self.registry = registry
        self.parallel = parallel

    def sign(self, jobs: Sequence[SignJob]):
        for signer_type in dict.fromkeys(job.signer_type for job in jobs):
            if error := self.registry.errors.get(signer_type):
                raise error
        for job in jobs:
            job.validate(self.registry)
        with Pool(self.parallel, _worker_init) as p:
            p.map(self._sign_job, jobs)

    def _sign_job(self, job: SignJob) -> None:
        job.sign(self.registry)
