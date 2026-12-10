# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

import argparse
import logging
import multiprocessing
import os
import signal
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from functools import cached_property
from importlib.metadata import version
from pathlib import Path
from typing import ClassVar, TypeVar

import yaml
from platformdirs import user_config_path

from opensighub import setup
from opensighub.config import Config, QualifiedSignerPath, SignerPath, validate_identifier
from opensighub.debian import DebianSigningJob, DebianSigningProcessor
from opensighub.publicobjects import PublicObjectCache
from opensighub.signers import (
    Hab4Sign,
    LinuxModuleSign,
    OpteeTaSign,
    RpiEepromSign,
    RpiSign,
    SignerRegistry,
    SigningPool,
    SwuSign,
    SwuSignJob,
    UefiSign,
    UefiSignJob,
    UefiVariableSign,
    UefiVariableSignJob,
    confirm_yn,
)
from opensighub.util import MlDsaParameterSet, OpensighubError

DEFAULT_CONFIG_PATH = user_config_path("opensighub") / "config.yaml"

_COMPLETE_PREAMBLE_BASH = """
_opensighub_propagate_main_options() {
  local word stop
  _opensighub_main_options=()
  for word in "${COMP_WORDS[@]:1}"; do
    for stop in "$@"; do
      [ "$word" = "$stop" ] && return
    done
    _opensighub_main_options+=("$word")
  done
}

_opensighub_listkeys_key_id_compgen() {
  _opensighub_propagate_main_options setup
  compgen -W "$(opensighub "${_opensighub_main_options[@]}" setup listkeys --columns keyid 2>/dev/null)" -- "$1"
}

_opensighub_profile_compgen() {
  _opensighub_propagate_main_options debsign efibinarysign swusign uefivarsign
  compgen -W "$(opensighub "${_opensighub_main_options[@]}" setup listprofiles 2>/dev/null)" -- "$1"
}
"""

_COMPLETE_PREAMBLE_ZSH = """
_opensighub_propagate_main_options() {
  local word stop
  local -a typed_words
  typed_words=(${(z)BUFFER})
  _opensighub_main_options=()
  for word in "${typed_words[@]:1}"; do
    for stop in "$@"; do
      [ "$word" = "$stop" ] && return
    done
    _opensighub_main_options+=("$word")
  done
}

_opensighub_listkeys_key_id_candidates() {
  _opensighub_propagate_main_options setup
  local -a keys
  keys=(${(f)"$(opensighub "${_opensighub_main_options[@]}" setup listkeys --columns keyid 2>/dev/null)"})
  compadd -a keys
}

_opensighub_profile_candidates() {
  _opensighub_propagate_main_options debsign efibinarysign swusign uefivarsign
  local -a profiles
  profiles=(${(f)"$(opensighub "${_opensighub_main_options[@]}" setup listprofiles 2>/dev/null)"})
  compadd -a profiles
}
"""

_COMPLETE_PREAMBLE = {"bash": _COMPLETE_PREAMBLE_BASH, "zsh": _COMPLETE_PREAMBLE_ZSH}

_LISTKEYS_KEY_ID_COMPLETE = {
    "bash": "_opensighub_listkeys_key_id_compgen",
    "zsh": "_opensighub_listkeys_key_id_candidates",
    "preamble": _COMPLETE_PREAMBLE,
}

_PROFILE_COMPLETE = {
    "bash": "_opensighub_profile_compgen",
    "zsh": "_opensighub_profile_candidates",
    "preamble": _COMPLETE_PREAMBLE,
}


@dataclass
class BaseCmd:
    allow_create_config: ClassVar[bool] = False

    config_path: Path
    output: Path
    assume_yes: bool = field(default=False, kw_only=True)
    loaded_digest: str | None = field(default=None, init=False, repr=False)

    @cached_property
    def config(self) -> Config:
        try:
            cfg_dict = yaml.safe_load(self.config_path.read_text()) or {}
        except FileNotFoundError:
            if not self.allow_create_config:
                raise OpensighubError(f"Config file '{self.config_path}' does not exist") from None
            confirm_yn(
                f"config file '{self.config_path}' does not exist, create it",
                f"Not creating config file '{self.config_path}'. Pass -y/--yes to create it.",
                self.assume_yes,
            )
            cfg_dict = {}
        except OSError as e:
            raise OpensighubError(f"Could not read config file: {e}") from e
        config = Config.from_dict(cfg_dict, source=self.config_path)
        self.loaded_digest = config.digest
        return config

    @property
    def config_updated(self) -> bool:
        return self.loaded_digest is not None and self.config.saved_digest not in (
            None,
            self.loaded_digest,
        )


@dataclass
class SigningBaseCmd(BaseCmd):
    parallel: int
    profile: str | None = field(default=None, kw_only=True)

    @cached_property
    def config(self) -> Config:
        config = super().config
        config.select_profile(self.profile)
        return config

    def processor_factory(
        self, config: Config, public_objects: PublicObjectCache
    ) -> Callable[[], None]:
        raise NotImplementedError


@dataclass
class DebSignCmd(SigningBaseCmd):
    jobs: list[DebianSigningJob]
    run_sbuild: bool = False
    sbuild_args: list[str] = field(default_factory=list)

    def processor_factory(
        self, config: Config, public_objects: PublicObjectCache
    ) -> Callable[[], None]:
        debian_processor = DebianSigningProcessor(
            config,
            Path(self.output),
            self.run_sbuild,
            self.sbuild_args,
            self.assume_yes,
        )
        registry = SignerRegistry.from_config(
            config,
            public_objects,
            [UefiSign, LinuxModuleSign, Hab4Sign, OpteeTaSign, RpiSign, RpiEepromSign],
            self.assume_yes,
        )
        worker = SigningPool(registry, self.parallel)

        def process():
            for job in self.jobs:
                debian_processor.process(job, worker)
            debian_processor.cleanup()

        return process


@dataclass
class UefiVarSignCmd(SigningBaseCmd):
    jobs: list[UefiVariableSignJob]

    def processor_factory(
        self, config: Config, public_objects: PublicObjectCache
    ) -> Callable[[], None]:
        pool = SigningPool(
            SignerRegistry.from_config(config, public_objects, [UefiVariableSign]), self.parallel
        )

        def process():
            pool.sign(self.jobs)

        return process


@dataclass
class SwuSignCmd(SigningBaseCmd):
    jobs: list[SwuSignJob]

    def processor_factory(
        self, config: Config, public_objects: PublicObjectCache
    ) -> Callable[[], None]:
        pool = SigningPool(
            SignerRegistry.from_config(config, public_objects, [SwuSign]), self.parallel
        )

        def process():
            pool.sign(self.jobs)

        return process


@dataclass
class EfiBinarySignCmd(SigningBaseCmd):
    jobs: list[UefiSignJob]

    def processor_factory(
        self, config: Config, public_objects: PublicObjectCache
    ) -> Callable[[], None]:
        pool = SigningPool(
            SignerRegistry.from_config(config, public_objects, [UefiSign], self.assume_yes),
            self.parallel,
        )

        def process():
            pool.sign(self.jobs)

        return process


@dataclass
class SoftHsmCmd(BaseCmd):
    pass


@dataclass
class GenKeyCmd(BaseCmd):
    allow_create_config = True

    key_id: str
    key_properties: setup.KeyProperties
    token: str
    pin_source: str | None
    use_for: list[QualifiedSignerPath]
    issuer: str | None = None
    subject: setup.Subject | None = None
    days: int | None = None
    basic_constraints: setup.BasicConstraints = field(default_factory=setup.BasicConstraints)
    purpose: list[setup.ExtendedKeyUsage] | None = None


@dataclass
class DelKeyCmd(BaseCmd):
    key_id: str


@dataclass
class AssignCmd(BaseCmd):
    key_id: str
    signers: list[QualifiedSignerPath]


@dataclass
class UnassignCmd(BaseCmd):
    signers: list[QualifiedSignerPath]


@dataclass
class ImportCertCmd(BaseCmd):
    cert_path: Path
    key_id: str


@dataclass
class ExportCertCmd(BaseCmd):
    key_id: str
    chain: bool
    outfile: Path | None


@dataclass
class ListKeysCmd(BaseCmd):
    key_id: str | None
    columns: list[setup.KeyInfoColumn]


@dataclass
class ListProfilesCmd(BaseCmd):
    pass


@dataclass
class CsrCmd(BaseCmd):
    key_id: str
    subject: setup.Subject
    purpose: list[setup.ExtendedKeyUsage] | None


SetupCmd = (
    SoftHsmCmd
    | GenKeyCmd
    | DelKeyCmd
    | AssignCmd
    | UnassignCmd
    | ImportCertCmd
    | ExportCertCmd
    | ListKeysCmd
    | ListProfilesCmd
    | CsrCmd
)
SigningCmd = DebSignCmd | UefiVarSignCmd | SwuSignCmd | EfiBinarySignCmd


debian_example = """examples:

To read configuration from /etc/opensighub/config.yaml from, download and sign the
architecture specific (amd64) signed-template Debian package
linux-image-amd64-signed-template version 6.12.41-1, and output a source package
tree with detached signatures under /tmp/signed:

    opensighub --config /etc/opensighub/config.yaml --output /tmp/signed debsign \\
         --archive debian_org --suite trixie --version 6.12.41-1 \\
         --architecture amd64 \\
         --build \\
         linux-image-amd64-signed-template -- --no-clean-source

The exact type of signatures (EFI in case of the linux kernel) and to-be-signed
files (boot/vmlinuz in case of the linux kernel) is determined by a files.json
included in signed-template. A final sbuild run will attach the signatures and
create the signed /boot/vmlinuz. Extra arguments after a literal '--' are passed
through to that sbuild call verbatim.
"""


uefivarsign_example = """examples:

To read configuration from /etc/opensighub/config.yaml and sign the data blob mydata.bin
as UEFI variable named mydata

    opensighub --config /etc/opensighub/config.yaml --output /tmp/signed uefivarsign \\
         mydata1:mydata1.bin mydata2:mydata2.bin

Optional details for the signing process (like attributes to attach to mydata variable
or which GUID to assign) will be looked up in config.yaml.
"""

swusign_example = """examples:

To read configuration from /etc/opensighub/config.yaml and sign the swu file my.swu

    opensighub --config /etc/opensighub/config.yaml --output /tmp/signed swusign \\
         my.swu
"""

efibinarysign_example = """examples:

To read configuration from /etc/opensighub/config.yaml and sign the (U)EFI PE/COFF
binaries uki.efi and vmlinuz, writing signed binaries /tmp/signed/uki.efi and
/tmp/signed/vmlinuz that can be booted or verified directly, e.g. with
'sbverify --cert cert.pem /tmp/signed/uki.efi':

    opensighub --config /etc/opensighub/config.yaml --output /tmp/signed efibinarysign \\
         uki.efi vmlinuz

To instead produce detached signatures (e.g. /tmp/signed/vmlinuz.sig), as used
by the Debian signing flow where the signature is attached later during the
package build, pass --detached:

    opensighub --config /etc/opensighub/config.yaml --output /tmp/signed efibinarysign \\
         --detached vmlinuz
"""


class PassthroughParser(argparse.ArgumentParser):
    def __init__(self, *args, passthrough: bool = False, **kwargs):
        self._passthrough = passthrough
        super().__init__(*args, **kwargs)

    def parse_known_args(self, args=None, namespace=None):
        passthrough_args: list[str] = []
        if self._passthrough and args and "--" in args:
            sep = args.index("--")
            args, passthrough_args = args[:sep], args[sep + 1 :]
        namespace, extras = super().parse_known_args(args, namespace)
        if self._passthrough:
            namespace.passthrough_args = passthrough_args
        return namespace, extras


EnumT = TypeVar("EnumT", bound=Enum)


def _comma_separated_enum(enum_cls: type[EnumT]) -> Callable[[str], list[EnumT]]:
    def parse(value: str) -> list[EnumT]:
        try:
            return [enum_cls(v) for v in value.split(",") if v]
        except ValueError as e:
            raise argparse.ArgumentTypeError(
                f"{e}. Available: {', '.join(str(m.value) for m in enum_cls)}"
            ) from e

    return parse


def _qualified_signer_path(value: str) -> QualifiedSignerPath:
    try:
        return QualifiedSignerPath.parse(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"{e}. Available signers: {', '.join(SignerPath)}") from e


def _key_id(value: str) -> str:
    try:
        validate_identifier("key ID", value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from e
    return value


def _qualified_signer_paths(value: str) -> list[QualifiedSignerPath]:
    return [_qualified_signer_path(v) for v in value.split(",") if v]


def _add_profile_argument(parser: argparse.ArgumentParser) -> argparse.Action:
    return parser.add_argument(
        "-P",
        "--profile",
        default=os.environ.get("OPENSIGHUB_PROFILE") or None,
        help="Select a signer profile from the config. Defaults to $OPENSIGHUB_PROFILE, "
        "otherwise to the default profile, i.e. the signer sections at the top level of the config.",
    )


def _add_subject_arguments(parser: argparse.ArgumentParser, common_name_default: str = "") -> None:
    group = parser.add_argument_group("certificate subject")
    group.add_argument("--country", help="Subject countryName (C).")
    group.add_argument("--state-or-province", help="Subject stateOrProvinceName (ST).")
    group.add_argument("--locality", help="Subject localityName (L).")
    group.add_argument("--organization", help="Subject organizationName (O).")
    group.add_argument("--organizational-unit", help="Subject organizationalUnitName (OU).")
    group.add_argument(
        "--common-name", help=f"Subject commonName (CN). {common_name_default}".rstrip()
    )
    group.add_argument("--email-address", help="Subject emailAddress.")


def make_subject_from_args(args: argparse.Namespace) -> setup.Subject:
    return setup.Subject(
        country=args.country,
        state_or_province=args.state_or_province,
        locality=args.locality,
        organization=args.organization,
        organizational_unit=args.organizational_unit,
        common_name=args.common_name,
        email_address=args.email_address,
    )


def _add_purpose_argument(parser: argparse._ActionsContainer, usage: str) -> None:
    parser.add_argument(
        "--purpose",
        type=_comma_separated_enum(setup.ExtendedKeyUsage),
        default=None,
        help="Comma-separated X.509v3 extended key usage purpose(s) (OID 2.5.29.37, RFC 5280 "
        f"§4.2.1.12) {usage} Available: {', '.join(setup.ExtendedKeyUsage)}.",
    )


def get_parser(generate_completion: bool = False) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sign artifacts or packages according to various schemes."
    )
    parser.add_argument(
        "-v", "--version", action="version", version=f"%(prog)s {version('opensighub')}"
    )
    config_arg = parser.add_argument(
        "-c",
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help=f"Config file to load. Defaults to {DEFAULT_CONFIG_PATH}.",
    )
    parser.add_argument(
        "-p", "--parallel", help="Number of concurrent signing operations.", type=int, default=5
    )
    output_arg = parser.add_argument(
        "-o",
        "--output",
        default=".",
        help="Directory where to place signed files. Defaults to current working directory.",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Answer y/n confirmation prompts with 'y' instead of asking or aborting.",
    )
    sub_parsers = parser.add_subparsers(dest="command", parser_class=PassthroughParser)
    debsign_parser = sub_parsers.add_parser(
        "debsign",
        help="Sign a package from an apt archive.",
        description="Sign a package from an apt archive.",
        epilog=debian_example,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        passthrough=True,
    )
    debsign_parser.add_argument(
        "--archive",
        required=True,
        help="Refers to archive mapping from config file. opensighub uses it to build "
        "sources.list entries to download signed-template and dependencies.",
    )
    debsign_parser.add_argument(
        "--suite",
        required=True,
        help="The apt archive may have multiple suites. This options selects "
        "the codename of a suite, e.g. bookworm or trixie, "
        "where to download the signed-template and dependencies.",
    )
    debsign_parser.add_argument(
        "--version",
        required=True,
        help="The apt archive may contain multiple versions of a "
        "signed-template. This options specifies the version to download.",
    )
    architecture_arg = debsign_parser.add_argument(
        "--architecture",
        required=True,
        help="The apt archive may contain a signed-template (and dependencies) "
        "for multiple architectures side by side. This selects the architecture "
        "to download. Values are the same as for sbuild (1) --host=archtiecture.",
    )
    templates_arg = debsign_parser.add_argument(
        "templates",
        nargs="+",
        help="One or more Debian signed-template binary packages. For each, a "
        "sub directory with the name of the new signed source package name "
        "as per debian/changelog will be created under the output directory.",
    )
    debsign_parser.add_argument(
        "--build",
        action="store_true",
        help="Build the signed source package using sbuild to final deb. Default: False. "
        "Extra arguments after a literal '--' are passed through to sbuild.",
    )
    uefi_parser = sub_parsers.add_parser(
        "uefivarsign",
        help="Sign a data blob as a UEFI authenticated variable.",
        description="Sign arbitrary data blob as UEFI authenticated variable. "
        "The signed output file name is calculated by appending '.auth' to the variable name. "
        "Optional details for signing a variable can be configured in the config file.",
        epilog=uefivarsign_example,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    uefi_parser.add_argument(
        "variables",
        nargs="+",
        help="One or more variable:blob pairs. Well known variable names are db, dbx, pk, kek, "
        "but custom names are also supported. Blob paths are absolut, or relative to the "
        "current working directory.",
    )
    swu_parser = sub_parsers.add_parser(
        "swusign",
        help="Sign or resign an existing SW-Update (.swu) file.",
        description="Sign or resign an existing SW-Update file generated for swupdate. "
        "The signed output file name is stored in the output directory using the given input file name. ",
        epilog=swusign_example,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    swu_arg = swu_parser.add_argument("swu", help="The swu file to sign")
    efibinary_parser = sub_parsers.add_parser(
        "efibinarysign",
        help="Sign one or more (U)EFI PE/COFF binaries with sbsign.",
        description="Sign one or more (U)EFI PE/COFF binaries (e.g. uki.efi, "
        "vmlinuz) with sbsign. By default the signature is embedded into the "
        "binary (matching sbsign's default), producing a binary that can be "
        "booted or verified directly; it is written using the input file name "
        "in the output directory. With --detached a detached signature is "
        "produced instead, named by appending '.sig' to the input file name.",
        epilog=efibinarysign_example,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    efibinary_parser.add_argument(
        "--detached",
        action="store_true",
        help="Produce a detached '.sig' signature file instead of embedding the "
        "signature into the binary. Useful for the Debian signing flow where the "
        "signature is attached later during the package build.",
    )
    binaries_arg = efibinary_parser.add_argument(
        "binaries",
        nargs="+",
        help="One or more (U)EFI binaries to sign. Paths are absolute, or "
        "relative to the current working directory.",
    )
    profile_args = [
        _add_profile_argument(signing_parser)
        for signing_parser in (debsign_parser, uefi_parser, swu_parser, efibinary_parser)
    ]
    setup_parser = sub_parsers.add_parser(
        "setup",
        help="Set up user-local environment for opensighub to help getting started.",
        description="Set up user-local environment for opensighub to help getting started.",
    )
    setup_sub_parsers = setup_parser.add_subparsers(dest="setup_command")
    setup_sub_parsers.add_parser(
        "softhsm",
        help="Set up an isolated, user-local SoftHSM token for test purpose.",
        description="Set up an isolated, user-local SoftHSM token for test purpose.",
    )
    genkey_parser = setup_sub_parsers.add_parser(
        "genkey",
        help="Generate a self-signed key and suitable configuration file.",
        description="Generate a self-signed key, by default on the local SoftHSM token, and"
        " suitable configuration file.",
    )
    genkey_parser.add_argument(
        "--key-id",
        default=setup.SOFTHSM_TEST_UEFI_KEY_LABEL,
        type=_key_id,
        help="ID to generate the key under in configuration signing-keys section. Defaults to '%(default)s'.",
    )
    key_group = genkey_parser.add_argument_group("key")
    key_group.add_argument(
        "--type",
        dest="key_type",
        type=setup.KeyType,
        choices=list(setup.KeyType),
        default=setup.KeyType.RSA,
        help="Type of key to generate. Defaults to '%(default)s'.",
    )
    key_property_group = key_group.add_mutually_exclusive_group()
    key_property_group.add_argument(
        "--bits",
        type=int,
        default=4096,
        help="Number of bits for an rsa key. Defaults to %(default)s.",
    )
    key_property_group.add_argument(
        "--curve",
        help="Curve name for an ecdsa key, e.g. secp256r1. Required if --type=ecdsa.",
    )
    key_property_group.add_argument(
        "--parameter-set",
        type=MlDsaParameterSet,
        choices=list(MlDsaParameterSet),
        default=MlDsaParameterSet.ML_DSA_87,
        help="Parameter set for an ml-dsa key. Defaults to '%(default)s'.",
    )
    token_group = genkey_parser.add_argument_group("token")
    token_group.add_argument(
        "--token",
        default=setup.SOFTHSM_LOCAL_TOKEN_LABEL,
        help="PKCS#11 token to generate the key on. Defaults to the local SoftHSM token"
        " ('%(default)s').",
    )
    token_group.add_argument(
        "--pin-source",
        help="Path to a file with the PIN for --token. Defaults to the local SoftHSM token's PIN"
        " if --token is left at its default; omitted otherwise, assuming the token is set up to"
        " not require one.",
    )
    genkey_parser.add_argument(
        "--use-for",
        type=_qualified_signer_paths,
        default=[],
        help="Comma-separated signers to assign the key to. Available signers: "
        f"{', '.join(SignerPath)}. The 'profile/signer' form assigns to a specific profile rather "
        "than the default profile.",
    )
    cert_group = genkey_parser.add_argument_group("certificate")
    genkey_issuer_arg = cert_group.add_argument(
        "--issuer",
        type=_key_id,
        help="ID of existing key that issues the certificate for the new key. Self-signed "
        "if omitted.",
    )
    cert_group.add_argument(
        "--ca",
        action="store_true",
        help="Make the key a CA, so it can issue certificates for other keys. See --issuer.",
    )
    cert_group.add_argument(
        "--pathlen",
        type=int,
        help="Allowed CA levels below this CA, -1 for no limit. Defaults to -1 without --issuer "
        "and 0 with --issuer. Requires --ca.",
    )
    cert_group.add_argument(
        "--days",
        type=int,
        help="Validity in days, at most the issuer's remaining validity. Defaults to "
        f"{setup.SELF_SIGNED_CERT_DAYS} for self-signed, {setup.ISSUED_CA_CERT_DAYS} for issued "
        f"CA and {setup.ISSUED_LEAF_CERT_DAYS} for issued leaf keys.",
    )
    _add_purpose_argument(
        cert_group,
        f"to set in a non-CA certificate. Defaults to {','.join(setup.DEFAULT_PURPOSE)}.",
    )
    _add_subject_arguments(genkey_parser, "Defaults to --key-id.")
    delkey_parser = setup_sub_parsers.add_parser(
        "delkey",
        help="Delete a signing key from its token and from the configuration.",
        description="Delete all private/public/certificate objects belonging to a signing key "
        "from its PKCS#11 token (using the URI stored in config), and remove all references to "
        "it from the configuration.",
    )
    delkey_key_id_arg = delkey_parser.add_argument(
        "key_id",
        type=_key_id,
        help="ID of the key in config.yaml's signing-keys section to delete.",
    )
    assign_parser = setup_sub_parsers.add_parser(
        "assign",
        help="Assign a signing key to signers.",
        description="Only the key of a signer is changed, its other settings stay as they are.",
    )
    assign_key_id_arg = assign_parser.add_argument(
        "key_id",
        type=_key_id,
        help="ID of the key in config.yaml's signing-keys section to assign.",
    )
    assign_parser.add_argument(
        "signers",
        nargs="+",
        type=_qualified_signer_path,
        metavar="SIGNER",
        help=f"Signer to assign the key to. Available signers: {', '.join(SignerPath)}. The "
        "'profile/signer' form assigns to a specific profile rather than the default profile.",
    )
    unassign_parser = setup_sub_parsers.add_parser(
        "unassign",
        help="Remove the signing key from signers.",
        description="Only the key of a signer is removed, its other settings stay as they are. "
        "The key itself stays configured.",
    )
    unassign_parser.add_argument(
        "signers",
        nargs="+",
        type=_qualified_signer_path,
        metavar="SIGNER",
        help=f"Signer to remove the key from. Available signers: {', '.join(SignerPath)}. The "
        "'profile/signer' form refers to a specific profile rather than the default profile.",
    )
    importcert_parser = setup_sub_parsers.add_parser(
        "importcert",
        help="Import a CA-issued certificate for a signing key.",
        description="Imports a certificate onto the key's token and registers it in configuration.",
    )
    importcert_key_id_arg = importcert_parser.add_argument(
        "key_id",
        type=_key_id,
        help="ID of the key in config.yaml's signing-keys section the certificate belongs to.",
    )
    importcert_parser.add_argument(
        "cert_path",
        type=Path,
        help="Path to the PEM encoded certificate to import.",
    )
    exportcert_parser = setup_sub_parsers.add_parser(
        "exportcert",
        help="Export the certificate of a signing key.",
        description="Write the PEM certificate of a signing key and optionally all issuers to stdout or a file.",
    )
    exportcert_key_id_arg = exportcert_parser.add_argument(
        "key_id", type=_key_id, help="ID of the key in config.yaml's signing-keys section."
    )
    exportcert_parser.add_argument(
        "--chain",
        action="store_true",
        help="Append the certificates of all issuers, in order leaf, intermediates, root as concatenated PEM blocks.",
    )
    exportcert_parser.add_argument(
        "-o", "--outfile", type=Path, help="File to write to instead of stdout."
    )
    listkeys_parser = setup_sub_parsers.add_parser(
        "listkeys",
        help="List information about configured signing keys.",
        description="Prints one key per line with values in space-separated columns.",
    )
    listkeys_parser.add_argument(
        "key_id",
        nargs="?",
        type=_key_id,
        help="ID of the key in config.yaml. If omitted, all keys are listed.",
    )
    listkeys_parser.add_argument(
        "--columns",
        type=_comma_separated_enum(setup.KeyInfoColumn),
        default=[setup.KeyInfoColumn.KEYID, setup.KeyInfoColumn.URI, setup.KeyInfoColumn.STATUS],
        help="Comma-separated list of columns to print, in order. Available: "
        f"{', '.join(setup.KeyInfoColumn)}. Status is one of available/loginrequired/offline/invalid.",
    )
    setup_sub_parsers.add_parser(
        "listprofiles",
        help="List the signer profiles defined in the configuration.",
        description="Prints one profile per line. The default profile is not printed.",
    )
    csr_parser = setup_sub_parsers.add_parser(
        "csr",
        help="Generate certificate signing request for a configured signing key.",
        description="Generate a PEM encoded PKCS#10 certificate signing request (CSR) and store it "
        "as <key-id>.csr into the output directory. The CSR can be submitted to a certificate authority "
        "to request a signer certificate.",
    )
    key_id_arg = csr_parser.add_argument(
        "key_id",
        type=_key_id,
        help="ID of the key in config.yaml's signing-keys section to generate a CSR for.",
    )
    _add_subject_arguments(csr_parser)
    _add_purpose_argument(
        csr_parser,
        "to request in the CSR. Whether the issuing CA honors this depends on its policy.",
    )

    if generate_completion:
        import shtab

        config_arg.complete = shtab.FILE  # type: ignore[attr-defined]
        output_arg.complete = shtab.DIR  # type: ignore[attr-defined]
        architecture_arg.complete = shtab.cmd(  # type: ignore[attr-defined]
            "dpkg-architecture -L 2>/dev/null"
        )
        templates_arg.complete = shtab.cmd(  # type: ignore[attr-defined]
            'apt-cache pkgnames "$1" 2>/dev/null | grep -- signed-template'
        )
        swu_arg.complete = shtab.FILE  # type: ignore[attr-defined]
        binaries_arg.complete = shtab.FILE  # type: ignore[attr-defined]
        key_id_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        delkey_key_id_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        assign_key_id_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        importcert_key_id_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        genkey_issuer_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        exportcert_key_id_arg.complete = _LISTKEYS_KEY_ID_COMPLETE  # type: ignore[attr-defined]
        for profile_arg in profile_args:
            profile_arg.complete = _PROFILE_COMPLETE  # type: ignore[attr-defined]

    return parser


def get_shtab_parser() -> argparse.ArgumentParser:
    return get_parser(generate_completion=True)


def parse_args(arg_list: list[str] | None = None) -> SigningCmd | SetupCmd:
    parser = get_parser()
    args = parser.parse_args(arg_list)
    if args.command is None:
        parser.print_help()
        parser.exit()
    if args.command == "setup" and args.setup_command == "softhsm":
        return SoftHsmCmd(config_path=Path(args.config), output=Path(args.output))
    if args.command == "setup" and args.setup_command == "genkey":
        if args.pathlen is not None and not args.ca:
            parser.error("--pathlen requires --ca")
        if args.pathlen is not None and args.pathlen < -1:
            parser.error("--pathlen must be -1 or greater")
        if args.pathlen == -1:
            pathlen = None
        elif args.pathlen is None and args.ca and args.issuer:
            pathlen = 0
        else:
            pathlen = args.pathlen
        return GenKeyCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            assume_yes=args.yes,
            key_id=args.key_id,
            key_properties=setup.KeyProperties(
                key_type=args.key_type,
                bits=args.bits,
                curve=args.curve,
                parameter_set=args.parameter_set,
            ),
            token=args.token,
            pin_source=args.pin_source,
            use_for=args.use_for,
            issuer=args.issuer,
            subject=make_subject_from_args(args),
            days=args.days,
            basic_constraints=setup.BasicConstraints(ca=args.ca, pathlen=pathlen),
            purpose=args.purpose,
        )
    if args.command == "setup" and args.setup_command == "delkey":
        return DelKeyCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            assume_yes=args.yes,
        )
    if args.command == "setup" and args.setup_command == "assign":
        return AssignCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            signers=args.signers,
            assume_yes=args.yes,
        )
    if args.command == "setup" and args.setup_command == "unassign":
        return UnassignCmd(
            config_path=Path(args.config), output=Path(args.output), signers=args.signers
        )
    if args.command == "setup" and args.setup_command == "importcert":
        return ImportCertCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            cert_path=args.cert_path,
            assume_yes=args.yes,
        )
    if args.command == "setup" and args.setup_command == "exportcert":
        return ExportCertCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            chain=args.chain,
            outfile=args.outfile,
            assume_yes=args.yes,
        )
    if args.command == "setup" and args.setup_command == "listkeys":
        return ListKeysCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            columns=args.columns,
        )
    if args.command == "setup" and args.setup_command == "listprofiles":
        return ListProfilesCmd(config_path=Path(args.config), output=Path(args.output))
    if args.command == "setup" and args.setup_command == "csr":
        return CsrCmd(
            config_path=Path(args.config),
            output=Path(args.output),
            key_id=args.key_id,
            subject=make_subject_from_args(args),
            assume_yes=args.yes,
            purpose=args.purpose,
        )
    if args.command == "debsign" and args.passthrough_args and not args.build:
        parser.error("arguments after '--' require debsign --build")
    if args.command == "swusign":
        outfile = Path(args.output) / Path(args.swu).name
        return SwuSignCmd(
            config_path=Path(args.config),
            profile=args.profile,
            output=outfile,
            jobs=[SwuSignJob(Path(args.swu), outfile)],
            parallel=args.parallel,
            assume_yes=args.yes,
        )
    if args.command == "efibinarysign":
        detached = args.detached
        return EfiBinarySignCmd(
            config_path=Path(args.config),
            profile=args.profile,
            output=Path(args.output),
            jobs=[
                UefiSignJob(
                    artifact=Path(binary),
                    signed_artifact=Path(args.output)
                    / (Path(binary).name + ".sig" if detached else Path(binary).name),
                    detached=detached,
                )
                for binary in args.binaries
            ],
            parallel=args.parallel,
            assume_yes=args.yes,
        )
    if args.command == "uefivarsign":
        return UefiVarSignCmd(
            config_path=Path(args.config),
            profile=args.profile,
            output=Path(args.output),
            jobs=[
                UefiVariableSignJob(
                    name, Path(blob), (Path(args.output) / name).with_suffix(".auth")
                )
                for name, blob in (v.split(":") for v in args.variables)
            ],
            parallel=args.parallel,
            assume_yes=args.yes,
        )
    elif args.command == "debsign":
        return DebSignCmd(
            config_path=Path(args.config),
            profile=args.profile,
            output=Path(args.output),
            jobs=[
                DebianSigningJob(
                    signing_template=template,
                    version=args.version,
                    architecture=args.architecture,
                    suite_codename=args.suite,
                    archive_id=args.archive,
                )
                for template in args.templates
            ],
            parallel=args.parallel,
            assume_yes=args.yes,
            run_sbuild=args.build,
            sbuild_args=args.passthrough_args,
        )
    raise NotImplementedError


def sign_main(run_config: SigningCmd):
    logger = logging.getLogger("opensighub")

    if not run_config or run_config is NotImplementedError:
        return

    logger.setLevel(run_config.config.log_level)

    with (
        multiprocessing.Manager() as manager,
        PublicObjectCache.shared(manager) as public_objects,
    ):
        process = run_config.processor_factory(run_config.config, public_objects)
        process()


def run_setup(run_config: SetupCmd) -> None:
    if isinstance(run_config, SoftHsmCmd):
        setup.setup_local_token(run_config.config_path)
    elif isinstance(run_config, GenKeyCmd):
        setup.setup_genkey(
            run_config.config,
            run_config.key_id,
            run_config.key_properties,
            run_config.token,
            run_config.pin_source,
            run_config.use_for,
            run_config.issuer,
            run_config.subject,
            run_config.days,
            run_config.basic_constraints,
            run_config.purpose,
            assume_yes=run_config.assume_yes,
        )
    elif isinstance(run_config, DelKeyCmd):
        setup.setup_delkey(run_config.config, run_config.key_id, run_config.assume_yes)
    elif isinstance(run_config, AssignCmd):
        setup.setup_assign(
            run_config.config, run_config.key_id, run_config.signers, run_config.assume_yes
        )
    elif isinstance(run_config, UnassignCmd):
        setup.setup_unassign(run_config.config, run_config.signers)
    elif isinstance(run_config, ImportCertCmd):
        setup.setup_importcert(
            run_config.config,
            run_config.cert_path,
            run_config.key_id,
            run_config.assume_yes,
        )
    elif isinstance(run_config, ExportCertCmd):
        setup.setup_exportcert(
            run_config.config,
            run_config.key_id,
            run_config.chain,
            run_config.outfile,
            run_config.assume_yes,
        )
    elif isinstance(run_config, ListKeysCmd):
        key_info = setup.get_key_info(run_config.config, run_config.columns, run_config.key_id)
        print("\n".join(" ".join(row) for row in key_info))
    elif isinstance(run_config, ListProfilesCmd):
        for name in run_config.config.profiles:
            print(name)
    elif isinstance(run_config, CsrCmd):
        setup.generate_csr(
            run_config.config,
            run_config.key_id,
            run_config.output,
            run_config.subject,
            run_config.assume_yes,
            run_config.purpose,
        )
    else:
        raise NotImplementedError


def main():
    logging.basicConfig(format="%(message)s")
    logging.getLogger("opensighub").setLevel(logging.INFO)

    run_config = parse_args()
    setup.enable_local_softhsm2(run_config.config_path)

    try:
        if isinstance(run_config, SetupCmd):
            try:
                run_setup(run_config)
            finally:
                if run_config.config_updated:
                    logging.getLogger("opensighub").info(
                        f"Configuration {run_config.config_path} updated."
                    )
        elif isinstance(run_config, SigningCmd):
            sign_main(run_config)
    except OpensighubError as e:
        print(f"opensighub: error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("opensighub: interrupted", file=sys.stderr)
        sys.exit(128 + signal.SIGINT)


if __name__ == "__main__":
    main()
