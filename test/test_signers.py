# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import subprocess

import pytest

from opensighub.cli import UefiVarSignCmd, sign_main
from opensighub.config import Config, Hab4SigningCfg, RawSigningCfg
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
    UefiVariableSign,
    UefiVariableSignJob,
)
from opensighub.util import OpensighubError, Pkcs11Uri


@pytest.mark.integration
def test_uefi_sign(softhsm_shared, integration_config, sample_efi_file, tmp_path):
    signature_dest = tmp_path / "signature.pk7"
    with PublicObjectCache() as cc:
        uefi_signer = UefiSign(cc, integration_config.uefi.verified())
        uefi_signer.sign(sample_efi_file, signature_dest)
        assert signature_dest.is_file()
        subprocess.check_call(
            [
                "sbverify",
                "--cert",
                cc.certificate(Pkcs11Uri.try_parse(integration_config.uefi.key.pkcs11_uri)),
                "--detached",
                signature_dest,
                sample_efi_file,
            ]
        )


@pytest.mark.integration
def test_uefi_variable_sign(softhsm_shared, integration_config, sample_blob, tmp_path):
    signature_dest = tmp_path / "myvar.auth"
    with PublicObjectCache() as cc:
        uefi_variable_signer = UefiVariableSign(cc, integration_config.uefi.verified())
        uefi_variable_signer.sign(sample_blob, signature_dest, "myvar")
        assert signature_dest.is_file()


@pytest.mark.integration
def test_kernel_module_sign(
    softhsm_shared, integration_config, sample_ko_file, sign_file, tmp_path
):
    signature_dest = tmp_path / "signature.pk7"
    with PublicObjectCache() as cc:
        kernel_module_signer = LinuxModuleSign(cc, integration_config.kernel_modules.verified())
        kernel_module_signer.sign(sample_ko_file, signature_dest)
        assert signature_dest.is_file()
        subprocess.check_call(
            [
                "openssl",
                "smime",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                signature_dest,
                "-content",
                sample_ko_file,
                "-certfile",
                cc.certificate(
                    Pkcs11Uri.try_parse(integration_config.kernel_modules.key.pkcs11_uri)
                ),
                "-nointern",
                "-noverify",
            ]
        )


@pytest.mark.integration
def test_hab4_sign(softhsm_shared, integration_config, sample_hab4csf_file, sample_blob, tmp_path):
    path_to_minimal_hab4_bin = sample_blob.parent
    signed_csf_dest = tmp_path / "csf.bin"
    with PublicObjectCache() as cc:
        hab4_signer = Hab4Sign(cc, integration_config.hab4.verified())
        hab4_signer.sign(sample_hab4csf_file, signed_csf_dest, path_to_minimal_hab4_bin)
    assert signed_csf_dest.is_file()
    parser_stdout = subprocess.check_output(["hab_csf_parser", "-c", signed_csf_dest])
    assert any(
        check_ok in parser_stdout.decode("ascii")
        for check_ok in [
            "SRK Table file created",
            "CSF Certificate Detected",
            "IMG Certificate Detected",
            "Certificate file created",
            "Certificate file created",
            "Signature file created",
            "Signature file created",
        ]
    )


def test_hab4_sign_validate_requires_srk_index(unit_config):
    img_key = unit_config.signing_keys["acme-2025-hab4-img"]
    csf_key = unit_config.signing_keys["acme-2025-hab4-csf"]
    with PublicObjectCache() as cc:
        hab4_signer = Hab4Sign(cc, Hab4SigningCfg(img_key=img_key, csf_key=csf_key).verified())
        with pytest.raises(OpensighubError, match="hab4 signing requires srk_index configured"):
            hab4_signer.validate()


def test_raw_sign_errors(unit_config, tmp_path):
    key = unit_config.signing_keys["acme-2025-ta-root"]
    artifact = tmp_path / "in.bin"
    artifact.write_bytes(b"abc")
    with PublicObjectCache() as cc:
        raw_signer = RpiSign(cc, RawSigningCfg(key=key).verified())
        with pytest.raises(OpensighubError, match="'hash' configured"):
            raw_signer.validate()
        raw_signer = RpiSign(cc, RawSigningCfg(key=key, alg_hash="nohash").verified())
        with pytest.raises(OpensighubError, match="Unsupported hash 'nohash'"):
            raw_signer.digest(artifact, tmp_path / "in.dig")


@pytest.mark.integration
def test_uefi_variable_sign_cli(
    softhsm_shared, integration_config_yaml_file, sample_blob, tmp_path
):
    signed_artifact = tmp_path / "myvar.auth"
    sign_main(
        UefiVarSignCmd(
            config_path=integration_config_yaml_file,
            output=tmp_path,
            jobs=[
                UefiVariableSignJob(
                    variable_name="myvar", artifact=sample_blob, signed_artifact=signed_artifact
                ),
            ],
            parallel=5,
        )
    )
    assert signed_artifact.is_file()


@pytest.mark.integration
def test_optee_ta_sign(softhsm_shared, integration_config, sample_ta_file, sign_encrypt, tmp_path):
    signature_dest = tmp_path / "signature.bin"
    with PublicObjectCache() as cc:
        ver = 1
        optee_ta_signer = OpteeTaSign(cc, integration_config.optee_ta.verified())
        optee_ta_signer.sign(sample_ta_file, signature_dest, ver)
        assert signature_dest.is_file()
        out_ta = tmp_path / "test.ta"
        ta_uuid = sample_ta_file.name.split(".")[0]

        key_uri = Pkcs11Uri.try_parse(optee_ta_signer.config.key.pkcs11_uri)
        pubkey_path = optee_ta_signer.public_objects.public_key(key_uri)

        cmd = [
            "/usr/bin/python3",
            sign_encrypt,
            "stitch",
            "--uuid",
            ta_uuid,
            "--in",
            str(sample_ta_file),
            "--key",
            str(pubkey_path),
            "--out",
            str(out_ta),
            "--sig",
            str(signature_dest),
            "--ta-version",
            str(ver),
        ]
        subprocess.check_call(cmd)
        assert out_ta.is_file()


@pytest.mark.integration
def test_rpi_boot_sign(
    softhsm_shared, integration_config, sample_rpi_boot_file, rpi_eeprom_digest, tmp_path
):
    signature_dest = tmp_path / "signature.bin"
    with PublicObjectCache() as cc:
        rpi_signer = RpiSign(cc, integration_config.rpi.verified())
        rpi_signer.sign(sample_rpi_boot_file, signature_dest)
        assert signature_dest.is_file()

        key_uri = Pkcs11Uri.try_parse(integration_config.rpi.key.pkcs11_uri)
        key_uri, pubkey_uri = key_uri.to_private_pubkey()

        # Verify signature with rpi-eeprom-digest tool
        subprocess.check_call(
            [
                "rpi-eeprom-digest",
                "-k",
                cc[pubkey_uri],
                "-i",
                sample_rpi_boot_file,
                "-v",
                signature_dest,
            ]
        )


@pytest.mark.integration
def test_rpi_eeprom_sign(
    softhsm_shared, integration_config, sample_rpi_eeprom_file, rpi_sign_bootcode, tmp_path
):
    signature_dest = tmp_path / "signature.bin"
    version = 0
    keynum = 16
    with PublicObjectCache() as cc:
        rpi_eeprom_signer = RpiEepromSign(cc, integration_config.rpi.verified())
        rpi_eeprom_signer.sign(sample_rpi_eeprom_file, signature_dest, version, keynum)
        assert signature_dest.is_file()

        key_uri = Pkcs11Uri.try_parse(integration_config.rpi.key.pkcs11_uri)
        key_uri, pubkey_uri = key_uri.to_private_pubkey()

        signed_dest = tmp_path / "pieeprom.bin.signed"

        # Attach signature using rpi-sign-bootcode
        subprocess.check_call(
            [
                "/usr/bin/python3",
                rpi_sign_bootcode,
                "-c",
                "2712",
                "-i",
                sample_rpi_eeprom_file,
                "-o",
                signed_dest,
                "-p",
                cc[pubkey_uri],
                "-s",
                signature_dest,
                "-n",
                str(keynum),
                "-v",
                str(version),
            ]
        )
        assert signed_dest.is_file()

        # Verify signature with rpi-sign-bootcode -V
        subprocess.check_call(
            [
                "/usr/bin/python3",
                rpi_sign_bootcode,
                "-c",
                "2712",
                "-V",
                "-i",
                signed_dest,
                "-p",
                cc[pubkey_uri],
            ]
        )


@pytest.mark.integration
def test_swu_sign(softhsm_shared, integration_config, swu_file, tmp_path):
    sig_dest = tmp_path / "sign.swu"
    with PublicObjectCache() as cc:
        swu_signer = SwuSign(cc, integration_config.swu.verified())
        swu_signer.sign(swu_file, sig_dest)
        assert sig_dest.is_file()


def test_signing_pool_raises_error_of_unready_signer(tmp_path):
    with PublicObjectCache() as cc:
        registry = SignerRegistry.from_config(Config.from_dict({}), cc, [SwuSign])
        job = SwuSignJob(tmp_path / "in.swu", tmp_path / "out.swu")
        with pytest.raises(OpensighubError, match='Profile "default": no key assigned to swu'):
            SigningPool(registry, 1).sign([job])
