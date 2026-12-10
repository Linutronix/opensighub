# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: 0BSD

import re
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from opensighub.cli import UefiVarSignCmd, sign_main
from opensighub.config import (
    Config,
    Hab4SigningCfg,
    RawSigningCfg,
    SigningKey,
    SwuSigningCfg,
    UefiSigningCfg,
)
from opensighub.publicobjects import PublicObjectCache
from opensighub.secret import SecretStr
from opensighub.setup import QualifiedSignerPath, setup_exportcert, setup_genkey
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
from opensighub.tools import Swugenerator
from opensighub.util import (
    BasicConstraints,
    KeyProperties,
    KeyType,
    MlDsaParameterSet,
    OpensighubError,
    Pkcs11Uri,
    Pkcs11UriQattr,
)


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
                cc.certificate(integration_config.uefi.key.pkcs11_uri),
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
                cc.certificate(integration_config.kernel_modules.key.pkcs11_uri),
                "-nointern",
                "-noverify",
            ]
        )


@pytest.mark.integration
def test_hab4_sign(softhsm_shared, integration_config, sample_hab4csf_file, sample_blob, tmp_path):
    path_to_minimal_hab4_bin = sample_blob.parent
    signed_csf_dest = tmp_path / "csf.bin"
    with PublicObjectCache() as cc:
        hab4_signer = Hab4Sign.from_config(cc, integration_config.hab4)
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


def test_hab4_sign_from_config_requires_srks(unit_config):
    img_key = unit_config.signing_keys["acme-2025-hab4-img"]
    csf_key = unit_config.signing_keys["acme-2025-hab4-csf"]
    config = Hab4SigningCfg(img_key=img_key, csf_key=csf_key)
    with (
        PublicObjectCache() as cc,
        pytest.raises(OpensighubError, match="hab4 signing requires srks configured"),
    ):
        Hab4Sign.from_config(cc, config)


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


@pytest.mark.parametrize(
    ("img_issuer", "csf_issuer", "message"),
    [
        ("other-ca", "srk1", "hab4:img_key 'img' must be issued by one of srks"),
        (None, "srk1", "hab4:img_key 'img' must be issued by one of srks"),
        ("srk1", "other-ca", "hab4:csf_key 'csf' must be issued by one of srks"),
        (
            "srk2",
            "srk1",
            "hab4:img_key 'img' and hab4:csf_key 'csf' must be issued by the same SRK",
        ),
    ],
)
def test_hab4_sign_from_config_requires_keys_issued_by_srk(img_issuer, csf_issuer, message):
    keys = {
        name: SigningKey(Pkcs11Uri(token="t", object=name), cfg_id_init=name)
        for name in ("srk1", "srk2", "other-ca")
    }
    img = SigningKey(Pkcs11Uri(token="t", object="img"), keys.get(img_issuer), cfg_id_init="img")
    csf = SigningKey(Pkcs11Uri(token="t", object="csf"), keys.get(csf_issuer), cfg_id_init="csf")
    config = Hab4SigningCfg(img_key=img, csf_key=csf, srks=[keys["srk1"], keys["srk2"]])
    with PublicObjectCache() as cc, pytest.raises(OpensighubError, match=message):
        Hab4Sign.from_config(cc, config)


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

        key_uri = optee_ta_signer.config.key.pkcs11_uri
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

        key_uri = integration_config.rpi.key.pkcs11_uri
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

        key_uri = integration_config.rpi.key.pkcs11_uri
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


@pytest.mark.integration
def test_swu_sign_masks_pin_value_in_tool_errors(
    softhsm_shared, integration_config, swu_file, tmp_path, capsys
):
    [key] = integration_config.swu.keys
    qattr = Pkcs11UriQattr(pin_value=SecretStr("98765", masked="***"))
    swu = replace(
        integration_config.swu, keys=[replace(key, pkcs11_uri=replace(key.pkcs11_uri, qattr=qattr))]
    )
    with (
        PublicObjectCache() as cc,
        pytest.raises(OpensighubError, match="swugenerator failed"),
    ):
        SwuSign(cc, swu.verified()).sign(swu_file, tmp_path / "sign.swu")
    stderr = capsys.readouterr().err
    assert "pin-value=***" in stderr
    assert "98765" not in stderr


def test_signing_pool_raises_error_of_unready_signer(tmp_path):
    with PublicObjectCache() as cc:
        registry = SignerRegistry.from_config(Config.from_dict({}), cc, [SwuSign])
        job = SwuSignJob(tmp_path / "in.swu", tmp_path / "out.swu")
        with pytest.raises(OpensighubError, match='Profile "default": no key assigned to swu'):
            SigningPool(registry, 1).sign([job])


@pytest.fixture
def chain_config(softhsm, tmp_path, sample_pin_file):
    """Root -> intermediate -> leaf on a fresh token, the leaf used for uefi and swu."""
    config = Config.from_dict({}, source=tmp_path / "config.yaml")
    for key_id, issuer, basic_constraints, use_for in (
        ("test-root", None, BasicConstraints(ca=True), []),
        ("test-int", "test-root", BasicConstraints(ca=True), []),
        (
            "test-leaf",
            "test-int",
            None,
            [QualifiedSignerPath.parse("uefi"), QualifiedSignerPath.parse("swu")],
        ),
    ):
        setup_genkey(
            config,
            key_id,
            KeyProperties(bits=2048),
            token="SoftHSM",
            pin_source=f"file:{sample_pin_file}",
            use_for=use_for,
            issuer=issuer,
            basic_constraints=basic_constraints,
        )
    root = tmp_path / "root.pem"
    setup_exportcert(config, "test-root", outfile=root)
    return config, root


@pytest.mark.integration
def test_uefi_sign_embeds_intermediates(chain_config, sample_efi_file, tmp_path):
    config, root = chain_config
    signature = tmp_path / "signature.pk7"
    with PublicObjectCache() as cc:
        UefiSign(cc, config.uefi.verified()).sign(sample_efi_file, signature)
    subprocess.check_call(["sbverify", "--cert", root, "--detached", signature, sample_efi_file])


@pytest.mark.integration
def test_swu_sign_several_keys(swugenerator_multi_signer, chain_config, swu_file, tmp_path):
    config, _ = chain_config
    swu = SwuSigningCfg(keys=[config.signing_keys[k] for k in ("test-leaf", "test-int")])
    signed = tmp_path / "signed.swu"
    with PublicObjectCache() as cc:
        SwuSign.from_config(cc, swu).sign(swu_file, signed)
    assert signed.is_file()


@pytest.mark.integration
def test_swu_sign_ml_dsa_hybrid(
    swugenerator_multi_signer, softhsm_ml_dsa, sample_pin_file, swu_file, tmp_path
):
    config = Config.from_dict({}, source=tmp_path / "config.yaml")
    for key_id, key_properties, issuer, ca in (
        (
            "pq-root",
            KeyProperties(KeyType.ML_DSA, parameter_set=MlDsaParameterSet.ML_DSA_87),
            None,
            True,
        ),
        (
            "pq-leaf",
            KeyProperties(KeyType.ML_DSA, parameter_set=MlDsaParameterSet.ML_DSA_65),
            "pq-root",
            False,
        ),
        ("rsa-leaf", KeyProperties(bits=2048), None, False),
    ):
        setup_genkey(
            config,
            key_id,
            key_properties,
            token="SoftHSM",
            pin_source=f"file:{sample_pin_file}",
            issuer=issuer,
            basic_constraints=BasicConstraints(ca=ca),
        )
    swu = SwuSigningCfg(keys=[config.signing_keys[k] for k in ("rsa-leaf", "pq-leaf")])
    signed = tmp_path / "signed.swu"
    with PublicObjectCache() as cc:
        SwuSign.from_config(cc, swu).sign(swu_file, signed)
    assert signed.is_file()


@pytest.mark.integration
def test_swu_sign_accepted_by_swupdate(softhsm, sample_pin_file, unknown_cert, swu_file, tmp_path):
    config = Config.from_dict({}, source=tmp_path / "config.yaml")
    for key_id, issuer, basic_constraints, use_for in (
        ("test-root", None, BasicConstraints(ca=True), []),
        ("test-leaf", "test-root", None, [QualifiedSignerPath.parse("swu")]),
    ):
        setup_genkey(
            config,
            key_id,
            KeyProperties(bits=2048),
            token="SoftHSM",
            pin_source=f"file:{sample_pin_file}",
            use_for=use_for,
            issuer=issuer,
            basic_constraints=basic_constraints,
        )
    root = tmp_path / "root.pem"
    setup_exportcert(config, "test-root", outfile=root)
    signed = tmp_path / "signed.swu"
    with PublicObjectCache() as cc:
        SwuSign.from_config(cc, config.swu).sign(swu_file, signed)

    check_cmd = ["swupdate", "-c", "-i", signed, "-e", "stable,sys_a", "-H", "test:1.0", "-k"]
    subprocess.check_call([*check_cmd, root])
    with pytest.raises(subprocess.CalledProcessError):
        subprocess.check_call([*check_cmd, unknown_cert])


def test_swu_sign_without_swugenerator_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    swu = SwuSigningCfg(keys=[SigningKey(Pkcs11Uri(token="t", object="k"))])
    with (
        PublicObjectCache() as cc,
        pytest.raises(OpensighubError, match="swugenerator not found"),
    ):
        SwuSign.from_config(cc, swu)


@pytest.mark.parametrize(
    ("version", "openssl_args"),
    [("0.6", "-g pkcs11 -f engine"), ("0.7", "-p pkcs11"), ("0.9.dev1", "-p pkcs11")],
)
def test_swu_sign_prefers_provider(fake_swugenerator, tmp_path, version, openssl_args):
    args = fake_swugenerator(version)
    key_uri = Pkcs11Uri(token="t", object="k")
    Swugenerator.from_executable(Path("swugenerator")).sign(
        tmp_path / "in.swu", tmp_path / "out.swu", [(key_uri, tmp_path / "k.pem")], "sha256"
    )
    assert args.read_text().startswith(f"{openssl_args} ")


@pytest.mark.parametrize(
    ("version", "key_type", "openssl_args"),
    [
        ("0.6", KeyType.RSA, "-g pkcs11 -f engine -k CMS,"),
        ("0.7", KeyType.RSA, "-p pkcs11 -k CMS,"),
        ("0.8", KeyType.RSA, "-p pkcs11 --cms-md sha256 -k CMS,"),
        ("0.8", KeyType.ML_DSA, "-p pkcs11 --cms-md sha512 -k CMS,"),
    ],
)
def test_swu_sign_cms_digest(
    fake_swugenerator, tmp_path, monkeypatch, version, key_type, openssl_args
):
    args = fake_swugenerator(version)
    monkeypatch.setattr("opensighub.signers.x509_key_type", lambda cert: key_type)
    key = SigningKey(Pkcs11Uri(token="t", object="k"))
    _, cert_uri = key.pkcs11_uri.to_private_cert_pair()
    with PublicObjectCache({str(cert_uri): tmp_path / "k.pem"}) as cc:
        signer = SwuSign.from_config(cc, SwuSigningCfg(keys=[key]))
        signer.sign(tmp_path / "in.swu", tmp_path / "out.swu")
    assert args.read_text().startswith(openssl_args)


def test_swu_sign_several_keys_args(fake_swugenerator, tmp_path):
    args = fake_swugenerator("0.8")
    signers = [(Pkcs11Uri(token="t", object=k), tmp_path / f"{k}.pem") for k in ("k1", "k2")]
    bundle = tmp_path / "bundle.pem"
    Swugenerator.from_executable(Path("swugenerator")).sign(
        tmp_path / "in.swu", tmp_path / "out.swu", signers, "sha256", bundle
    )
    assert args.read_text().strip() == (
        f"-p pkcs11 --cms-md sha256 -k CMS,pkcs11:token=t;object=k1,{tmp_path}/k1.pem,,{bundle} "
        f"-k CMS,pkcs11:token=t;object=k2,{tmp_path}/k2.pem "
        f"-o {tmp_path}/out.swu sign -i {tmp_path}/in.swu"
    )


@pytest.mark.parametrize(
    ("version", "nr_keys", "key_type", "missing"),
    [
        ("0.4", 1, KeyType.RSA, "sign command (>= 0.6)"),
        ("0.6", 1, KeyType.RSA, None),
        ("0.7", 2, KeyType.RSA, "CMS signing with several signers (>= 0.8)"),
        ("0.7", 1, KeyType.ML_DSA, "setting the message digest for CMS signing (>= 0.8)"),
        ("0.8", 2, KeyType.ML_DSA, None),
        ("0.10", 2, KeyType.RSA, None),
    ],
)
def test_swu_compatibility_check(
    fake_swugenerator, tmp_path, monkeypatch, version, nr_keys, key_type, missing
):
    fake_swugenerator(version)
    monkeypatch.setattr("opensighub.signers.x509_key_type", lambda cert: key_type)
    keys = [SigningKey(Pkcs11Uri(token="t", object=f"k{i}")) for i in range(nr_keys)]
    certs = {str(k.pkcs11_uri.to_private_cert_pair()[1]): tmp_path / "k.pem" for k in keys}
    swu = SwuSigningCfg(keys=keys)
    with PublicObjectCache(certs) as cc:
        if missing is None:
            assert SwuSign.from_config(cc, swu) is not None
        else:
            with pytest.raises(
                OpensighubError,
                match=re.escape(f"swugenerator {version} does not support {missing}"),
            ):
                SwuSign.from_config(cc, swu)


@pytest.mark.parametrize(
    ("variable", "warning"),
    [
        ("db", "Ensure 'acme-signer' is enrolled in PK or 'acme-ca' is enrolled in KEK."),
        ("KEK", "Ensure 'acme-signer' is enrolled in PK."),
        ("myvar", None),
    ],
)
def test_uefi_variable_sign_validate_job_warns_about_intermediates(caplog, variable, warning):
    root = SigningKey(Pkcs11Uri(token="t", object="acme-root"), cfg_id_init="acme-root")
    ca = SigningKey(Pkcs11Uri(token="t", object="acme-ca"), root, cfg_id_init="acme-ca")
    signer = SigningKey(Pkcs11Uri(token="t", object="acme-signer"), ca, cfg_id_init="acme-signer")
    with PublicObjectCache() as cache, caplog.at_level("WARNING", logger="opensighub"):
        UefiVariableSign(cache, UefiSigningCfg(key=signer)).validate_job(variable)
    if warning is None:
        assert "cannot embed" not in caplog.text
    else:
        assert f"sbvarsign cannot embed intermediate certificates. {warning}" in caplog.text
